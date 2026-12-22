"""Stale approvals, hostile inputs, policy typos, broken records and parallel work."""

import fcntl
import os
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from safe_ops.audit import AuditError
from safe_ops.gateway import BLOCKED, EXECUTED_STATUS, FAILED_STATUS, REFUSED, UNRECORDED, WAITING, Gateway
from safe_ops.policy import DEFAULT_POLICY, Policy, PolicyError

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))

ROOT = Path(__file__).resolve().parent.parent


def raw_policy():
    with open(DEFAULT_POLICY, "rb") as fh:
        return tomllib.load(fh)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.home = Path(self.dir.name)
        self.gw = Gateway(Policy.load(), self.home)

    def tearDown(self):
        self.dir.cleanup()

    def replicas(self):
        return self.gw.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"]

    def scale(self, n):
        r = self.gw.submit("ops-bot", "scale_service", {"service": "checkout", "env": "prod", "replicas": n})
        self.assertEqual(r.status, WAITING)
        return r.request_id


class StaleApprovalTests(Base):
    def test_approval_refused_when_state_changed_since_the_preview(self):
        first = self.scale(4)    # previewed as 3 -> 4
        second = self.scale(10)  # previewed as 3 -> 10
        self.assertEqual(self.gw.approve(second, "alice").status, EXECUTED_STATUS)
        r = self.gw.approve(first, "alice")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("changed since", r.message)
        self.assertEqual(self.replicas(), 10)
        self.assertEqual(r.changes, {"envs.prod.services.checkout.replicas": [10, 4]})
        req = self.gw.approvals.get(first)
        self.assertEqual(req.status, "failed")
        # What the queue shows is never rewritten after it was queued.
        self.assertEqual(req.preview, {"envs.prod.services.checkout.replicas": [3, 4]})
        self.assertIn("approval_refused", [e["event"] for e in self.gw.audit.entries()])

    def test_state_changing_during_the_approval_stops_the_run(self):
        # The state moves after approve() compared the dry run but before the executor saves.
        req = self.scale(4)
        real = self.gw.executor.issue_ticket

        def state_moves_first(action, params):
            self.gw.env.run("scale_service", {"service": "checkout", "env": "prod", "replicas": 10})
            return real(action, params)
        with mock.patch.object(self.gw.executor, "issue_ticket", state_moves_first):
            r = self.gw.approve(req, "alice")
        self.assertEqual(r.status, FAILED_STATUS)
        self.assertIn("nothing was changed", r.message)
        self.assertEqual(self.replicas(), 10)

    def test_one_approvers_refusal_cannot_rebind_another_approvers_yes(self):
        # Alice reads the queue and sees 3 -> 4. Meanwhile the state moves to 10, and
        # bob's approve is refused. Alice's later yes must not run 10 -> 4, which
        # nobody showed her.
        first = self.scale(4)
        alice_saw = self.gw.approvals.get(first).preview
        self.assertEqual(self.gw.approve(self.scale(10), "bob").status, EXECUTED_STATUS)
        self.assertEqual(self.gw.approve(first, "bob").status, REFUSED)
        r = self.gw.approve(first, "alice")
        self.assertEqual(r.status, REFUSED, f"ran {r.changes}, but alice saw {alice_saw}")
        self.assertEqual(self.replicas(), 10)
        # The agent asks again, and the new request shows the real effect.
        again = self.scale(4)
        self.assertEqual(self.gw.approvals.get(again).preview, {"envs.prod.services.checkout.replicas": [10, 4]})
        self.assertEqual(self.gw.approve(again, "alice").status, EXECUTED_STATUS)
        self.assertEqual(self.replicas(), 4)


class HostileInputTests(Base):
    def assert_blocked(self, agent, action, params):
        before = self.gw.env.state()
        r = self.gw.submit(agent, action, params)
        self.assertEqual(r.status, BLOCKED, r.message)
        self.assertEqual(self.gw.env.state(), before)
        self.assertEqual(self.gw.audit.entries()[-1]["event"], "blocked")
        ok, msg = self.gw.audit.verify()
        self.assertTrue(ok, msg)

    def test_malformed_requests_are_refused_and_audited_never_a_crash(self):
        good = {"service": "checkout", "env": "staging"}
        cases = [
            ("ops-bot", "scale_service", {**good, "replicas": "9" * 5000}),
            ("ops-bot", "scale_service", {**good, "replicas": 10 ** 5000}),
            ("ops-bot", "scale_service", {**good, "replicas": "²"}),
            (["ops-bot"], "restart_service", good),
            ("ops-bot", ["restart_service"], good),
            ("ops-bot", "restart_service", None),
            ("ops-bot", "restart_service", {**good, 1: "x"}),
            ("ops-bot", "restart_service", {"service": "x" * 10_000, "env": "staging"}),
        ]
        for i, (agent, action, params) in enumerate(cases):
            with self.subTest(case=i):
                self.assert_blocked(agent, action, params)

    def test_long_names_are_refused_and_logged_short(self):
        self.assert_blocked("a" * 5000, "restart_service", {})
        self.assert_blocked("ops-bot", "a" * 5000, {})
        for entry in self.gw.audit.entries():
            self.assertIn("at most 200 characters", entry["reason"])
            self.assertLessEqual(max(len(entry["agent"]), len(entry["action"])), 200)

    def test_text_that_could_redraw_the_approvers_screen_is_refused(self):
        good = {"service": "checkout", "env": "prod"}
        for ch in ("\n", "\r", "\x1b", "\t", "\x00", "\x9b", "\u202e", "\u200b", "\u2028", "\u2029", "\udc80"):
            with self.subTest(ch=ascii(ch)):
                self.assert_blocked("ops-bot", "deploy_version", {**good, "version": f"2.3.2{ch}REQ-0002"})
                self.assert_blocked("ops-bot", "deploy_version", {**good, f"ver{ch}sion": "2.3.2"})
                self.assert_blocked(f"ops-bot{ch}", "deploy_version", {**good, "version": "2.3.2"})
                self.assert_blocked("ops-bot", f"deploy_version{ch}", {**good, "version": "2.3.2"})
                for entry in self.gw.audit.entries()[-4:]:
                    self.assertIn("control or invisible characters", entry["reason"])
        self.assertEqual(self.gw.approvals.pending(), [])

    def test_cli_refuses_odd_digits_with_a_reason(self):
        from tests.test_cli import run
        code, out = run("--home", str(self.home), "request", "ops-bot", "scale_service",
                        "service=checkout", "env=staging", "replicas=²")
        self.assertEqual(code, 1)
        self.assertIn("blocked", out)


class StrictPolicyTests(unittest.TestCase):
    def assert_refused(self, raw, text):
        with self.assertRaises(PolicyError) as ctx:
            Policy.from_dict(raw)
        self.assertIn(text, str(ctx.exception))

    def test_unknown_keys_fail_closed(self):
        raw = raw_policy(); raw["environments"]["prod"] = {"raise_rsk": 1}
        self.assert_refused(raw, "raise_rsk")
        raw = raw_policy(); raw["actions"]["scale_service"]["limit"] = raw["actions"]["scale_service"].pop("limits")
        self.assert_refused(raw, "limit")
        raw = raw_policy(); raw["actions"]["restart_service"]["reversable"] = False
        self.assert_refused(raw, "reversable")
        raw = raw_policy(); raw["approval"] = raw.pop("approvals")
        self.assert_refused(raw, "approval")
        raw = raw_policy(); raw["roles"]["ops-agent"]["action"] = ["read_logs"]
        self.assert_refused(raw, "action")

    def test_raise_risk_is_required(self):
        raw = raw_policy(); raw["environments"]["prod"] = {}
        self.assert_refused(raw, "raise_risk")

    def test_wrong_types_are_refused(self):
        raw = raw_policy(); raw["approvals"]["approvers"] = "alice"
        self.assert_refused(raw, "approvers")
        raw = raw_policy(); raw["roles"]["ops-agent"]["actions"] = "read_logs"
        self.assert_refused(raw, "actions")
        raw = raw_policy(); raw["actions"]["scale_service"]["params"] = "replicas"
        self.assert_refused(raw, "params")
        raw = raw_policy(); raw["actions"]["scale_service"]["limits"] = {"replicas": [10, 1]}
        self.assert_refused(raw, "limits")
        raw = raw_policy(); raw["approvals"]["expires_after_minutes"] = 0
        self.assert_refused(raw, "expires_after_minutes")

    def test_malformed_toml_is_a_policy_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write("[actions\n")
        try:
            with self.assertRaises(PolicyError):
                Policy.load(fh.name)
        finally:
            os.unlink(fh.name)
        with self.assertRaises(PolicyError):
            Policy.load("/nonexistent/policy.toml")


class UndoSentinelTests(Base):
    def test_a_version_that_looks_like_the_missing_marker_survives_undo(self):
        args = {"service": "checkout", "env": "staging"}
        for version in ("<missing>", "2.5.0"):
            r = self.gw.submit("test-bot", "deploy_version", {**args, "version": version})
            self.assertEqual(self.gw.approve(r.request_id, "alice").status, EXECUTED_STATUS)
        self.assertEqual(self.gw.undo("RUN-0002", "bob").status, EXECUTED_STATUS)
        svc = self.gw.env.state()["envs"]["staging"]["services"]["checkout"]
        self.assertEqual(svc.get("version"), "<missing>")


class AuditFailsClosedTests(Base):
    def test_nothing_runs_if_the_audit_trail_cannot_be_written(self):
        with (self.home / "audit.jsonl").open("a") as fh:
            fh.write('{"seq": 1, "half a line')
        before = self.gw.env.state()
        r = self.gw.submit("ops-bot", "restart_service", {"service": "checkout", "env": "staging"})
        self.assertEqual(r.status, FAILED_STATUS)
        self.assertIn("audit", r.message)
        self.assertEqual(self.gw.env.state(), before)

    def test_executing_is_logged_before_the_change(self):
        self.gw.submit("ops-bot", "restart_service", {"service": "checkout", "env": "staging"})
        self.assertEqual([e["event"] for e in self.gw.audit.entries()], ["executing", "executed"])


class RecordFailureTests(Base):
    """A damaged record found first stops the work. One found too late must not read as "nothing happened"."""

    def restart(self):
        return self.gw.submit("ops-bot", "restart_service", {"service": "checkout", "env": "staging"})

    def restarts(self):
        return self.gw.env.state()["envs"]["staging"]["services"]["checkout"]["restarts"]

    def audit_fails_at(self, event):
        real = self.gw.audit.record

        def record(name, **fields):
            if name == event:
                raise AuditError("audit trail cannot be written: disk full")
            return real(name, **fields)
        return mock.patch.object(self.gw.audit, "record", record)

    def test_damaged_run_record_stops_the_work_before_it_starts(self):
        for text in ("{bad", "{}", "[1]"):
            with self.subTest(text=text):
                (self.home / "runs.json").write_text(text)
                r = self.restart()
                self.assertEqual(r.status, FAILED_STATUS)
                self.assertIn("nothing was changed", r.message)
                self.assertEqual(self.restarts(), 0)
                self.assertEqual(self.gw.undo("RUN-0001", "bob").status, REFUSED)

    def test_damaged_run_record_closes_an_approved_request(self):
        req = self.scale(6)
        (self.home / "runs.json").write_text("{bad")
        self.assertEqual(self.gw.approve(req, "alice").status, FAILED_STATUS)
        self.assertEqual(self.replicas(), 3)
        self.assertEqual(self.gw.approvals.get(req).status, "failed")

    def test_audit_failure_after_the_change_says_the_change_was_made(self):
        with self.audit_fails_at("executed"):
            r = self.restart()
        self.assertEqual(self.restarts(), 1)
        self.assertEqual(r.status, UNRECORDED)
        self.assertIn("the change was made", r.message)
        self.assertIn("disk full", r.message)
        self.assertEqual(r.run_id, "RUN-0001")

    def test_run_record_failure_after_the_change_is_still_audited(self):
        req = self.scale(6)
        with mock.patch("safe_ops.gateway.save_runs", side_effect=OSError("disk full")):
            r = self.gw.approve(req, "alice")
        self.assertEqual(self.replicas(), 6)
        self.assertEqual(r.status, UNRECORDED)
        self.assertIn("the change was made", r.message)
        self.assertEqual(self.gw.approvals.get(req).status, "executed")
        self.assertEqual(self.gw.audit.entries()[-1]["event"], "executed")

    def test_queue_failure_after_the_change_says_the_change_was_made(self):
        req = self.scale(6)
        real = self.gw.approvals.update

        def update(item):
            if item.status == "executed":
                raise OSError("disk full")
            real(item)
        with mock.patch.object(self.gw.approvals, "update", update):
            r = self.gw.approve(req, "alice")
        self.assertEqual(self.replicas(), 6)
        self.assertEqual(r.status, UNRECORDED)
        self.assertEqual(self.gw.approve(req, "bob").status, REFUSED)

    def test_audit_failure_after_an_undo_says_it_was_undone(self):
        run_id = self.gw.approve(self.scale(6), "alice").run_id
        with self.audit_fails_at("undone"):
            r = self.gw.undo(run_id, "bob")
        self.assertEqual(self.replicas(), 3)
        self.assertEqual(r.status, UNRECORDED)
        self.assertIn("was undone", r.message)


class ParallelWorkTests(Base):
    def test_every_gateway_operation_waits_for_the_lock(self):
        req = self.scale(6)
        spare = self.scale(7)
        scale = {"service": "checkout", "env": "prod", "replicas": 8}
        operations = [("approve", (req, "alice")), ("deny", (spare, "bob")), ("undo", ("RUN-0001", "bob")),
                      ("submit", ("ops-bot", "scale_service", scale)), ("preview", ("ops-bot", "scale_service", scale))]
        for name, args in operations:
            with self.subTest(operation=name):
                before = (len(self.gw.audit.entries()), self.replicas())
                worker = threading.Thread(target=getattr(self.gw, name), args=args)
                with self.gw.lock_path.open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    worker.start()
                    worker.join(0.3)
                    self.assertTrue(worker.is_alive(), f"{name} went ahead without the lock")
                    self.assertEqual((len(self.gw.audit.entries()), self.replicas()), before)
                worker.join(10)
                self.assertFalse(worker.is_alive())

    def test_direct_executor_calls_do_not_break_the_audit_chain(self):
        script = (
            "import sys\n"
            "from safe_ops.executor import Unauthorized\n"
            "from safe_ops.gateway import Gateway\n"
            "from safe_ops.policy import Policy\n"
            "gw = Gateway(Policy.load(), sys.argv[1])\n"
            "for _ in range(25):\n"
            "    if sys.argv[2] == 'gateway':\n"
            "        gw.submit('ops-bot', 'list_services', {'env': 'prod'})\n"
            "        continue\n"
            "    try:\n"
            "        gw.executor.run('delete_database', {'database': 'orders', 'env': 'prod'}, None)\n"
            "    except Unauthorized:\n"
            "        pass\n")
        procs = [subprocess.Popen([sys.executable, "-c", script, str(self.home), who], cwd=ROOT,
                                  stderr=subprocess.PIPE, text=True) for who in ("gateway", "agent")]
        for proc in procs:
            self.assertEqual(proc.communicate(timeout=60)[1], "")
        self.assertEqual(self.gw.audit.verify(), (True, "all 75 entries intact"))

    def test_parallel_approves_run_the_request_once(self):
        req = self.scale(6)
        cmd = [sys.executable, "-m", "safe_ops", "--home", str(self.home), "approve", req, "--as", "alice"]
        procs = [subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(6)]
        results = [p.communicate(timeout=60) for p in procs]
        for _, err in results:
            self.assertEqual(err, "")
        self.assertEqual(sum('"executed"' in out for out, _ in results), 1)
        events = [e["event"] for e in self.gw.audit.entries()]
        self.assertEqual(events.count("executed"), 1)
        ok, msg = self.gw.audit.verify()
        self.assertTrue(ok, msg)
        self.assertEqual(self.replicas(), 6)


if __name__ == "__main__":
    unittest.main()
