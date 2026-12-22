import os
import tempfile
import time
import unittest
from pathlib import Path

from safe_ops.environment import ActionFailed, MockEnvironment
from safe_ops.executor import Executor, StateChanged, TimedOut, Unauthorized
from safe_ops.gateway import EXECUTED_STATUS, REFUSED, WAITING, Gateway
from safe_ops.policy import Policy

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))

SCALE = {"service": "checkout", "env": "prod", "replicas": 6}


class SlowEnvironment(MockEnvironment):
    def _do_restart_service(self, state, service, env):
        time.sleep(0.5)
        return super()._do_restart_service(state, service, env)

    def _do_scale_service(self, state, service, env, replicas):
        state["envs"][env]["services"][service]["replicas"] = int(replicas)
        raise RuntimeError("crashed halfway through")


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = MockEnvironment(Path(self.dir.name) / "env.json")
        self.ex = Executor(self.env)

    def tearDown(self):
        self.dir.cleanup()

    def replicas(self):
        return self.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"]

    def test_runs_with_a_valid_ticket(self):
        done = self.ex.run("scale_service", SCALE, self.ex.issue_ticket("scale_service", SCALE))
        self.assertEqual(done.changes, {"envs.prod.services.checkout.replicas": [3, 6]})
        self.assertEqual(self.replicas(), 6)

    def test_refuses_without_a_ticket(self):
        with self.assertRaises(Unauthorized):
            self.ex.run("delete_database", {"database": "orders", "env": "prod"}, None)
        self.assertIn("orders", self.env.state()["envs"]["prod"]["databases"])

    def test_ticket_covers_only_the_exact_request(self):
        ticket = self.ex.issue_ticket("scale_service", SCALE)
        with self.assertRaises(Unauthorized):
            self.ex.run("scale_service", {**SCALE, "replicas": 10}, ticket)
        self.assertEqual(self.replicas(), 3)

    def test_ticket_works_once(self):
        ticket = self.ex.issue_ticket("scale_service", SCALE)
        self.ex.run("scale_service", SCALE, ticket)
        with self.assertRaises(Unauthorized):
            self.ex.run("scale_service", SCALE, ticket)

    def test_ticket_from_another_executor_is_refused(self):
        other = Executor(self.env)
        with self.assertRaises(Unauthorized):
            self.ex.run("scale_service", SCALE, other.issue_ticket("scale_service", SCALE))

    def test_dry_run_changes_nothing(self):
        before = self.env.state()
        changes = self.ex.dry_run("scale_service", SCALE)
        self.assertEqual(changes, {"envs.prod.services.checkout.replicas": [3, 6]})
        self.assertEqual(self.env.state(), before)

    def test_timeout_changes_nothing(self):
        slow = Executor(SlowEnvironment(self.env.path))
        args = {"service": "checkout", "env": "prod"}
        before = self.env.state()
        with self.assertRaises(TimedOut):
            slow.run("restart_service", args, slow.issue_ticket("restart_service", args), timeout=0.05)
        time.sleep(0.6)  # even after the stuck action finishes in the background
        self.assertEqual(self.env.state(), before)

    def test_crash_halfway_changes_nothing(self):
        broken = Executor(SlowEnvironment(self.env.path))
        with self.assertRaises(ActionFailed):
            broken.run("scale_service", SCALE, broken.issue_ticket("scale_service", SCALE))
        self.assertEqual(self.replicas(), 3)

    def test_run_saves_nothing_if_the_change_is_not_the_expected_one(self):
        shown = self.ex.dry_run("scale_service", SCALE)
        self.env.run("scale_service", {**SCALE, "replicas": 8})
        with self.assertRaises(StateChanged):
            self.ex.run("scale_service", SCALE, self.ex.issue_ticket("scale_service", SCALE), expected=shown)
        self.assertEqual(self.replicas(), 8)

    def test_undo_puts_values_back(self):
        done = self.ex.run("scale_service", SCALE, self.ex.issue_ticket("scale_service", SCALE))
        self.ex.undo(done.changes)
        self.assertEqual(self.replicas(), 3)

    def test_undo_refuses_if_changed_again_since(self):
        done = self.ex.run("scale_service", SCALE, self.ex.issue_ticket("scale_service", SCALE))
        self.env.run("scale_service", {**SCALE, "replicas": 8})
        with self.assertRaisesRegex(ActionFailed, "changed again"):
            self.ex.undo(done.changes)
        self.assertEqual(self.replicas(), 8)


class GatewayExecutionTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.gw = Gateway(Policy.load(), Path(self.dir.name))

    def tearDown(self):
        self.dir.cleanup()

    def test_approval_request_shows_what_would_change(self):
        r = self.gw.submit("ops-bot", "scale_service", SCALE)
        self.assertEqual(r.status, WAITING)
        req = self.gw.approvals.get(r.request_id)
        self.assertEqual(req.preview, {"envs.prod.services.checkout.replicas": [3, 6]})

    def test_request_that_cannot_work_is_not_queued(self):
        r = self.gw.submit("ops-bot", "scale_service", {**SCALE, "service": "nope"})
        self.assertEqual(r.status, "failed")
        self.assertEqual(self.gw.approvals.pending(), [])

    def test_preview_never_simulates_denied_work(self):
        out = self.gw.preview("ops-bot", "delete_database", {"database": "orders", "env": "prod"})
        self.assertEqual(out["outcome"], "deny")
        self.assertNotIn("would_change", out)

    def test_undo_by_approver_once(self):
        req = self.gw.submit("ops-bot", "scale_service", SCALE).request_id
        run = self.gw.approve(req, "alice")
        self.assertEqual(run.status, EXECUTED_STATUS)
        self.assertEqual(self.gw.undo(run.run_id, "ops-bot").status, REFUSED)
        self.assertEqual(self.gw.undo(run.run_id, "bob").status, EXECUTED_STATUS)
        again = self.gw.undo(run.run_id, "bob")
        self.assertEqual(again.status, REFUSED)
        self.assertIn("already undone by bob", again.message)
        self.assertEqual(self.gw.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"], 3)
        self.assertTrue(self.gw.audit.verify()[0])

    def test_undo_refused_when_there_is_nothing_to_undo(self):
        run = self.gw.submit("ops-bot", "list_services", {"env": "prod"})
        self.assertIn("changed nothing", self.gw.undo(run.run_id, "bob").message)
        self.assertIn("no run 'RUN-0099'", self.gw.undo("RUN-0099", "bob").message)

    def test_undo_refused_for_actions_marked_not_reversible(self):
        req = self.gw.submit("ops-bot", "rotate_secret", {"secret": "payment-gateway-key", "env": "staging"}).request_id
        run = self.gw.approve(req, "alice")
        self.assertEqual(run.status, EXECUTED_STATUS)
        undo = self.gw.undo(run.run_id, "bob")
        self.assertEqual(undo.status, REFUSED)
        self.assertIn("not reversible", undo.message)
        self.assertEqual(self.gw.audit.entries()[-1]["event"], "undo_refused")

    def test_skipping_the_gateway_is_logged(self):
        with self.assertRaises(Unauthorized):
            self.gw.executor.run("disable_audit_log", {"env": "prod"}, "forged.ticket")
        self.assertEqual(self.gw.audit.entries()[-1]["event"], "executor_refused")


if __name__ == "__main__":
    unittest.main()
