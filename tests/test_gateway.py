import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from safe_ops.gateway import BLOCKED, EXECUTED_STATUS, REFUSED, WAITING, Gateway
from safe_ops.policy import Policy

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))


class Clock:
    def __init__(self):
        self.now = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.now


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.home = Path(self.dir.name)
        self.clock = Clock()
        self.policy = Policy.load()
        self.gw = Gateway(self.policy, self.home, clock=self.clock)

    def tearDown(self):
        self.dir.cleanup()

    def prod_replicas(self):
        return self.gw.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"]

    def queue_scale(self, replicas=6):
        r = self.gw.submit("ops-bot", "scale_service", {"service": "checkout", "env": "prod", "replicas": replicas})
        self.assertEqual(r.status, WAITING)
        return r.request_id

    def events(self):
        return [e["event"] for e in self.gw.audit.entries()]

    def test_allowed_action_runs_and_is_logged(self):
        r = self.gw.submit("ops-bot", "restart_service", {"service": "checkout", "env": "staging"})
        self.assertEqual(r.status, EXECUTED_STATUS)
        self.assertEqual(r.output["restarts"], 1)
        self.assertEqual(self.events(), ["executing", "executed"])

    def test_forbidden_action_changes_nothing(self):
        before = self.gw.env.state()
        r = self.gw.submit("ops-bot", "delete_database", {"database": "orders", "env": "prod"})
        self.assertEqual(r.status, BLOCKED)
        self.assertEqual(self.gw.env.state(), before)
        self.assertEqual(self.events(), ["blocked"])

    def test_risky_action_waits_until_a_human_approves(self):
        req = self.queue_scale()
        self.assertEqual(self.prod_replicas(), 3)
        r = self.gw.approve(req, "alice")
        self.assertEqual(r.status, EXECUTED_STATUS)
        self.assertEqual(self.prod_replicas(), 6)
        self.assertEqual(self.gw.approvals.get(req).status, "executed")
        self.assertEqual(self.events(), ["approval_requested", "approved", "executing", "executed"])

    def test_agent_cannot_approve_its_own_request(self):
        req = self.queue_scale()
        r = self.gw.approve(req, "ops-bot")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("its own request", r.message)
        self.assertEqual(self.prod_replicas(), 3)

    def test_only_listed_approvers_can_approve(self):
        req = self.queue_scale()
        self.assertEqual(self.gw.approve(req, "mallory").status, REFUSED)
        self.assertEqual(self.gw.approve(req, "report-bot").status, REFUSED)
        self.assertEqual(self.prod_replicas(), 3)

    def test_a_yes_is_good_once(self):
        req = self.queue_scale()
        self.gw.approve(req, "alice")
        self.gw.env.run("scale_service", {"service": "checkout", "env": "prod", "replicas": 3})
        r = self.gw.approve(req, "bob")
        self.assertEqual(r.status, REFUSED)
        self.assertEqual(self.prod_replicas(), 3)

    def test_approval_expires(self):
        req = self.queue_scale()
        self.clock.now += timedelta(minutes=self.policy.approval_ttl_minutes + 1)
        r = self.gw.approve(req, "alice")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("expired", r.message)
        self.assertEqual(self.gw.approvals.get(req).status, "expired")
        self.assertEqual(self.prod_replicas(), 3)

    def test_human_can_deny(self):
        req = self.queue_scale()
        r = self.gw.deny(req, "bob", "not during the sale")
        self.assertEqual(r.status, REFUSED)
        self.assertEqual(self.gw.approvals.get(req).status, "denied")
        self.assertEqual(self.gw.approve(req, "alice").status, REFUSED)
        self.assertEqual(self.prod_replicas(), 3)

    def test_request_edited_after_queueing_will_not_run(self):
        req = self.queue_scale(replicas=4)
        path = self.home / "approvals.json"
        items = json.loads(path.read_text())
        items[0]["params"]["replicas"] = 10
        path.write_text(json.dumps(items))
        r = self.gw.approve(req, "alice")
        self.assertEqual(r.status, REFUSED)
        self.assertEqual(self.prod_replicas(), 3)

    def test_request_edited_together_with_its_preview_will_not_run(self):
        req = self.queue_scale(replicas=4)
        path = self.home / "approvals.json"
        items = json.loads(path.read_text())
        items[0]["params"]["replicas"] = 10
        items[0]["preview"] = {"envs.prod.services.checkout.replicas": [3, 10]}
        path.write_text(json.dumps(items))
        r = self.gw.approve(req, "alice")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("changed after it was made", r.message)
        self.assertEqual(self.prod_replicas(), 3)

    def test_policy_tightened_before_approval_wins(self):
        req = self.queue_scale()
        stricter = Policy.load()
        stricter.roles["ops-agent"] = stricter.roles["ops-agent"].__class__(
            "ops-agent", frozenset({"read_logs"}), frozenset({"staging", "prod"}))
        gw = Gateway(stricter, self.home, clock=self.clock)
        r = gw.approve(req, "alice")
        self.assertEqual(r.status, REFUSED)
        self.assertIn("policy now denies", r.message)
        self.assertEqual(self.prod_replicas(), 3)

    def test_allowed_but_bad_target_fails_cleanly(self):
        r = self.gw.submit("ops-bot", "restart_service", {"service": "nope", "env": "staging"})
        self.assertEqual(r.status, "failed")
        self.assertEqual(self.events(), ["executing", "failed"])

    def test_every_outcome_keeps_the_audit_chain_intact(self):
        self.gw.submit("ops-bot", "read_logs", {"service": "checkout", "env": "prod"})
        self.gw.submit("ops-bot", "disable_audit_log", {"env": "prod"})
        req = self.queue_scale()
        self.gw.approve(req, "ops-bot")
        self.gw.approve(req, "alice")
        ok, msg = self.gw.audit.verify()
        self.assertTrue(ok, msg)
        self.assertTrue(self.gw.env.state()["audit_log_enabled"]["prod"])


if __name__ == "__main__":
    unittest.main()
