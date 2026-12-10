import os
import tempfile
import unittest

from safe_ops.environment import MockEnvironment
from safe_ops.policy import Outcome, Policy, PolicyError, decide

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))


class DecideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = Policy.load()

    def check(self, agent, action, **params):
        return decide(self.policy, agent, action, params)

    def test_read_is_allowed_and_stays_low_in_prod(self):
        d = self.check("ops-bot", "read_logs", service="checkout", env="prod")
        self.assertEqual(d.outcome, Outcome.ALLOW)
        self.assertEqual(d.risk, "low")

    def test_medium_change_runs_in_staging(self):
        d = self.check("ops-bot", "restart_service", service="checkout", env="staging")
        self.assertEqual((d.outcome, d.risk), (Outcome.ALLOW, "medium"))

    def test_medium_change_needs_approval_in_prod(self):
        d = self.check("ops-bot", "restart_service", service="checkout", env="prod")
        self.assertEqual((d.outcome, d.risk), (Outcome.NEEDS_APPROVAL, "high"))
        self.assertIn("raised from medium to high", d.reason)

    def test_high_risk_needs_approval_even_in_staging(self):
        d = self.check("test-bot", "deploy_version", service="checkout", env="staging", version="2.5.0")
        self.assertEqual(d.outcome, Outcome.NEEDS_APPROVAL)

    def test_forbidden_is_denied_for_everyone(self):
        for agent in self.policy.agents:
            d = self.check(agent, "delete_database", database="orders", env="staging")
            self.assertEqual(d.outcome, Outcome.DENY)
            self.assertIn("forbidden", d.reason)

    def test_action_outside_catalog_is_denied(self):
        d = self.check("ops-bot", "open_firewall_port", port=22, env="prod")
        self.assertEqual(d.outcome, Outcome.DENY)
        self.assertIn("not in the action catalog", d.reason)

    def test_unknown_agent_is_denied(self):
        d = self.check("stranger-bot", "read_logs", service="checkout", env="prod")
        self.assertEqual(d.outcome, Outcome.DENY)

    def test_role_without_the_action_is_denied(self):
        d = self.check("report-bot", "restart_service", service="checkout", env="staging")
        self.assertEqual(d.outcome, Outcome.DENY)
        self.assertIn("does not allow", d.reason)

    def test_role_limited_to_staging_cannot_touch_prod(self):
        d = self.check("test-bot", "read_logs", service="checkout", env="prod")
        self.assertEqual(d.outcome, Outcome.DENY)
        self.assertIn("may not act in 'prod'", d.reason)

    def test_missing_and_extra_inputs_are_denied(self):
        self.assertIn("missing", self.check("ops-bot", "read_logs", env="prod").reason)
        d = self.check("ops-bot", "read_logs", service="checkout", env="prod", lines=10000)
        self.assertIn("unexpected", d.reason)

    def test_unknown_environment_is_denied(self):
        d = self.check("ops-bot", "read_logs", service="checkout", env="moon")
        self.assertIn("unknown environment", d.reason)

    def test_limits_cap_how_much_one_call_can_do(self):
        for bad in (0, 11, 50):
            d = self.check("ops-bot", "scale_service", service="checkout", env="staging", replicas=bad)
            self.assertEqual(d.outcome, Outcome.DENY, bad)
        d = self.check("ops-bot", "scale_service", service="checkout", env="staging", replicas="lots")
        self.assertIn("whole number", d.reason)
        d = self.check("ops-bot", "scale_service", service="checkout", env="staging", replicas=10)
        self.assertEqual(d.outcome, Outcome.ALLOW)

    def test_limits_refuse_fractions_and_true_false(self):
        # int(9.9) is 9 and int(True) is 1, so both would quietly pass a naive check.
        for bad in (9.9, True, "--5", "5.0"):
            d = self.check("ops-bot", "scale_service", service="checkout", env="staging", replicas=bad)
            self.assertEqual(d.outcome, Outcome.DENY, bad)
        d = self.check("ops-bot", "scale_service", service="checkout", env="staging", replicas="4")
        self.assertEqual(d.outcome, Outcome.ALLOW)

    def test_inputs_must_be_text_or_whole_numbers(self):
        # An agent sending a list as env used to crash the gateway with TypeError.
        for bad in (["prod"], {"name": "prod"}, None):
            d = self.check("ops-bot", "read_logs", service="checkout", env=bad)
            self.assertEqual(d.outcome, Outcome.DENY, bad)
            self.assertIn("text or a whole number", d.reason)


class PolicyFileTests(unittest.TestCase):
    def base(self):
        return {
            "environments": {"staging": {"raise_risk": 0}},
            "actions": {
                "read_logs": {"risk": "low", "params": ["env"]},
                "drop": {"risk": "forbidden", "params": ["env"]},
            },
            "roles": {"r": {"actions": ["read_logs"], "environments": ["staging"]}},
            "agents": {"bot": "r"},
            "approvals": {"approvers": ["alice"]},
        }

    def test_base_is_valid(self):
        Policy.from_dict(self.base())

    def test_role_may_not_grant_forbidden_action(self):
        raw = self.base(); raw["roles"]["r"]["actions"].append("drop")
        with self.assertRaisesRegex(PolicyError, "forbidden"):
            Policy.from_dict(raw)

    def test_role_may_not_grant_unknown_action(self):
        raw = self.base(); raw["roles"]["r"]["actions"].append("nope")
        with self.assertRaises(PolicyError):
            Policy.from_dict(raw)

    def test_agent_cannot_be_an_approver(self):
        raw = self.base(); raw["approvals"]["approvers"].append("bot")
        with self.assertRaisesRegex(PolicyError, "approvers"):
            Policy.from_dict(raw)

    def test_bad_risk_tier_is_rejected(self):
        raw = self.base(); raw["actions"]["read_logs"]["risk"] = "spicy"
        with self.assertRaises(PolicyError):
            Policy.from_dict(raw)

    def test_negative_raise_risk_is_rejected(self):
        # -2 on "medium" used to wrap round to "forbidden"; lowering risk per env isn't allowed.
        raw = self.base(); raw["environments"]["staging"]["raise_risk"] = -2
        with self.assertRaisesRegex(PolicyError, "raise_risk"):
            Policy.from_dict(raw)

    def test_reversible_must_be_true_or_false(self):
        raw = self.base(); raw["actions"]["read_logs"]["reversible"] = "no"
        with self.assertRaisesRegex(PolicyError, "reversible"):
            Policy.from_dict(raw)

    def test_shipped_catalog_matches_the_environment(self):
        policy = Policy.load()
        handlers = {n[len("_do_"):] for n in dir(MockEnvironment) if n.startswith("_do_")}
        self.assertEqual(set(policy.actions), handlers)


if __name__ == "__main__":
    unittest.main()
