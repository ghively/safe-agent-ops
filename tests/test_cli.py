import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from safe_ops.cli import main
from safe_ops.policy import DEFAULT_POLICY

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


class CliTests(unittest.TestCase):
    def test_demo_runs_end_to_end(self):
        code, out = run("demo")
        self.assertEqual(code, 0)
        for text in ("ALLOWED", "BLOCKED", "WAITING", "REFUSED", "verify: OK", "BROKEN"):
            self.assertIn(text, out)
        self.assertRegex(out, r"to hide a block: BROKEN")

    def test_step_by_step_flow(self):
        with tempfile.TemporaryDirectory() as home:
            code, out = run("--home", home, "request", "ops-bot", "scale_service",
                            "service=checkout", "env=prod", "replicas=5")
            self.assertEqual(code, 0)
            req = json.loads(out)["request_id"]
            self.assertIn(req, run("--home", home, "pending")[1])
            self.assertIn("would change", run("--home", home, "pending")[1])
            code, out = run("--home", home, "approve", req, "--as", "alice")
            result = json.loads(out)
            self.assertEqual(result["status"], "executed")
            self.assertIn(result["run_id"], run("--home", home, "runs")[1])
            code, out = run("--home", home, "undo", result["run_id"], "--as", "bob")
            self.assertEqual(json.loads(out)["status"], "executed")
            self.assertEqual(run("--home", home, "audit", "--verify")[0], 0)

    def test_check_does_not_run_anything(self):
        with tempfile.TemporaryDirectory() as home:
            code, out = run("--home", home, "check", "ops-bot", "delete_database", "database=orders", "env=prod")
            self.assertEqual(json.loads(out)["outcome"], "deny")
            code, out = run("--home", home, "check", "ops-bot", "scale_service",
                            "service=checkout", "env=prod", "replicas=4")
            self.assertEqual(json.loads(out)["would_change"],
                             {"envs.prod.services.checkout.replicas": [3, 4]})
            self.assertIn("nothing", run("--home", home, "pending")[1])

    def test_blocked_request_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as home:
            code, _ = run("--home", home, "request", "ops-bot", "disable_audit_log", "env=prod")
            self.assertEqual(code, 1)

    def test_reset_clears_only_its_own_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "state"
            run("--home", str(home), "request", "ops-bot", "list_services", "env=prod")
            self.assertTrue((home / "audit.jsonl").exists())
            code, _ = run("--home", str(home), "reset")
            self.assertEqual(code, 0)
            self.assertFalse(home.exists())

    def test_after_reset_a_new_trail_starts_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = str(Path(tmp) / "state")
            request = ("--home", home, "request", "ops-bot", "list_services", "env=prod")
            run(*request)
            self.assertEqual(run("--home", home, "reset")[0], 0)
            code, out = run("--home", home, "audit", "--verify")
            self.assertEqual(code, 0, out)
            self.assertEqual(run(*request)[0], 0)

    def test_reset_works_when_the_folder_was_already_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "state"
            request = ("--home", str(home), "request", "ops-bot", "list_services", "env=prod")
            run(*request)
            shutil.rmtree(home)
            code, out = run(*request)
            self.assertEqual(code, 1, "a missing log is refused, not quietly started again")
            self.assertIn("reset", out)
            shutil.rmtree(home)
            self.assertIn("cleared the saved audit head", run("--home", str(home), "reset")[1])
            self.assertEqual(run(*request)[0], 0)

    def test_reset_says_so_when_it_clears_a_broken_trail(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "state"
            run("--home", str(home), "request", "ops-bot", "list_services", "env=prod")
            (home / "audit.jsonl").write_text("")
            code, out = run("--home", str(home), "reset")
            self.assertEqual(code, 0)
            self.assertIn("did not pass its check", out)

    def test_cut_log_stays_broken_after_more_requests(self):
        with tempfile.TemporaryDirectory() as home:
            request = ("--home", home, "request", "ops-bot", "restart_service", "service=checkout", "env=staging")
            run(*request)
            log = Path(home) / "audit.jsonl"
            log.write_text(log.read_text().splitlines()[0] + "\n")
            for _ in range(2):
                code, out = run(*request)
                self.assertEqual(code, 1)
                self.assertIn("nothing was changed", out)
                code, out = run("--home", home, "audit", "--verify")
                self.assertEqual(code, 1)
                self.assertIn("BROKEN", out)

    def test_bad_head_folder_and_damaged_files_give_a_message_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as home:
            with mock.patch.dict(os.environ, SAFE_OPS_HEAD_DIR=str(Path(home) / "heads")):
                code, out = run("--home", home, "state")
            self.assertEqual(code, 2)
            self.assertIn("must not live in the audit folder", out)
            (Path(home) / "runs.json").write_text("{bad")
            code, out = run("--home", home, "runs")
            self.assertEqual(code, 2)
            self.assertIn("cannot be read", out)
            (Path(home) / "audit.jsonl").write_text("{bad\n")
            code, out = run("--home", home, "audit")
            self.assertEqual(code, 1)
            self.assertIn("BROKEN", out)

    def test_only_inputs_with_a_numeric_limit_become_numbers(self):
        with tempfile.TemporaryDirectory() as home:
            run("--home", home, "request", "ops-bot", "deploy_version", "service=checkout", "env=prod", "version=007")
            self.assertIn('["2.3.1", "007"]', run("--home", home, "pending")[1])

    def test_pending_quotes_agent_text(self):
        with tempfile.TemporaryDirectory() as home:
            run("--home", home, "request", "ops-bot", "deploy_version", "service=checkout", "env=prod",
                "version=1.0  (expires 2030-01-01)")
            self.assertIn('version="1.0  (expires 2030-01-01)"  (expires ', run("--home", home, "pending")[1])

    def test_reset_refuses_a_folder_it_did_not_make(self):
        # `--home ~ reset` must never be able to wipe a real folder.
        with tempfile.TemporaryDirectory() as tmp:
            keep = Path(tmp) / "notes.txt"
            keep.write_text("mine")
            code, out = run("--home", tmp, "reset")
            self.assertEqual(code, 2)
            self.assertIn("refusing", out)
            self.assertTrue(keep.exists())

    def test_audit_prints_a_head_that_catches_truncation(self):
        with tempfile.TemporaryDirectory() as home:
            for _ in range(3):
                run("--home", home, "request", "ops-bot", "list_services", "env=prod")
            out = run("--home", home, "audit", "--verify")[1]
            head = out.split("head: ", 1)[1].split()[0]
            log = Path(home) / "audit.jsonl"
            log.write_text("\n".join(log.read_text().splitlines()[:1]) + "\n")
            code, out = run("--home", home, "audit", "--verify")
            self.assertEqual(code, 1, "the saved head catches the cut with no extra flag")
            self.assertIn("cut off the end", out)
            code, out = run("--home", home, "audit", "--verify", "--expect-head", head)
            self.assertEqual(code, 1)
            self.assertIn("cut off the end", out)


class InteractiveDemoTests(unittest.TestCase):
    def demo(self, *answers):
        """Run the interactive demo with these typed answers, then end of input."""
        with mock.patch("builtins.input", side_effect=[*answers, EOFError]):
            code, out = run("demo", "--interactive")
        self.assertEqual(code, 0)
        return out

    def test_a_no_is_a_no(self):
        for answers in (["no"], ["n"], ["NO"], [""], [], ["yes", "mallory"], ["ops-bot", "no"]):
            with self.subTest(answers=answers):
                out = self.demo(*answers)
                self.assertIn("prod checkout replicas: 3 -> 3", out)
                self.assertIn("is already denied", out)
                self.assertNotIn("3 -> 6\n    prod", out)
                self.assertNotIn("4. Undo", out)

    def test_an_approver_name_approves_even_after_a_typo(self):
        out = self.demo("bbo", "bob")
        self.assertIn("'bbo' is not an approver", out)
        self.assertIn("approved by bob", out)
        self.assertIn("prod checkout replicas: 3 -> 6", out)

    def test_demo_runs_under_a_policy_where_nothing_waits(self):
        text = DEFAULT_POLICY.read_text()
        with tempfile.TemporaryDirectory() as tmp:
            relaxed = Path(tmp) / "policy.toml"
            relaxed.write_text(text.replace("raise_risk = 1", "raise_risk = 0"))
            code, out = run("--policy", str(relaxed), "demo")
        self.assertEqual(code, 0)
        self.assertIn("nothing had to wait", out)


if __name__ == "__main__":
    unittest.main()
