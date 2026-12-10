import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from safe_ops.cli import main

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


if __name__ == "__main__":
    unittest.main()
