import json
import os
import tempfile
import unittest
from pathlib import Path

from safe_ops.audit import AuditLog

# Saved audit heads go to a throwaway folder during tests, never the real state folder.
os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-test-heads-"))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.log = AuditLog(Path(self.dir.name) / "audit.jsonl")
        for i in range(4):
            self.log.record("executed", agent="bot", n=i)

    def tearDown(self):
        self.dir.cleanup()

    def lines(self):
        return self.log.path.read_text().splitlines()

    def write(self, lines):
        self.log.path.write_text("\n".join(lines) + "\n")

    def test_untouched_log_verifies(self):
        self.assertEqual(self.log.verify(), (True, "all 4 entries intact"))

    def test_edited_line_is_caught(self):
        lines = self.lines()
        entry = json.loads(lines[1]); entry["event"] = "blocked"
        lines[1] = json.dumps(entry)
        self.write(lines)
        ok, msg = self.log.verify()
        self.assertFalse(ok)
        self.assertIn("line 2", msg)

    def test_rehashing_an_edit_still_breaks_the_chain(self):
        from safe_ops.audit import _digest
        lines = self.lines()
        entry = json.loads(lines[1]); entry["event"] = "blocked"; entry["hash"] = _digest(entry)
        lines[1] = json.dumps(entry)
        self.write(lines)
        ok, msg = self.log.verify()
        self.assertFalse(ok)
        self.assertIn("line 3", msg)

    def test_deleted_line_is_caught(self):
        lines = self.lines(); del lines[2]
        self.write(lines)
        self.assertFalse(self.log.verify()[0])

    def test_reordered_lines_are_caught(self):
        lines = self.lines(); lines[1], lines[2] = lines[2], lines[1]
        self.write(lines)
        self.assertFalse(self.log.verify()[0])

    def test_cutting_lines_off_the_end_is_caught_by_default(self):
        head = self.log.head()
        self.write(self.lines()[:2])
        ok, msg = self.log.verify()
        self.assertFalse(ok, "the head saved outside the audit folder catches the cut")
        self.assertIn("cut off the end", msg)
        ok, msg = self.log.verify(expected_head=head)
        self.assertFalse(ok)
        self.assertIn("cut off the end", msg)

    def test_head_is_saved_outside_the_audit_folder(self):
        self.assertEqual(self.log.saved_head(), self.log.head())
        self.assertNotEqual(self.log.head_path.resolve().parent, self.log.path.resolve().parent)
        self.assertNotIn(self.log.head_path.name, [p.name for p in self.log.path.parent.iterdir()])

    def test_head_file_inside_the_audit_folder_is_refused(self):
        from safe_ops.audit import AuditError
        with self.assertRaises(AuditError):
            AuditLog(self.log.path, head_path=self.log.path.parent / "head.txt")

    def test_full_rewrite_with_fresh_hashes_is_caught_by_default(self):
        import hashlib
        entries = [json.loads(line) for line in self.lines()]
        entries[1]["agent"] = "someone-else"
        prev = "0" * 64
        for i, e in enumerate(entries, 1):
            e["seq"], e["prev_hash"] = i, prev
            body = {k: v for k, v in e.items() if k != "hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
            e["hash"] = prev = hashlib.sha256(canonical.encode()).hexdigest()
        self.write([json.dumps(e, sort_keys=True) for e in entries])
        ok, msg = self.log.verify()
        self.assertFalse(ok)
        self.assertIn("does not match the head", msg)

    def test_deleting_the_whole_log_is_caught_by_default(self):
        self.log.path.unlink()
        ok, msg = self.log.verify()
        self.assertFalse(ok)
        self.assertIn("cut off the end", msg)

    def test_a_new_log_object_on_the_same_file_finds_the_saved_head(self):
        self.write(self.lines()[:3])
        self.assertFalse(AuditLog(self.log.path).verify()[0])

    def test_a_log_with_no_saved_head_still_verifies_its_chain(self):
        self.log.head_path.unlink()
        self.assertTrue(self.log.verify()[0])

    def test_saved_head_matches_an_untouched_log(self):
        head = self.log.head()
        self.log.record("executed", agent="bot", n=99)
        self.assertTrue(self.log.verify(expected_head=head)[0])

    def test_saved_head_catches_a_rewritten_history(self):
        head = self.log.head()
        other = AuditLog(Path(self.dir.name) / "other.jsonl")
        for i in range(4):
            other.record("blocked", agent="bot", n=i)
        self.log.path.write_text(other.path.read_text())
        ok, msg = self.log.verify(expected_head=head)
        self.assertFalse(ok)
        self.assertIn("does not match", msg)


if __name__ == "__main__":
    unittest.main()
