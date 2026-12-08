import json
import tempfile
import unittest
from pathlib import Path

from safe_ops.audit import AuditLog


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

    def test_cutting_lines_off_the_end_needs_a_saved_head(self):
        head = self.log.head()
        self.write(self.lines()[:2])
        self.assertTrue(self.log.verify()[0], "a shorter chain is still a valid chain")
        ok, msg = self.log.verify(expected_head=head)
        self.assertFalse(ok)
        self.assertIn("cut off the end", msg)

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
