"""An append-only audit trail that shows if anyone edits it.

Each line is one JSON event. Every event stores the hash of the event before it,
so changing, deleting or reordering any past line breaks the chain from that
point on, and `verify()` says exactly where.

One gap a chain can't close on its own: cutting lines off the *end*, or rewriting
the whole file with fresh hashes, leaves a chain that is still valid. So every
write also saves the head (latest sequence number and hash) in a small file
outside the audit folder, and `verify()` compares the log with it by default.
The head file lives under $SAFE_OPS_HEAD_DIR, or the user's state folder
($XDG_STATE_HOME/safe-ops/heads, normally ~/.local/state/safe-ops/heads). Point
it at a place the agent can't write. You can still pass your own copy with
`verify(expected_head=...)`.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class AuditError(RuntimeError):
    """The trail can't be read or written. Callers treat this as "do not act"."""


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def default_head_dir() -> Path:
    """Where saved heads go when the caller does not choose: never inside the audit folder."""
    explicit = os.environ.get("SAFE_OPS_HEAD_DIR")
    if explicit:
        return Path(explicit)
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state) / "safe-ops" / "heads"


class AuditLog:
    def __init__(self, path: str | Path, clock: Callable[[], datetime] | None = None,
                 head_path: str | Path | None = None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(UTC))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if head_path is None:  # one head file per log, named after the log's full path
            name = hashlib.sha256(str(self.path.resolve()).encode()).hexdigest()[:32] + ".head"
            head_path = default_head_dir() / name
        self.head_path = Path(head_path)
        if self.head_path.resolve().parent == self.path.resolve().parent:
            raise AuditError("the saved head must not live in the audit folder")

    def saved_head(self) -> str | None:
        """The head saved outside the audit folder at the last write, or None if there is none."""
        try:
            return self.head_path.read_text().strip() or None
        except FileNotFoundError:
            return None

    def _save_head(self, entry: dict[str, Any]) -> None:
        self.head_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.head_path.with_suffix(".tmp")
        with tmp.open("w") as fh:
            fh.write(f"{entry['seq']}:{entry['hash']}\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.head_path)

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self.path.open() as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        try:
            return self._record(event, fields)
        except (OSError, ValueError, TypeError) as exc:  # bad JSON on disk, or fields that won't serialize
            raise AuditError(f"audit trail cannot be written: {exc}") from exc

    def _record(self, event: str, fields: dict[str, Any]) -> dict[str, Any]:
        existing = self.entries()
        prev = existing[-1]["hash"] if existing else GENESIS
        entry = {
            "seq": len(existing) + 1,
            "time": self.clock().isoformat(timespec="seconds"),
            "event": event,
            **fields,
            "prev_hash": prev,
        }
        entry["hash"] = _digest(entry)
        line = json.dumps(entry, sort_keys=True) + "\n"
        with self.path.open("a") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        self._save_head(entry)
        return entry

    def head(self) -> str:
        """The latest entry as "SEQ:HASH". Store it outside the log to detect truncation."""
        entries = self.entries()
        return f"{entries[-1]['seq']}:{entries[-1]['hash']}" if entries else f"0:{GENESIS}"

    def verify(self, expected_head: str | None = None) -> tuple[bool, str]:
        """Check the chain, then check it against a head: the one passed in, or the saved one."""
        prev = GENESIS
        try:
            entries = self.entries()
        except json.JSONDecodeError as exc:
            return False, f"a line is not valid JSON ({exc})"
        if expected_head is None:
            try:
                expected_head = self.saved_head()
            except OSError as exc:
                return False, f"the saved head cannot be read ({exc})"
        for i, entry in enumerate(entries, start=1):
            if entry.get("seq") != i:
                return False, (f"line {i}: sequence number is {entry.get('seq')}, expected {i} "
                               "(a line was removed or moved)")
            if entry.get("prev_hash") != prev:
                return False, f"line {i}: does not follow on from line {i - 1} (chain broken)"
            if entry.get("hash") != _digest(entry):
                return False, f"line {i}: contents were changed after it was written"
            prev = entry["hash"]
        if expected_head is not None:
            seq, _, want = expected_head.partition(":")
            if not seq.isdigit() or not want:
                return False, f"expected head should look like SEQ:HASH, got {expected_head!r}"
            n = int(seq)
            if n > len(entries):
                return False, (f"log ends at line {len(entries)} but line {n} was recorded earlier "
                               "(lines cut off the end)")
            if (entries[n - 1]["hash"] if n else GENESIS) != want:
                return False, f"line {n} does not match the head recorded earlier"
        return True, f"all {len(entries)} entries intact"
