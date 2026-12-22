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

`record()` runs the same check before it adds a line, so a log that was cut or
edited is refused, not extended. It stays refused until a person looks at it and
starts a new trail with `reset`.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
LOCK_SUFFIX = ".lock"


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


def default_head_path(log_path: str | Path) -> Path:
    """One head file per log, named after the log's full path."""
    name = hashlib.sha256(str(Path(log_path).resolve()).encode()).hexdigest()[:32] + ".head"
    return default_head_dir() / name


class AuditLog:
    def __init__(self, path: str | Path, clock: Callable[[], datetime] | None = None,
                 head_path: str | Path | None = None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(UTC))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = Path(head_path) if head_path is not None else default_head_path(self.path)
        self.lock_path = self.path.with_name(self.path.name + LOCK_SUFFIX)
        if self.head_path.resolve().is_relative_to(self.path.resolve().parent):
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
            # Its own lock, because the executor also writes here without going through the gateway.
            with self.lock_path.open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                return self._record(event, fields)
        except (OSError, ValueError, TypeError) as exc:  # bad JSON on disk, or fields that won't serialize
            raise AuditError(f"audit trail cannot be written: {exc}") from exc

    def _record(self, event: str, fields: dict[str, Any]) -> dict[str, Any]:
        # Check before adding: saving a new head over a cut log would hide the cut.
        ok, why = self.verify()
        if not ok:
            raise AuditError(f"the audit trail failed its check, so nothing may run: {why}. "
                             "Find out why before you start a new trail with 'reset'")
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
        # Read the head before the log: a line added in between only makes the log longer, which is fine.
        if expected_head is None:
            try:
                expected_head = self.saved_head()
            except (OSError, ValueError) as exc:
                return False, f"the saved head cannot be read ({exc})"
        try:
            entries = self.entries()
        except ValueError as exc:
            return False, f"a line is not valid JSON ({exc})"
        for i, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                return False, f"line {i}: is not an audit entry"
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
            if not re.fullmatch(r"[0-9]{1,18}", seq) or not want:
                return False, f"expected head should look like SEQ:HASH, got {expected_head!r}"
            n = int(seq)
            if n > len(entries):
                return False, (f"log ends at line {len(entries)} but line {n} was recorded earlier "
                               "(lines cut off the end)")
            if (entries[n - 1]["hash"] if n else GENESIS) != want:
                return False, f"line {n} does not match the head recorded earlier"
        return True, f"all {len(entries)} entries intact"
