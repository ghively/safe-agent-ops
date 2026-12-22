"""The sandboxed executor: the only code that changes the environment.

Four guarantees, each small enough to read in one sitting:

1. **Only approved work runs.** The executor runs a request only with a ticket
   signed by the gateway after the policy said yes (or a human approved). A
   ticket covers one exact action and inputs, once.
2. **Try it on a copy first.** Every action runs against a copy of the state.
   The copy replaces the real state only if the action finished cleanly and in
   time. A crash or a timeout leaves the real environment exactly as it was.
3. **Dry run.** The same copy-based run can report what *would* change without
   saving anything, so a human sees the effect before approving it.
4. **Undo.** Every run records the values it changed. An approver can put them
   back, but only if nothing else has changed those same values since.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .environment import ActionFailed, MockEnvironment, write_atomic


class Unauthorized(PermissionError):
    """Someone tried to run an action without a valid ticket from the gateway."""


class StateChanged(ActionFailed):
    """The run would change something other than what the approver was shown; nothing was saved."""

    def __init__(self, changes: dict[str, list[Any]]):
        super().__init__("the state changed since the approver saw the dry run")
        self.changes = changes


class TimedOut(ActionFailed):
    """The action took longer than its time limit; nothing was saved."""


def _flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, inner in value.items():
            out.update(_flatten(inner, f"{prefix}.{key}" if prefix else str(key)))
        return out
    return {prefix: value}


# Marks a value that didn't exist. None (JSON null) can't come from an agent, which
# may only send text or whole numbers, so no real value can be mistaken for it.
MISSING = None


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[Any]]:
    """Every value that changed, as {"path.to.value": [before, after]}."""
    a, b = _flatten(before), _flatten(after)
    return {path: [a.get(path, MISSING), b.get(path, MISSING)]
            for path in sorted(set(a) | set(b)) if a.get(path, MISSING) != b.get(path, MISSING)}


def _set_path(state: dict[str, Any], path: str, value: Any) -> None:
    *parents, leaf = path.split(".")
    node = state
    for key in parents:
        node = node.setdefault(key, {})
    if value is MISSING:
        node.pop(leaf, None)
    else:
        node[leaf] = value


@dataclass
class Execution:
    output: dict[str, Any]
    changes: dict[str, list[Any]]


class Executor:
    def __init__(self, env: MockEnvironment, key: bytes | None = None, audit: AuditLog | None = None):
        self.env = env
        self.audit = audit
        self._key = key or secrets.token_bytes(32)
        self._used: set[str] = set()

    # -- tickets -----------------------------------------------------------

    def _sign(self, action: str, params: dict[str, Any], nonce: str) -> str:
        msg = json.dumps({"a": action, "p": params, "n": nonce}, sort_keys=True).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue_ticket(self, action: str, params: dict[str, Any]) -> str:
        """Only the gateway calls this, after the policy (and a human, if needed) said yes."""
        nonce = secrets.token_hex(8)
        return f"{nonce}.{self._sign(action, params, nonce)}"

    def _check_ticket(self, action: str, params: dict[str, Any], ticket: str | None) -> None:
        if not ticket or "." not in ticket:
            raise Unauthorized("no ticket: the executor only runs what the gateway approved")
        nonce, sig = ticket.split(".", 1)
        if not hmac.compare_digest(sig, self._sign(action, params, nonce)):
            raise Unauthorized("ticket does not match this exact action and inputs")
        if nonce in self._used:
            raise Unauthorized("ticket was already used; each one runs once")
        self._used.add(nonce)

    # -- running -----------------------------------------------------------

    def _run_on_copy(self, action: str, params: dict[str, Any], timeout: float):
        before = self.env.state()
        work = copy.deepcopy(before)
        box: dict[str, Any] = {}

        def target() -> None:
            try:
                box["output"] = self.env.apply(action, dict(params), work)
            except Exception as exc:  # reported below, never saved
                box["error"] = exc

        # The action runs on a private copy in a worker thread. If it runs over
        # time we stop waiting; the copy is thrown away, so a stuck action can't
        # change anything even if it carries on in the background.
        worker = threading.Thread(target=target, daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            raise TimedOut(f"{action!r} ran longer than its {timeout:g}s limit; nothing was changed")
        if "error" in box:
            err = box["error"]
            raise err if isinstance(err, ActionFailed) else ActionFailed(f"{action!r} crashed: {err}")
        return before, work, box["output"]

    def dry_run(self, action: str, params: dict[str, Any], timeout: float = 5) -> dict[str, list[Any]]:
        """What the action would change, without saving anything. Needs no ticket."""
        before, after, _ = self._run_on_copy(action, params, timeout)
        return diff(before, after)

    def run(self, action: str, params: dict[str, Any], ticket: str | None, timeout: float = 5,
            expected: dict[str, list[Any]] | None = None) -> Execution:
        """Run for real. With `expected`, save only if the change is exactly that diff."""
        try:
            self._check_ticket(action, params, ticket)
        except Unauthorized as exc:
            if self.audit:
                self.audit.record("executor_refused", action=action, params=params, reason=str(exc))
            raise
        before, after, output = self._run_on_copy(action, params, timeout)
        changes = diff(before, after)
        if expected is not None and changes != expected:
            raise StateChanged(changes)
        self.env.save(after)
        return Execution(output=output, changes=changes)

    # -- undo --------------------------------------------------------------

    def undo(self, changes: dict[str, list[Any]]) -> dict[str, list[Any]]:
        """Put changed values back. Refuses if any of them changed again since."""
        state = self.env.state()
        current = _flatten(state)
        drifted = [p for p, (_, after) in changes.items() if current.get(p, MISSING) != after]
        if drifted:
            raise ActionFailed(f"can't undo safely: changed again since: {', '.join(drifted)}")
        for path, (before, _) in changes.items():
            _set_path(state, path, before)
        self.env.save(state)
        return {path: [after, before] for path, (before, after) in changes.items()}


def load_runs(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        runs = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ActionFailed(f"the record of past runs cannot be read: {exc}") from exc
    if not isinstance(runs, list) or not all(isinstance(run, dict) for run in runs):
        raise ActionFailed("the record of past runs cannot be read: it is not a list of runs")
    return runs


def save_runs(path: Path, runs: list[dict[str, Any]]) -> None:
    write_atomic(path, json.dumps(runs, indent=2) + "\n")
