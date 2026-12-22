"""The gateway: the only door between an agent and the environment.

Agents never call the environment directly. They call `Gateway.submit()`, which
checks the policy, writes the audit trail, and then runs, blocks or queues the
request. Humans call `approve()` or `deny()` on queued requests.
"""

from __future__ import annotations

import fcntl
import functools
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .approvals import APPROVED, DENIED, EXECUTED, EXPIRED, FAILED, PENDING, ApprovalRequest, ApprovalStore, fingerprint
from .audit import AuditError, AuditLog
from .environment import ActionFailed, MockEnvironment
from .executor import Executor, load_runs, save_runs
from .policy import Decision, Outcome, Policy, decide

# UNRECORDED: the change was made, but writing it down afterwards failed. It is not
# "failed", because that would tell the caller nothing changed.
EXECUTED_STATUS, BLOCKED, WAITING, FAILED_STATUS, REFUSED, UNRECORDED = (
    "executed", "blocked", "waiting_for_approval", "failed", "refused", "executed_not_recorded",
)


def _locked(method):
    """One gateway operation at a time per state folder, across processes.

    Without this, two parallel approves can both see "pending" and both run, and
    two writers can interleave lines in the audit trail.
    """
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with open(self.lock_path, "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                return method(self, *args, **kwargs)
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
    return wrapper


LOCK_FILE = "gateway.lock"


@dataclass
class Result:
    status: str
    message: str
    decision: Decision | None = None
    request_id: str | None = None
    output: dict[str, Any] | None = None
    run_id: str | None = None
    changes: dict[str, list[Any]] | None = None


class Gateway:
    def __init__(self, policy: Policy, home: str | Path,
                 clock: Callable[[], datetime] | None = None):
        home = Path(home)
        self.policy = policy
        self.clock = clock or (lambda: datetime.now(UTC))
        self.env = MockEnvironment(home / "environment.json")
        self.audit = AuditLog(home / "audit.jsonl", clock=self.clock)
        self.approvals = ApprovalStore(home / "approvals.json")
        self.executor = Executor(self.env, audit=self.audit)
        self.runs_path = home / "runs.json"
        self.lock_path = home / LOCK_FILE

    # -- agent side --------------------------------------------------------

    @_locked
    def submit(self, agent: str, action: str, params: dict[str, Any]) -> Result:
        decision = decide(self.policy, agent, action, params)
        # The decision holds a cleaned copy of the request: a malformed one is logged
        # by type, so even hostile input can't break the audit line.
        agent, action, params = decision.agent, decision.action, decision.params
        base = {"agent": agent, "action": action, "params": params, "risk": decision.risk}

        if decision.outcome is Outcome.DENY:
            self.audit.record("blocked", **base, reason=decision.reason)
            return Result(BLOCKED, decision.reason, decision)

        if decision.outcome is Outcome.NEEDS_APPROVAL:
            # Show the human exactly what would change. Don't queue something that can't work.
            try:
                preview = self.executor.dry_run(action, params, self._timeout(action))
            except ActionFailed as exc:
                self.audit.record("failed", **base, error=f"dry run: {exc}")
                return Result(FAILED_STATUS, f"dry run failed, so it was not queued: {exc}", decision)
            now = self.clock()
            req = self.approvals.add(
                preview=preview,
                agent=agent, action=action, params=params, risk=decision.risk,
                reason=decision.reason, fingerprint=fingerprint(agent, action, params),
                created_at=now.isoformat(timespec="seconds"),
                expires_at=(now + timedelta(minutes=self.policy.approval_ttl_minutes)).isoformat(timespec="seconds"),
            )
            self.audit.record("approval_requested", **base, request_id=req.id, reason=decision.reason)
            return Result(WAITING, f"queued as {req.id}; a human must approve it", decision, req.id)

        return self._execute(base, decision)

    @_locked
    def preview(self, agent: str, action: str, params: dict[str, Any]) -> dict[str, Any]:
        """What the policy would decide, and what would change. Runs nothing."""
        decision = decide(self.policy, agent, action, params)
        out: dict[str, Any] = {"outcome": decision.outcome.value, "risk": decision.risk,
                               "reasons": list(decision.reasons)}
        if decision.outcome is not Outcome.DENY:  # forbidden or unpermitted work is never even simulated
            try:
                out["would_change"] = self.executor.dry_run(action, params, self._timeout(action))
            except ActionFailed as exc:
                out["would_fail"] = str(exc)
        return out

    # -- human side --------------------------------------------------------

    @_locked
    def approve(self, request_id: str, approver: str) -> Result:
        req, problem = self._check_reviewable(request_id, approver)
        if problem:
            return problem

        if fingerprint(req.agent, req.action, req.params) != req.fingerprint:
            self._close(req, FAILED, approver, "request was changed after it was made")
            self.audit.record("approval_refused", request_id=req.id, by=approver,
                              reason="request was changed after it was made")
            return Result(REFUSED, "request was changed after it was made; it will not run", request_id=req.id)

        # The policy may have changed since the request was queued. Check again.
        decision = decide(self.policy, req.agent, req.action, req.params)
        if decision.outcome is Outcome.DENY:
            self._close(req, DENIED, approver, f"policy now denies it: {decision.reason}")
            self.audit.record("approval_refused", request_id=req.id, by=approver, reason=decision.reason)
            return Result(REFUSED, f"the policy now denies this: {decision.reason}", decision, req.id)

        # The approver said yes to the dry run the queue showed. If the state has moved
        # since (another request ran first), that yes no longer describes what would
        # happen. The request is closed rather than given a new preview: a preview
        # rewritten here would be one no other approver was shown, so their next yes
        # would run it. The agent asks again, and the new request shows the new diff.
        # The executor checks the same diff once more before it saves anything.
        base = {"agent": req.agent, "action": req.action, "params": req.params, "risk": req.risk}
        try:
            now = self.executor.dry_run(req.action, req.params, self._timeout(req.action))
        except ActionFailed as exc:
            self.audit.record("failed", **base, request_id=req.id, error=f"dry run: {exc}")
            self._close(req, FAILED, approver, f"dry run failed: {exc}")
            return Result(FAILED_STATUS, f"dry run failed, so it did not run: {exc}", decision, req.id)
        if now != req.preview:
            reason = "the state changed since the dry run was shown; it was not run"
            self.audit.record("approval_refused", request_id=req.id, by=approver, reason=reason,
                              shown=req.preview, now=now)
            self._close(req, FAILED, approver, reason)
            return Result(REFUSED, f"{reason}. It would now change what is listed below; "
                          f"the agent must ask again", decision, req.id, changes=now)

        self.audit.record("approved", request_id=req.id, by=approver,
                          agent=req.agent, action=req.action, params=req.params)
        self._close(req, APPROVED, approver, None)
        result = self._execute(base, decision, request_id=req.id, expected=req.preview)
        if result.status == EXECUTED_STATUS:
            result.message = f"approved by {approver}, then ran exactly the request that was queued"
        result.request_id = req.id
        ran = result.status in (EXECUTED_STATUS, UNRECORDED)
        req.status = EXECUTED if ran else FAILED
        try:
            self.approvals.update(req)
        except (OSError, ValueError) as exc:  # the saved status stays "approved", so it still can't run again
            if ran:
                result.status = UNRECORDED
                result.message = f"the change was made, but recording it failed: {exc}"
        return result

    @_locked
    def deny(self, request_id: str, approver: str, note: str = "") -> Result:
        req, problem = self._check_reviewable(request_id, approver)
        if problem:
            return problem
        self._close(req, DENIED, approver, note or None)
        self.audit.record("denied_by_human", request_id=req.id, by=approver,
                          agent=req.agent, action=req.action, note=note)
        return Result(REFUSED, f"{req.id} denied by {approver}", request_id=req.id)

    # -- internals ---------------------------------------------------------

    def _check_reviewable(self, request_id: str, approver: str) -> tuple[ApprovalRequest | None, Result | None]:
        req = self.approvals.get(request_id)

        def refuse(msg: str) -> tuple[None, Result]:
            self.audit.record("approval_refused", request_id=request_id, by=approver, reason=msg)
            return None, Result(REFUSED, msg, request_id=request_id)

        if req is None:
            return refuse(f"no request {request_id!r}")
        if approver == req.agent:
            return refuse(f"{approver!r} made this request and cannot approve its own request")
        if approver not in self.policy.approvers:
            return refuse(f"{approver!r} is not an approver")
        if req.status != PENDING:
            return refuse(f"{req.id} is already {req.status}; a yes is good only once")
        if self.clock() > datetime.fromisoformat(req.expires_at):
            self._close(req, EXPIRED, None, "expired before anyone approved it")
            return refuse(f"{req.id} expired at {req.expires_at}; the agent must ask again")
        return req, None

    @_locked
    def undo(self, run_id: str, approver: str) -> Result:
        """Put back what one run changed. Approvers only, once, and only if nothing changed it since."""
        def refuse(msg: str) -> Result:
            self.audit.record("undo_refused", run_id=run_id, by=approver, reason=msg)
            return Result(REFUSED, msg, run_id=run_id)

        if approver not in self.policy.approvers:
            return refuse(f"{approver!r} is not an approver, so cannot undo")
        try:
            runs = load_runs(self.runs_path)
        except ActionFailed as exc:
            return refuse(str(exc))
        run = next((r for r in runs if r["id"] == run_id), None)
        if run is None:
            return refuse(f"no run {run_id!r}")
        if run.get("undone_by"):
            return refuse(f"{run_id} was already undone by {run['undone_by']}")
        if not run["changes"]:
            return refuse(f"{run_id} changed nothing, so there is nothing to undo")
        rule = self.policy.actions.get(run["action"])
        if rule is not None and not rule.reversible:
            # Putting a counter back doesn't un-restart a service or bring back an old
            # secret. Pretending otherwise would give the approver false comfort.
            return refuse(f"{run['action']!r} can't be undone: the policy marks it as not reversible")
        self.audit.record("undoing", run_id=run_id, by=approver, action=run["action"])
        try:
            reverted = self.executor.undo(run["changes"])
        except ActionFailed as exc:
            return refuse(str(exc))
        run["undone_by"] = approver
        problem = self._write_down(runs, "undone", run_id=run_id, by=approver, action=run["action"], changes=reverted)
        if problem:
            return Result(UNRECORDED, f"{run_id} was undone, but recording it failed: {problem}",
                          run_id=run_id, changes=reverted)
        return Result(EXECUTED_STATUS, f"{run_id} undone by {approver}", run_id=run_id, changes=reverted)

    def _write_down(self, runs: list[dict[str, Any]], event: str, **fields: Any) -> str | None:
        """Record a change that was already made, in both places. Returns what went wrong, never raises."""
        problems = []
        try:
            save_runs(self.runs_path, runs)
        except OSError as exc:
            problems.append(f"the record of past runs cannot be written: {exc}")
        try:
            self.audit.record(event, **fields)
        except AuditError as exc:
            problems.append(str(exc))
        return "; ".join(problems) or None

    def _timeout(self, action: str) -> float:
        rule = self.policy.actions.get(action)
        return rule.timeout_seconds if rule else 5.0

    def _close(self, req: ApprovalRequest, status: str, who: str | None, note: str | None) -> None:
        req.status = status
        req.decided_by = who
        req.decided_at = self.clock().isoformat(timespec="seconds")
        req.note = note
        self.approvals.update(req)

    def _execute(self, base: dict[str, Any], decision: Decision, request_id: str | None = None,
                 expected: dict[str, list[Any]] | None = None) -> Result:
        extra = {"request_id": request_id} if request_id else {}
        action, params = base["action"], base["params"]
        # Log the intent first. If the trail can't be written, nothing runs: a change
        # with no record of it is worse than a refused one.
        try:
            self.audit.record("executing", **base, **extra)
        except AuditError as exc:
            return Result(FAILED_STATUS, f"{exc}; refused to run without a record (nothing was changed)",
                          decision, request_id)
        # Read the record of past runs now: finding it damaged after the change would be too late.
        try:
            runs = load_runs(self.runs_path)
        except ActionFailed as exc:
            self.audit.record("failed", **base, **extra, error=str(exc))
            return Result(FAILED_STATUS, f"{exc} (nothing was changed)", decision, request_id)
        # The ticket is how the executor knows the policy (and a human, if needed) said yes.
        ticket = self.executor.issue_ticket(action, params)
        try:
            done = self.executor.run(action, params, ticket, self._timeout(action), expected=expected)
        except Exception as exc:  # whatever went wrong, it is logged; the copy-first run saved nothing
            self.audit.record("failed", **base, **extra, error=str(exc) or type(exc).__name__)
            return Result(FAILED_STATUS, f"{exc} (nothing was changed)", decision, request_id)
        run_id = f"RUN-{len(runs) + 1:04d}"
        runs.append({"id": run_id, "agent": base["agent"], "action": action, "params": params,
                     "request_id": request_id, "changes": done.changes, "undone_by": None})
        problem = self._write_down(runs, "executed", **base, **extra, run_id=run_id,
                                   output=done.output, changes=done.changes)
        if problem:
            return Result(UNRECORDED, f"the change was made, but recording it failed: {problem}",
                          decision, request_id, done.output, run_id, done.changes)
        return Result(EXECUTED_STATUS, "ran", decision, request_id, done.output, run_id, done.changes)
