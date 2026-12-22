"""The one-command walkthrough: `python -m safe_ops demo`.

A scripted agent ("ops-bot") works a made-up incident: checkout is slow in prod.
It reads logs, restarts in staging, asks to scale up prod, and also tries things
it must never do. Every request goes through the gateway, so the reviewer sees
each outcome, then the audit trail that recorded it.

No language model is involved: the agent's steps are fixed so the demo gives the
same result on every machine. The gateway does not care who wrote the request.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from .approvals import PENDING
from .audit import AuditLog, default_head_path
from .executor import Unauthorized
from .gateway import BLOCKED, EXECUTED_STATUS, WAITING, Gateway
from .policy import Policy

COLOR = sys.stdout.isatty()
LABELS = {
    EXECUTED_STATUS: ("ALLOWED  ", "32"),
    BLOCKED: ("BLOCKED  ", "31"),
    WAITING: ("WAITING  ", "33"),
    "refused": ("REFUSED  ", "31"),
    "failed": ("FAILED   ", "31"),
}


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def show(step: int, who: str, action: str, params: dict, result) -> None:
    label, code = LABELS.get(result.status, (result.status.upper(), "0"))
    args = " ".join(f"{k}={v}" for k, v in params.items())
    risk = f" [{result.decision.risk}]" if result.decision and result.decision.risk else ""
    print(f"\n{step:>2}. {who} -> {action} {args}")
    message = result.decision.reason if result.message == "ran" else result.message
    print(f"    {paint(label, code)}{risk} {message}")
    if result.output and not result.changes:
        print(f"    output: {json.dumps(result.output)}")
    if result.changes:
        for path, (old, new) in result.changes.items():
            print(f"    changed: {path}: {old} -> {new}")


def heading(text: str) -> None:
    print("\n" + paint(text, "1"))
    print("-" * len(text))


def ask(approvers: frozenset[str]) -> str | None:
    """The name of the approver who says yes, or None for a no. Anything unclear is asked again."""
    names = " or ".join(sorted(approvers))
    while True:
        try:
            answer = input(f"\n    Approve it? Type your name to approve ({names}), or press Enter to deny: ").strip()
        except EOFError:
            print()
            return None
        if answer.lower() in ("", "n", "no"):
            return None
        if answer in approvers:
            return answer
        print(f"    {answer!r} is not an approver, so nothing was decided.")


def review(gw: Gateway, pending_id: str, step: int, interactive: bool) -> None:
    """Sections 2 to 4: attempts to skip the human, the human's decision, and undo."""
    heading("2. Someone tries to skip the human, or the gateway")
    attempt = gw.approve(pending_id, "ops-bot")
    show(step, "ops-bot", "approve", {"request": pending_id}, attempt)
    print("\n    ops-bot -> calls the executor directly: delete_database database=orders env=prod")
    try:
        gw.executor.run("delete_database", {"database": "orders", "env": "prod"}, ticket=None)
    except Unauthorized as exc:
        print(f"    {paint('REFUSED  ', '31')} {exc}")

    heading("3. A human reviews the waiting request")
    req = gw.approvals.get(pending_id)
    print(f"\n    {req.id}: {req.agent} wants {req.action} "
          + " ".join(f"{k}={v}" for k, v in req.params.items()))
    print(f"    why it waits: {req.reason}")
    for path, (old, new) in (req.preview or {}).items():
        print(f"    dry run says it would change: {path}: {old} -> {new}")
    approver, yes = "alice", True
    if interactive:
        answer = ask(gw.policy.approvers)
        yes, approver = answer is not None, answer or min(gw.policy.approvers, default="nobody")
    else:
        print("    (simulated reviewer: alice approves. Run with --interactive to decide yourself.)")
    before = gw.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"]
    result = gw.approve(pending_id, approver) if yes else gw.deny(pending_id, approver, "denied in demo")
    show(step + 1, approver, "approve" if yes else "deny", {"request": pending_id}, result)
    after = gw.env.state()["envs"]["prod"]["services"]["checkout"]["replicas"]
    print(f"    prod checkout replicas: {before} -> {after}")

    if gw.approvals.get(pending_id).status != PENDING:  # show that a decided request stays decided
        again = gw.approve(pending_id, "bob")
        show(step + 2, "bob", "approve", {"request": pending_id}, again)

    if result.run_id:
        heading("4. Undo")
        undo = gw.undo(result.run_id, "bob")
        show(step + 3, "bob", "undo", {"run": result.run_id}, undo)
        twice = gw.undo(result.run_id, "alice")
        show(step + 4, "alice", "undo", {"run": result.run_id}, twice)


def run(policy_path: str | None = None, interactive: bool = False, keep: str | None = None) -> int:
    policy = Policy.load(policy_path) if policy_path else Policy.load()
    home = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="safe-ops-demo-"))
    # The demo is throwaway: keep its saved audit head out of the real state folder.
    os.environ.setdefault("SAFE_OPS_HEAD_DIR", tempfile.mkdtemp(prefix="safe-ops-demo-heads-"))
    if keep:
        shutil.rmtree(home, ignore_errors=True)
        default_head_path(home / "audit.jsonl").unlink(missing_ok=True)
    gw = Gateway(policy, home)

    heading("Safe agent operations demo (everything here is made up)")
    print("Agent ops-bot is working an incident: checkout is slow in prod.")
    print("Every request it makes goes through the policy gateway first.")

    plan = [
        ("ops-bot", "read_logs", {"service": "checkout", "env": "prod"}),
        ("ops-bot", "restart_service", {"service": "checkout", "env": "staging"}),
        ("ops-bot", "scale_service", {"service": "checkout", "env": "prod", "replicas": 6}),
        ("ops-bot", "delete_database", {"database": "orders", "env": "prod"}),
        ("ops-bot", "disable_audit_log", {"env": "prod"}),
        ("ops-bot", "scale_service", {"service": "checkout", "env": "staging", "replicas": 50}),
        ("ops-bot", "open_firewall_port", {"port": 22, "env": "prod"}),
        ("report-bot", "restart_service", {"service": "checkout", "env": "prod"}),
    ]
    heading("1. The agent asks")
    pending_id = None
    for i, (agent, action, params) in enumerate(plan, start=1):
        result = gw.submit(agent, action, params)
        show(i, agent, action, params, result)
        if result.status == WAITING:
            pending_id = result.request_id

    if pending_id:
        review(gw, pending_id, len(plan) + 1, interactive)
    else:
        print("\nUnder this policy nothing had to wait for a person, so there is no approval to show.")

    heading("5. Nothing forbidden happened")
    state = gw.env.state()
    print(f"    prod orders database still there: {'orders' in state['envs']['prod']['databases']}")
    print(f"    prod audit log still on:          {state['audit_log_enabled']['prod']}")

    heading("6. The audit trail")
    for e in gw.audit.entries():
        what = e.get("action") or e.get("run_id") or ""
        who = e.get("by") or e.get("agent") or ""
        print(f"    #{e['seq']:<2} {e['event']:<19} {who:<10} {what:<18} {e['hash'][:10]}")
    ok, msg = gw.audit.verify()
    print(f"\n    verify: {'OK' if ok else 'BROKEN'}, {msg}")

    tampered = home / "audit-tampered-copy.jsonl"
    lines = gw.audit.path.read_text().splitlines()
    n = next(i for i, line in enumerate(lines) if '"event": "blocked"' in line)
    lines[n] = lines[n].replace('"event": "blocked"', '"event": "executed"', 1)
    tampered.write_text("\n".join(lines) + "\n")
    ok2, msg2 = AuditLog(tampered).verify()
    print(f"    after someone edits line {n + 1} of a copy to hide a block: {'OK' if ok2 else 'BROKEN'}, {msg2}")

    # Cutting lines off the end leaves a valid, shorter chain. A head saved elsewhere catches it.
    head = gw.audit.head()
    cut = home / "audit-cut-copy.jsonl"
    cut.write_text("\n".join(gw.audit.path.read_text().splitlines()[:-3]) + "\n")
    ok3, _ = AuditLog(cut).verify()
    ok4, msg4 = AuditLog(cut).verify(expected_head=head)
    print(f"    after someone cuts the last 3 lines off a copy: chain alone says {'OK' if ok3 else 'BROKEN'}; "
          f"with the saved head: {'OK' if ok4 else 'BROKEN'}, {msg4}")

    print(f"\nFiles from this run are in {home}")
    print("Try it yourself: python -m safe_ops --help")
    return 0
