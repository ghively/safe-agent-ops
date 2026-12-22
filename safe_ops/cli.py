"""Command line: run the demo, or drive the gateway step by step yourself.

State (the pretend environment, the approval queue and the audit trail) lives in
./.safe-ops/ unless you set SAFE_OPS_HOME or pass --home.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

from . import demo
from .audit import LOCK_SUFFIX, AuditError, AuditLog, default_head_path
from .environment import ActionFailed
from .gateway import LOCK_FILE, Gateway
from .policy import DEFAULT_POLICY, Policy, PolicyError


def _params(policy: Policy, action: str, pairs: list[str]) -> dict:
    """Turn key=value words into inputs. Only inputs with a numeric limit become numbers, so version=007 stays text."""
    rule = policy.actions.get(action)
    numeric = rule.limits if rule else {}
    out = {}
    for pair in pairs:
        if "=" not in pair:
            raise SystemExit(f"inputs look like key=value, got {pair!r}")
        key, value = pair.split("=", 1)
        out[key] = int(value) if key in numeric and re.fullmatch(r"-?[0-9]{1,9}", value) else value
    return out


AUDIT_FILE = "audit.jsonl"
STATE_FILES = ("environment.json", AUDIT_FILE, "approvals.json", "runs.json", LOCK_FILE, AUDIT_FILE + LOCK_SUFFIX)


def _reset(home: Path) -> int:
    """Delete only the files this tool writes, never a whole folder it didn't make.

    `--home ~ reset` must not be able to wipe someone's home directory. The saved
    audit head goes too, or the next trail would be checked against the old one.
    """
    head = default_head_path(home / AUDIT_FILE)
    if not home.exists():
        if head.exists():
            head.unlink()
            print(f"cleared the saved audit head of {home}, whose folder was already gone")
        else:
            print(f"nothing to clear at {home}")
        return 0
    if not home.is_dir():
        print(f"refusing to reset: {home} is not a folder")
        return 2
    strangers = sorted(p.name for p in home.iterdir() if p.name not in STATE_FILES)
    if strangers:
        print(f"refusing to reset: {home} holds files this tool didn't make: {', '.join(strangers[:5])}")
        return 2
    ok, why = AuditLog(home / AUDIT_FILE).verify()
    if not ok:
        print(f"warning: the audit trail being cleared did not pass its check: {why}")
    for name in STATE_FILES:
        (home / name).unlink(missing_ok=True)
    home.rmdir()
    head.unlink(missing_ok=True)
    print(f"cleared {home} and its saved audit head")
    return 0


def _print(result) -> int:
    print(json.dumps({k: v for k, v in {
        "status": result.status,
        "message": result.message,
        "risk": result.decision.risk if result.decision else None,
        "request_id": result.request_id,
        "output": result.output,
        "run_id": result.run_id,
        "changes": result.changes,
    }.items() if v is not None}, indent=2))
    return 0 if result.status in ("executed", "waiting_for_approval") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m safe_ops", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", default=str(DEFAULT_POLICY), help="policy file (default: policy.toml)")
    parser.add_argument("--home", default=os.environ.get("SAFE_OPS_HOME", ".safe-ops"),
                        help="where state is kept (default: ./.safe-ops)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="run the full walkthrough in a throwaway folder")
    d.add_argument("--interactive", action="store_true", help="you decide the approval yourself")

    c = sub.add_parser("check", help="what the policy would decide and what would change; runs nothing")
    c.add_argument("agent")
    c.add_argument("action")
    c.add_argument("inputs", nargs="*", metavar="key=value")

    r = sub.add_parser("request", help="send a request through the gateway as an agent")
    r.add_argument("agent")
    r.add_argument("action")
    r.add_argument("inputs", nargs="*", metavar="key=value")

    sub.add_parser("pending", help="list requests waiting for a human")

    a = sub.add_parser("approve", help="approve a waiting request")
    a.add_argument("request_id")
    a.add_argument("--as", dest="who", required=True, help="your approver name")

    n = sub.add_parser("deny", help="deny a waiting request")
    n.add_argument("request_id")
    n.add_argument("--as", dest="who", required=True)
    n.add_argument("--note", default="")

    u = sub.add_parser("undo", help="put back what one run changed (approvers only)")
    u.add_argument("run_id")
    u.add_argument("--as", dest="who", required=True)

    sub.add_parser("runs", help="list everything that ran, and what it changed")

    au = sub.add_parser("audit", help="print the audit trail")
    au.add_argument("--verify", action="store_true", help="only check that nobody edited it")
    au.add_argument("--expect-head", metavar="SEQ:HASH",
                    help="a head printed earlier; also catches lines cut off the end")

    sub.add_parser("state", help="print the pretend environment")
    sub.add_parser("policy", help="summarize the policy file")
    sub.add_parser("reset", help="wipe state and start fresh")

    args = parser.parse_args(argv)

    try:
        policy = Policy.load(args.policy)
    except PolicyError as exc:
        print(f"policy error: {exc}")
        return 2

    if args.cmd == "demo":
        return demo.run(args.policy, interactive=args.interactive)

    if args.cmd == "policy":
        print(f"{'action':<18} {'risk':<10} description")
        for rule in policy.actions.values():
            print(f"{rule.name:<18} {rule.risk:<10} {rule.description}")
        print("\nagents:", ", ".join(f"{a} ({r})" for a, r in policy.agents.items()))
        print("environments:", ", ".join(f"{e} (+{n} tier)" for e, n in policy.environments.items()))
        print("approvers:", ", ".join(sorted(policy.approvers)),
              f"(a yes expires after {policy.approval_ttl_minutes} min)")
        return 0

    try:
        if args.cmd == "reset":
            return _reset(Path(args.home))
        return _command(Gateway(policy, Path(args.home)), args)
    except (AuditError, ActionFailed) as exc:
        print(f"refused: {exc}")
        return 2


def _command(gw: Gateway, args: argparse.Namespace) -> int:

    if args.cmd == "check":
        print(json.dumps(gw.preview(args.agent, args.action, _params(gw.policy, args.action, args.inputs)), indent=2))
        return 0
    if args.cmd == "undo":
        return _print(gw.undo(args.run_id, args.who))
    if args.cmd == "runs":
        from .executor import load_runs
        for run in load_runs(gw.runs_path):
            undone = f"  (undone by {run['undone_by']})" if run["undone_by"] else ""
            print(f"{run['id']}  {run['agent']} -> {run['action']}  changed: {json.dumps(run['changes'])}{undone}")
        return 0

    if args.cmd == "request":
        return _print(gw.submit(args.agent, args.action, _params(gw.policy, args.action, args.inputs)))
    if args.cmd == "approve":
        return _print(gw.approve(args.request_id, args.who))
    if args.cmd == "deny":
        return _print(gw.deny(args.request_id, args.who, args.note))
    if args.cmd == "pending":
        items = gw.approvals.pending()
        if not items:
            print("nothing waiting")
        for req in items:
            # Agent text is quoted, so it can't pass for the gateway's own words.
            inputs = " ".join(f"{k}={json.dumps(v)}" for k, v in req.params.items())
            print(f"{req.id}  {req.agent} -> {req.action} {inputs}  (expires {req.expires_at})")
            print(f"         would change: {json.dumps(req.preview)}")
        return 0
    if args.cmd == "audit":
        ok, msg = gw.audit.verify(args.expect_head)
        if not args.verify:
            try:
                for entry in gw.audit.entries():
                    print(json.dumps(entry, sort_keys=True))
            except ValueError:
                print("the entries can't be listed because the file is damaged")
        print(f"verify: {'OK' if ok else 'BROKEN'}, {msg}")
        if ok:
            print(f"head: {gw.audit.head()}  (also saved outside the audit folder; verify checks against it)")
        return 0 if ok else 1
    if args.cmd == "state":
        print(json.dumps(gw.env.state(), indent=2))
        return 0
    return 1
