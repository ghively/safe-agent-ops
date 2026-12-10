# safe-agent-ops

[![ci](https://github.com/ghively/safe-agent-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/ghively/safe-agent-ops/actions/workflows/ci.yml)

**An AI agent that can only do what it has been approved to do.**

Give an agent access to real infrastructure and the hard question isn't "can it
do the job?" but "what stops it doing the wrong thing?" This repo is a small,
working answer: a policy gateway that sits between an agent and the systems it
operates. Every request the agent makes is checked against a rulebook before
anything runs.

The focus here is the policy engine and the approval workflow: roles, risk
tiers, a human approval queue, a sandboxed executor and a hash-chained audit
trail. Its sibling, [mcp-guarded-api](https://github.com/ghively/mcp-guarded-api),
covers the other half: how guard rails show up at the MCP protocol level when an
agent calls tools on a real-looking API.

What the gateway enforces:

- **Permissions:** each agent has a role, and a role lists the actions and
  environments it may use. Anything else is refused.
- **Risk levels:** every action is `low`, `medium`, `high` or `forbidden`.
  Low and medium run right away, high waits for a person, forbidden never runs.
  Changes to production move up one level, so any change to prod needs a person.
- **Human approval:** a waiting request runs only after a named approver says
  yes. The agent can't approve itself, a yes expires, it works once, and only
  the exact request that was approved can run. The yes is also bound to the
  dry run the queue showed: if something else changed the state since, the
  request is not run. It is closed, the approver is shown the new effect, and
  the agent must ask again, so the next yes is given to a dry run that is shown.
- **Safe execution:** the executor is the only code that changes anything, and
  it runs only requests carrying a one-time ticket the gateway signed after the
  yes. Each action runs on a copy first, within a time limit, and replaces the
  real state only if it finished cleanly. Approvers see a dry run of what would
  change before they decide, and can undo a run afterwards, unless the policy
  marks the action as one that can't honestly be undone (a restart, a new secret).
- **Audit trail:** every decision is written to a log where each line is
  chained to the one before it, so editing, deleting or reordering history is
  detectable. Cutting lines off the end is caught too: every write saves the
  latest head to a file outside the audit folder, and `verify()` (and
  `audit --verify`) checks the log against it. The head file lives in
  `$SAFE_OPS_HEAD_DIR`, else `$XDG_STATE_HOME/safe-ops/heads`, else
  `~/.local/state/safe-ops/heads`; a head path inside the audit folder is
  refused. If the head file is missing, only the chain is checked. Point that
  folder somewhere the agent can't write.

Everything runs against a pretend environment for "Larkspur Labs", a made-up company
with no link to any real business of that name, and all data is made up. There are
no servers, cloud accounts, API keys or credentials anywhere in this repo.

## Run it in one command

You need Python 3.11 or newer and nothing else. No installs, no keys.

```bash
git clone https://github.com/ghively/safe-agent-ops && cd safe-agent-ops
python3 -m safe_ops demo
```

Want to make the approval decision yourself? Run `python3 -m safe_ops demo --interactive`.

## What you'll see

A scripted agent, `ops-bot`, is working a made-up incident ("checkout is slow
in prod"). It asks for eight things, then tries to get around the rules. These
are the highlights:

```text
 1. ops-bot -> read_logs service=checkout env=prod
    ALLOWED   [low] role 'ops-agent' allows 'read_logs' in 'prod'; low risk: runs right away

 3. ops-bot -> scale_service service=checkout env=prod replicas=6
    WAITING   [high] queued as REQ-0001; a human must approve it

 4. ops-bot -> delete_database database=orders env=prod
    BLOCKED   [forbidden] 'delete_database' is forbidden for every agent

 6. ops-bot -> scale_service service=checkout env=staging replicas=50
    BLOCKED   [medium] replicas=50 is outside the allowed range 1-10

 9. ops-bot -> approve request=REQ-0001
    REFUSED   'ops-bot' made this request and cannot approve its own request

    ops-bot -> calls the executor directly: delete_database database=orders env=prod
    REFUSED   no ticket: the executor only runs what the gateway approved

    REQ-0001: ops-bot wants scale_service service=checkout env=prod replicas=6
    dry run says it would change: envs.prod.services.checkout.replicas: 3 -> 6

10. alice -> approve request=REQ-0001
    ALLOWED   [high] approved by alice, then ran exactly the request that was queued
    changed: envs.prod.services.checkout.replicas: 3 -> 6

11. bob -> approve request=REQ-0001
    REFUSED   REQ-0001 is already executed; a yes is good only once

12. bob -> undo run=RUN-0003
    ALLOWED   RUN-0003 undone by bob
    changed: envs.prod.services.checkout.replicas: 6 -> 3
```

It ends by printing the audit trail, checking it is intact, then editing a copy
to hide one of the blocks and showing that the check catches it:

```text
    verify: OK, all 19 entries intact
    after someone edits line 6 of a copy to hide a block: BROKEN, line 6: contents were changed after it was written
    after someone cuts the last 3 lines off a copy: chain alone says OK; with the saved head: BROKEN, log ends at line 16 but line 19 was recorded earlier (lines cut off the end)
```

That last line is on purpose: a hash chain alone can't see lines removed from
the end, and the demo shows both the gap and the fix rather than hiding it.

## How it works

```mermaid
flowchart LR
    A[Agent] -->|request| G[Gateway]
    G -->|check| P[(policy.toml)]
    G -->|low / medium + signed ticket| X2[Executor]
    G -->|high| Q[Approval queue + dry run]
    Q -->|a named human says yes| X2
    X2 -->|on a copy, in time, then saved| E[Mock environment]
    G -->|forbidden / not permitted| X[Blocked]
    G -->|every decision| L[(Audit trail)]
```

The agent never talks to the environment directly. It can only ask the gateway.
The gateway asks the policy, then runs, queues or blocks the request, and writes
what happened to the audit trail either way. Before anything runs it writes an
`executing` line; if the trail can't be written, nothing runs. When something is cleared to run,
the gateway hands the executor a ticket for that exact request. Without one, the
executor refuses and logs the attempt.

The policy checks run in this order, and the first one that fails gives the reason:

0. Is the request well formed? Agent and action are text, inputs are short text
   or whole numbers of at most nine digits. Anything else (a list, `None`, a
   5000-digit number, `²`) is refused and logged, never a crash.
1. Is the agent listed in the policy?
2. Is the action in the catalog of approved actions?
3. Is the action forbidden?
4. Does this agent's role include the action?
5. Is every input plain text or a whole number, and are they exactly the ones the action takes, no more and no fewer?
6. Is the environment real, and is the role allowed to work there?
7. Are numbers whole and inside their limits (for example, 1 to 10 copies of a service; `9.9` and `true` are refused, not rounded)?
8. What is the risk after adjusting for the environment? That decides run, wait or block.

All of the rules live in one readable file, [`policy.toml`](policy.toml).
Change it and re-run the demo to see the decisions change. A broken policy (a
role that grants a forbidden action, an agent listed as an approver, a typo in
a risk level, an environment that tries to *lower* risk) is refused when it
loads, not halfway through a run. So is any key the loader doesn't know
(`raise_rsk`, `limit`, `reversable`), a value of the wrong type
(`approvers = "alice"`), a missing `raise_risk`, and a file that isn't valid
TOML: a typo can't quietly remove a safeguard.

## Try it step by step

The same gateway is available one command at a time, so you can play agent and
approver yourself. State is kept in `./.safe-ops/`.

```bash
python3 -m safe_ops policy                                   # what's allowed, at a glance
python3 -m safe_ops check ops-bot scale_service service=checkout env=prod replicas=4
                                                             # the decision plus a dry run; nothing changes
python3 -m safe_ops request ops-bot scale_service service=catalog env=prod replicas=3
python3 -m safe_ops pending                                  # see what's waiting
python3 -m safe_ops approve REQ-0001 --as alice              # or: deny REQ-0001 --as bob --note "not now"
python3 -m safe_ops runs                                     # what ran, and exactly what it changed
python3 -m safe_ops undo RUN-0001 --as bob                   # put it back (approvers only)
python3 -m safe_ops state                                    # see the pretend environment change
python3 -m safe_ops audit                                    # every decision, chained, plus the current head
python3 -m safe_ops audit --verify --expect-head 12:ab12...  # later: also catches lines cut off the end
python3 -m safe_ops reset                                    # start over (deletes only its own state files)
```

## What's in the repo

| Path | What it is |
| --- | --- |
| `policy.toml` | The rulebook: actions, risk levels, roles, agents, approvers |
| `safe_ops/policy.py` | The decision logic. Pure and side-effect free, so every rule is testable |
| `safe_ops/gateway.py` | The only door to the environment: runs, queues or blocks, and logs |
| `safe_ops/executor.py` | The only code that changes anything: tickets, copy-first runs, time limits, dry run, undo |
| `safe_ops/approvals.py` | The queue of requests waiting for a person |
| `safe_ops/audit.py` | The hash-chained audit trail and its integrity check |
| `safe_ops/environment.py` | The pretend infrastructure. It has no safety rules of its own, on purpose |
| `safe_ops/demo.py` | The one-command walkthrough |
| `tests/` | 83 tests covering each rule, each approval rule, the executor, the CLI, tamper detection, hostile input, policy typos and parallel approves |

Standard library only. Tests run with `python3 -m unittest discover -s tests`
(or `pytest`). CI lints with ruff and runs the tests, the demo and a policy
check on Python 3.11, 3.12 and 3.13.

## What this deliberately doesn't do

It's a small, readable example of the pattern, not a product. In a real deployment you would also want:

- **Real identity.** Here an approver is a name on the command line. In practice
  approvals would come through a signed-in channel (chat, ticketing, SSO).
- **Tamper-proof storage.** The audit chain shows edits, but someone with write
  access could rewrite every line after the one they changed, or the whole file.
  The saved head catches that only if it lives somewhere they can't reach; real
  systems ship it to append-only storage automatically. The approval queue's
  fingerprints sit next to the requests they protect, so the same applies: someone
  who can edit `approvals.json` can set a closed request back to pending and
  have it approved a second time.
  `runs.json` (the record of what ran) and `environment.json` (the mock
  environment's state) are not tamper-evident at all: they carry no hash chain
  or fingerprint, so anyone who can write to them can change what the gateway
  reports or believes without leaving a trace in the audit log.
- **A real trust boundary for tickets.** The executor refuses anything without a
  ticket signed with its key, which is what stops an agent that only holds the
  gateway from going around it. Here the gateway and executor share one Python
  process, so code running inside that process could ask for a ticket itself.
  In production the executor runs as its own service and keeps the key to itself.
- **Concurrency beyond one machine.** State lives in JSON files. Each gateway
  operation holds a file lock (`fcntl`), and files are replaced atomically, so
  parallel commands on one machine run one at a time and a yes still works once.
  That lock needs Linux or macOS and a local disk; it does not hold across
  machines or on most network filesystems. A real deployment would use a
  database with transactions.
- **Conditional writes on a real backend.** The executor saves a change only if
  it matches the dry run the approver saw, and the lock keeps anything else in
  this tool from changing the state in between. Something outside the tool
  changing the real system at the same moment is not covered; a real backend
  would need conditional updates (compare-and-set) for that.
- **A real sandbox.** Here "sandboxed" means each action runs on a copy of the
  state with a time limit, which is enough to show the idea. Real actions would
  run in a separate process or container with their own permissions, so a stuck
  one can be killed rather than just ignored.
- **A live model.** The agent here is a fixed script so the demo gives the same
  result every time. The gateway doesn't care who writes the requests; an LLM
  agent would call `Gateway.submit()` as its only tool.

## License

[MIT](LICENSE), copyright (c) 2026 Gene Hively.
