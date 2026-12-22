# safe-agent-ops: scope, limits and what has not been tested

Moved out of the README so it can stay short. Nothing here is hidden: this is the full list.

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
- **Staying up when the audit trail is damaged.** A log that fails its check stops
  every request, on purpose. So someone who can write to the audit folder can't
  hide a cut, but can stop the gateway until a person runs `reset`. `reset` starts
  a new trail and does not keep the old one, so copy the folder first if you want
  to look into it.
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

