# Multi-agent spawning and memory scoping (build order step 6)

Design doc sections 8 and 10 step 6, 11 (memory store open question).
Stacks on PR #66 (Chatto on Open WebUI); do not merge before #66 lands.

## Spawning an agent

Spawning = pod + workspace PVC + identity + grant record in Git:

```
python3 apps/agents/spawn-agent.py --agent demo-task          # render only
python3 apps/agents/spawn-agent.py --agent demo-task --apply   # + kubectl apply (live checks)
python3 apps/agents/spawn-agent.py --agent demo-task --retire  # delete pod/PVC/SA/NetPol
```

- **Grant record:** `agents-registry.json` (Flux-managed ConfigMap).
  Supervisor `chatto` and its tool set; each task agent names its owner
  (Pocket ID username, same key space as `chatto-web-grants.json`), its
  supervisor, and its tools.
- **Pod template:** `task-agent-template.yaml` -- Deployment (1 replica,
  `python:3.13-slim` pinned, stdlib-only `task-agent.py`), 1Gi local-path
  workspace PVC, ServiceAccount with **no RBAC**, NetworkPolicy denying
  all ingress and allowing egress only to cluster DNS and NATS
  (`dev`, port 4222). No internet, no API server.
- **Subset rule:** the spawner refuses to spawn an agent whose tools are
  not a subset of its supervisor's tools. The worker re-checks every
  task against its granted tools and answers `denied` without executing.
- **Retire:** deleting the agent deletes its workspace PVC by design
  (the conversation log is the durable record, design section 5.1).

Overlap note: step 3 (sandbox runner) does not exist as a PR yet
(checked 4 Dec 2026 -- open PRs were #66, #63, #52 only), so this PR
defines the minimal pod shape here. When step 3 lands, the two should
converge on one template rather than drifting apart.

## Messaging

Agents message each other through the NATS `agent-events` bus
(subjects `agent.>`, JetStream stream already in `apps/nats/`), with
identity attached to every envelope -- never bare:

| Subject | Direction | Envelope |
|---|---|---|
| `agent.tasks.<agent>` | supervisor -> task agent | `{task_id, type, requested_by, delegated_by, payload, reply_subject?}` |
| `agent.results.<task_id>` | task agent -> supervisor | `{task_id, agent, delegated_by, requested_by, status, result?, error?}` |
| `agent.events.<agent>` | lifecycle | `{event: started, agent, delegated_by, ts}` |

- `requested_by` is the Pocket ID username of the user who asked, so a
  sub-agent's work is always attributable to that user.
- A task agent serves its owner only; a task for another user, a task
  with no `requested_by`, or a task from a different supervisor is
  answered `denied`.
- OpenClaw's own `agentToAgent` remains **disabled** in `openclaw.json`
  (this step does not change it). Delegation here goes via the NATS
  bus, not OpenClaw's built-in agent-to-agent messaging; enabling the
  latter is a separate decision for step 1's gateway work.
- Limitation, stated plainly: the bus carries identity *in the
  envelope* and the worker verifies it against the registry. NATS
  itself currently has no auth in this cluster, so envelope identity
  is not cryptographic. The gateway (step 1) stamping a signed token
  is the proper fix; until then, bus access is limited by
  NetworkPolicy (only agent pods may reach NATS on 4222 from the
  `agents` namespace) and by the worker's per-task checks.

## Memory scoping -- decision

**Default store: per-agent files on the agent's workspace PVC**
(`memory.py`), plus a shared household memory with strict per-user
scoping. Layout under `/workspace/memory`:

```
private/<user>/<agent>/<key>.json   only that user + that agent
shared/<user>/<key>.json            household memory, per user
_audit/forget.log                  tombstones (ids only, never content)
```

- Every op carries acting user + owner; cross-user access is denied
  without revealing whether the note exists.
- A private note is bound to one agent; a shared note is readable by
  any agent acting for the *same* user, never another user.
- **Forget** is explicit: `memory.forget` deletes the file and appends
  an id-only tombstone.
- No secrets in memory, ever: values are task notes, never credentials.

**Why files, not a database:** one agent = one writer, tiny volume,
the file layout is itself auditable, and forget is a file delete.
A database (SQLite on the PVC, or Postgres) becomes the right call
when cross-agent search or embeddings are needed -- that is the
recorded trigger for revisiting this decision, not a vague "later".

## What this step does not do

- No change to Chatto, WhatsApp, or the Open WebUI adapter (PR #66).
- No OpenClaw `agentToAgent` change, no gateway, no NATS auth.
- No new Secrets. The registry and code are Flux-managed ConfigMaps;
  nothing secret lives in them.
- No agent is spawned by Flux by default: `apps/agents/` manages the
  namespace, registry and code. Spawned agents are rendered by
  `spawn-agent.py` and applied with the PR that registers them (or
  `--apply` for a live check).

## Verification

`verify-multi-agent.py` runs from a throwaway pod in namespace
`agents` (copied in with `kubectl cp`, like `verify-chatto-web.py`).
It checks: attributed echo round-trip, owner memory write/read,
other-user read/list denied, ungranted tool denied, forget + not-found
after forget, and no-identity task denied. See the PR body for the
live results.
