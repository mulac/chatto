# Agent platform — per-agent pods (step 3) and multi-agent spawning (step 6)

`apps/agents/` is the home of the agent platform's per-agent pods
(design sections 5.1, 6, 8, 10 steps 3 and 6, 11). One pod per agent,
isolated by plain Kubernetes primitives: Namespace + ServiceAccount +
NetworkPolicy + PVC + resource limits. No new sandbox framework.

## Ownership — one owner per thing (PR #67 review)

Steps 3 and 6 both touched this directory, and the review asked for
one owner. The split is:

| Thing | Owner | File(s) |
|---|---|---|
| `agents` namespace, quota, limits, namespace-wide `agents-default-deny` NetworkPolicy | step 3 | `agents.yaml` |
| Pod shape (Deployment + PVC + SA, image, securityContext) | step 3 | `agent-pod-template.yaml` (template, NOT Flux-managed) |
| Flux wiring for this app (`agents` Kustomization, `prune: false`, dependsOn nats + llm + cluster-read-broker + registry-proxy) | step 3, with step 6's values | `cluster/platform/agents.yaml` |
| Grant record (registry), worker code, spawner, spawned agents, verify scripts | step 6 | `agents-registry.json`, `task-agent.py`, `memory.py`, `spawn-agent.py`, `spawned/`, `verify-*.py` |
| Step-6 pod rendering (worker command, code mount, identity env) | step 6, derived from step 3's template | `task-agent-template.yaml` |

`task-agent-template.yaml` is derived from `agent-pod-template.yaml`
and adds only the worker command, the agent-code ConfigMap mount, the
identity env, and the heartbeat probes. Same image digest, same
securityContext, same 2Gi workspace PVC. If the step-3 template
changes, the step-6 template must be re-derived from it, not edited
independently. There is no per-agent NetworkPolicy: the namespace
policy governs all agent pods, and NetworkPolicy is union semantics,
so a second policy could only widen what a task agent may reach,
never narrow it.

## Step 3 — per-agent pods

- `agents.yaml` (Flux-managed): the `agents` namespace, a
  ResourceQuota, a LimitRange, and the namespace-wide
  `agents-default-deny` NetworkPolicy. It applies to every agent
  pod: ingress deny-all, egress allowlist only (DNS, the
  agent-bus NATS :4222, the llm model endpoint :8080, the
  cluster-read broker :8080, and the PyPI-only registry proxy
  :8080). There is no direct k8s-mcp access and no direct public
  egress — both were removed in the PR #70 rework (see below).
- `agent-pod-template.yaml` (template, NOT Flux-managed): the pod
  shape to copy per agent — Deployment + 2Gi workspace PVC + own
  ServiceAccount with no RBAC. `sleep infinity` on
  python:3.13-slim (multi-arch digest pin); the agent software
  arrives with step 6.

## Cluster reads: via the broker, never direct

Agent pods do NOT call k8s-mcp directly. That server uses one
read-only ServiceAccount for every caller, so it cannot tell agents
apart or enforce per-agent grants (Calum's review on PR #70). They
call the cluster-read broker instead
(`apps/cluster-read-broker`): it identifies the calling pod by its
source IP, enforces that agent's namespace + tool grants from
`grants.json`, and only then forwards to k8s-mcp. The broker is the
only agent-side caller k8s-mcp admits. An agent with no grant record
can identify but cannot call any tool.

## Package installs: via the registry proxy, never direct

There is no direct public egress from agent pods. `pip install`
goes through the PyPI-only registry proxy (`apps/registry-proxy`):
`PIP_INDEX_URL` in the pod template points pip at it, and the proxy
only ever fetches pypi.org + files.pythonhosted.org. The old
443-to-0.0.0.0/0 rule permitted public HTTPS generally and was
removed in the PR #70 rework (Calum's review).

## Step 6 — spawning an agent

### Placement

Agent pods (`agent-pod-template.yaml`, `task-agent-template.yaml`, every
rendered `spawned/*/agent.yaml`) and sandbox jobs
(`apps/agent-sandbox/job-template.yaml`) carry a required node affinity:
`kubernetes.io/hostname In [flint, slate]` and `kubernetes.io/arch=amd64`.
They never run on thor (Calum, 5 Dec 2026). A taint on thor would be a
second guard but is a cluster change; it is proposed in the design doc,
not applied.

### Before registering an agent

A spawned worker refuses every task until `keys.json` holds the
gateway's public key (see "Identity keys" below). Its pod now starts
without any Secret (the agent's own signing key is optional), but
there is nothing for it to do yet, so `demo-task` stays unregistered;
`spawn-agent.py --agent demo-task --apply` adds it back to
`kustomization.yaml`.

Remaining gap before private memory is relied on: NATS has no
per-subject publish/subscribe authorisation yet (design v2 gap 3,
milestone M4: the dedicated `agent-bus` NATS with per-agent nkey
users). Signed identity (gap 2) is in place: workers hold public keys
only and cannot mint user tokens.

Spawning = pod + workspace PVC + identity + grant record in Git:

```
python3 apps/agents/spawn-agent.py --agent demo-task          # render only
python3 apps/agents/spawn-agent.py --agent demo-task --apply   # + kubectl apply (live checks)
python3 apps/agents/spawn-agent.py --agent demo-task --retire  # delete pod/PVC/SA
```

- **Grant record:** `agents-registry.json` (Flux-managed ConfigMap).
  Supervisor `chatto` and its tool set; each task agent names its owner
  (Pocket ID username, same key space as `chatto-web-grants.json`), its
  supervisor, and its tools.
- **Cluster-read grant (broker join point):** an agent granted
  `k8s.read` gets a broker grant record as well — `spawn-agent.py`
  writes it to `apps/cluster-read-broker/grants.json` (keyed by the
  agent's name, which is its ServiceAccount name in `agents`), from
  the agent's `k8s_read` scope in the registry (`namespaces`, `tools`
  — k8s-mcp core tool names — and optional `cluster_tools`). The
  spawner refuses to spawn a `k8s.read` agent with no `k8s_read`
  scope, and `--retire` removes the record. The registry is the
  user-facing grant; the broker table is the namespace scoping that
  makes it enforceable per agent (see `apps/cluster-read-broker/
  README.md`). No agent is granted `k8s.read` today, so the broker
  table stays empty. Note the worker side is not in this step:
  `task-agent.py` has no `k8s.read` handler yet — a `k8s.read` task
  is answered `denied` as an unknown type until a later step wires
  the worker to call the broker's MCP endpoint. The grant record is
  the enforcement half; it must exist before that wiring lands, not
  after.
- **Pod template:** `task-agent-template.yaml` -- Deployment (1 replica,
  `python:3.13-slim` pinned, stdlib-only `task-agent.py`), 2Gi local-path
  workspace PVC, ServiceAccount with **no RBAC**. No per-agent
  NetworkPolicy (see ownership above).
- **Subset rule:** the spawner refuses to spawn an agent whose tools are
  not a subset of its supervisor's tools. The worker re-checks every
  task against its granted tools and answers `denied` without executing.
- **Retire:** deleting the agent deletes its workspace PVC by design
  (the conversation log is the durable record, design section 5.1).

## Messaging — signed identity, durable delivery

Since M4 (6 Dec 2026) agents use the dedicated **agent-bus** NATS
(`apps/agent-bus`), not `dev/nats`. Each agent authenticates as NATS
user `agent-<name>` with its own nkey (Secret
`agents/agent-bus-nkey-agent-<name>`, key `private.pem`); the server
enforces its subject permissions.

| Subject | Direction | Envelope |
|---|---|---|
| `agent.<agent>.inbox` | gateway -> task agent (AGENT_INBOX work queue, durable consumer `agent-<agent>`) | `{task_id, agent, type, requested_by, delegated_by, trust?, payload, user_token, agent_sig}` |
| `agent.<agent>.out` | task agent -> gateway / supervisor | `{task_id, agent, delegated_by, requested_by, status, result?, error?, agent_sig?}` |
| `audit.agent.<agent>` | lifecycle (`started`), ids only | `{event, agent, ts}` |

Only `gateway` (and `admin`) may publish to `agent.*.inbox`. An agent
cannot publish to another agent's inbox or out subject, to `in.>`, or
to `sched.>`.

**Identity (design doc v2 section 4.2; replaces the shared HMAC key).**
The worker does NOT trust `requested_by` / `delegated_by` from the
envelope. Every task carries:

- `user_token`: a compact JWS (alg EdDSA, Ed25519) issued **only by the
  gateway**: `iss=gateway`, `sub`=Pocket ID username, `chan`
  (`web`|`whatsapp`), `aud`=target agent, `iat`/`exp` (at most 300 s),
  `jti`. See `idtoken.py`.
- `agent_sig`: the Ed25519 signature of the sender over the canonical
  envelope (token, type, payload, trust label, everything except the
  signature itself).

The worker accepts the token's audience only as itself (envelope
signed by the gateway: `delegated_by: gateway`) or as its supervisor
(envelope signed by `agent:<supervisor>`: delegation). It then
requires `requested_by`, if present, to equal the token's `sub`, and
uses only that verified `sub` for memory. Anything else is `denied`
and memory is never touched. A worker with no gateway key in
`keys.json` refuses all tasks (fail closed).

Workers hold **public keys only** (`keys.json`, shipped in the
`agent-code` ConfigMap), so no worker, and no other pod that can reach
NATS, can mint a user token. A worker signs its results with its own
key when the optional Secret `agent-key-<name>` is mounted.

Replay: `agent_sig` stops alteration and the token expires within
5 minutes. Inside that window a byte-identical redelivery is the same
`task_id`, which handlers treat idempotently (JetStream redelivery
needs that anyway). A redelivery after expiry is answered `denied`
and the supervisor asks again with a fresh token.

**Trust labels and write confirmations (M5, `trust.py`).** Every
envelope's `trust` label (`trusted` | `untrusted`) is covered by
`agent_sig`; a missing or unknown label counts as `untrusted`, and the
label is sticky (results inherit it; job output is always `untrusted`).

| Envelope | Effective tools |
|---|---|
| `trusted` | the registry grant, unchanged |
| `untrusted` | read-class tools only (`echo`, `memory.read`, `memory.list`, `k8s.read`); a write-class tool (`memory.write`, `memory.forget`, `exec.sandboxed`, `git.write`) needs a confirmation |

A confirmation is a gateway user token whose `confirm` claim is
`{"action": sha256(canonical {agent, tool, args}), "tool": tool}`:
bound to exactly that write (any other agent, tool or argument fails),
issued at most 120 s ago, and single use: its `jti` is recorded in KV
`idtoken-jti` with `Nats-Expected-Last-Subject-Sequence: 0` (create
only; the bucket denies deletes; keys live 600 s, longer than any
token). Memory writes consume the jti in the task agent; for
`exec.sandboxed` the agent only checks and the job-runner consumes it.
Every agent and the job-runner may publish `$KV.idtoken-jti.*` and
nothing else in KV. No replay store (bus down) = confirmed writes are
refused. The gateway's "ask the user, then issue `confirm`" flow is M6;
today a confirmation can only be minted by the gateway signer.
Tests: `apps/agents/test-trust.py` (offline + live KV),
`test-task-agent.py` (TrustAndConfirmation), `apps/job-runner/test-job-runner.py` (test_10).

### Identity keys (Calum runs these; Faber never sees a private key)

Run from a machine with `kubectl` and this repo checked out (OpenSSL
1.1.1 or later). Each private key goes straight from `openssl` into a
Secret through a pipe: it is never written to disk, argv, chat or Git.
Only the **public** key comes back out, as a `keys.json` entry, which
is safe to paste into a PR or send to Faber.

Gateway key (needed when the gateway starts issuing tokens, M4; the
gateway runs in `family-agent`):

```
openssl genpkey -algorithm ed25519 | kubectl -n family-agent create secret generic gateway-signing-key --from-file=private.pem=/dev/stdin
kubectl -n family-agent get secret gateway-signing-key -o jsonpath='{.data.private\.pem}' | base64 -d | openssl pkey -pubout | python3 apps/agents/idtoken.py pubkey-entry gateway-1
```

Per-agent key (optional; signs that agent's results):

```
openssl genpkey -algorithm ed25519 | kubectl -n agents create secret generic agent-key-demo-task --from-file=private.pem=/dev/stdin
kubectl -n agents get secret agent-key-demo-task -o jsonpath='{.data.private\.pem}' | base64 -d | openssl pkey -pubout | python3 apps/agents/idtoken.py pubkey-entry demo-task-1
```

Verification-only gateway key (for the live verify scripts below, which
act as the gateway from a throwaway pod in `agents`; a Secret cannot be
mounted across namespaces). Give it its own kid and remove that kid from
`keys.json` (and delete the Secret) once verification is done:

```
openssl genpkey -algorithm ed25519 | kubectl -n agents create secret generic gateway-verify-key --from-file=private.pem=/dev/stdin
kubectl -n agents get secret gateway-verify-key -o jsonpath='{.data.private\.pem}' | base64 -d | openssl pkey -pubout | python3 apps/agents/idtoken.py pubkey-entry gateway-verify-1
```

Each second command prints one JSON line such as
`{"kid": "gateway-1", "alg": "EdDSA", "x": "..."}`. Add it to
`keys.json` under `principals` (`"gateway"` for gateway keys,
`"agent:demo-task"` for the agent key) in a PR. The `pubkey-entry` helper
refuses private-key input.

Rotation: create the new Secret under a new kid, add the new entry
alongside the old one, deploy, switch the signer, then remove the old
entry. Removing an entry revokes that kid everywhere on the next
rollout (keys.json is hashed into the ConfigMap name).

**Delivery.** The worker pulls from its durable consumer
`agent-<name>` on the `AGENT_INBOX` work-queue stream (created by
`bus-init`: deliver_policy all, ack_policy explicit, max_deliver 5,
backoff 5s/30s/2m/10m). A task published while the worker is offline
is stored and delivered when it returns; the worker acknowledges only
after publishing the result, so a crash before that point redelivers.
Delivery is at-least-once: handlers are idempotent and a duplicate
result carries the same task_id.

**Reply scoping.** Results always go to `agent.<name>.out`; an
envelope `reply_subject` is ignored, and the bus would refuse any
other subject anyway.

- `requested_by` is the Pocket ID username of the user who asked, so a
  sub-agent's work is always attributable to that user (once verified).
- A task agent serves its owner only; a task for another user, a task
  with no identity, or a task from a different supervisor is
  answered `denied`.
- OpenClaw's own `agentToAgent` remains **disabled** in `openclaw.json`
  (this step does not change it). Delegation here goes via the NATS
  bus, not OpenClaw's built-in agent-to-agent messaging; enabling the
  latter is a separate decision for step 1's gateway work.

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
- No new Secrets in Git. The registry, code and public keys are
  Flux-managed ConfigMaps; private keys are out-of-band Secrets.
- `demo-task` is registered with Flux since M4 (keys.json holds the
  gateway key). It runs under gVisor (`runtimeClassName: gvisor`) on
  flint/slate.
- No agent is spawned by Flux by default: `apps/agents/` manages the
  namespace, registry and code. Spawned agents are rendered by
  `spawn-agent.py` and applied with the PR that registers them (or
  `--apply` for a live check).

## Verification

Live (cluster): the gateway sidecar in `family-agent` has a
`send-task` CLI (`apps/family-agent/agent-gateway.py`, M4 part 3) that
signs with the real gateway key and publishes to `agent.<name>.inbox`,
then waits on `agent.<name>.out`. Its `--mode` option also sends
unsigned, forged and tampered envelopes, which the worker must deny.
The earlier dev/nats scripts (`verify-multi-agent.py`,
`verify-restart-delivery.py`) were removed with the move to agent-bus.

Local (no cluster): `NATS_SERVER=<nats-server 2.15.x> python3
apps/agents/test-task-agent-bus.py` runs the worker against a
throwaway nats-server with the rendered permissions: offline delivery,
signed ok, unsigned / no-token / forged / tampered / other-user denied,
and the worker nkey refused on another agent's inbox.

## What was verified live before the step-3 PR (throwaway, 4 Dec 2026)

Pre-merge apply of the exact PR content, then a throwaway pod
from the template in `agents`:

- trivial command ran (`hostname`, `whoami` as uid 1000, `ls`).
- package install worked: `pip install --target=/workspace/.local`
  reached PyPI through the registry proxy, and the installed
  package imported.
- workspace persisted: a file written to /workspace survived the
  pod being deleted and recreated (PVC reattached).
- isolation held: the pod could NOT reach a non-allowlisted
  service, and could NOT reach the Kubernetes API. The exact
  matrix is in the PR body.

## Rework verification (4 Dec 2026, after the review changes)

Pre-merge apply of the reworked branch, throwaway pod
`verify-broker` from the template, plus a temporary grant record
for it (removed afterwards, grants back to empty):

- `pip install six` worked through the registry proxy (six 1.17.0
  imported from /workspace/.local).
- Direct public HTTPS denied (example.com, pypi.org), direct
  k8s-mcp:8080 denied.
- Broker: with no grant, `tools/call` denied; with a temporary
  grant (namespaces [llm], tools [pods_list_in_namespace, pods_get,
  resources_list]) the llm pod list came back, kube-system denied,
  cluster-wide `pods_list` denied, Secret kind denied.
- The broker audit log shows one JSON line per decision (agent,
  tool, namespace, allow/deny, reason).
- Two live findings, both handled in the branch: kube-router
  enforces egress policy against the post-DNAT destination, so the
  broker also needs thor 192.168.4.26:6443 (the API endpoint), not
  just the ClusterIP; and Flux reverts manual changes to its managed
  k8s-mcp/llm policies within one reconcile interval (~10m), so the
  broker-to-k8s-mcp path only holds after merge (a spec.suspend patch
  on the two Kustomizations did not hold — the field was unset again
  afterwards — so the granted-call checks were run in the window
  before the next reconcile).
- The agent-to-llm model-endpoint admission was not re-proven in
  this round, for the same Flux-revert reason; it is unchanged from
  the original PR (verified then) and uses the same admission
  construct as the broker/proxy paths proven here.

## Known limits (not hidden)

- Ingress is deny-all until the gateway (step 1) lands and adds
  its one exception. Agent-to-agent traffic goes via the bus.
- NetworkPolicy is bidirectional: the egress allowlist here is
  necessary but not sufficient. Each granted tool service must
  also admit agent pods on ingress, or the call is refused at the
  target even though egress allows it (found live: the probe
  could not reach the model endpoint until its ingress policy
  gained an `agents` entry). The same applies in reverse for the
  broker: agent pods are admitted to the broker, and the broker is
  admitted to k8s-mcp — agents are not. Network admission grants
  no authority by itself: the proxy API key and the broker's grant
  table still decide per call, and agent pods hold neither
  credential.
- Ed25519 signing in `ed25519.py` is pure Python and not constant-time.
  It is fine for verification anywhere and for signing in pods that hold
  only their own key; the gateway can swap in a native library later
  without changing the token format.
- Durable delivery is at-least-once with max_deliver 5 and no
  dead-letter queue in v1: a task that fails handling five times
  stops being redelivered. Handlers are idempotent, so a duplicate
  delivery is harmless, but a poison task needs an operator to look
  at the worker log.

## M6 — household agent, tiers, group memory (6 Dec 2026)

`household` (registry `serves: "household"`) serves every user the router
vouches for, per message: the router (agent-gateway, M6b) issues the user
token with `uid` (stable Pocket ID user id), `tier` (from the user's Pocket
ID groups) and, for a group chat, `grp` (the group's id). The agent then:

- refuses a token with no tier, or a tier not in `tier_tools`;
- allows only `tools ∩ tier_tools[tier]`, then the trust filter (`trust.py`);
- keys per-user memory by `uid` (falls back to the username), and group
  memory (`scope: "group"`) by `grp` only: no group memory from a DM or
  from another group; nothing in the payload can choose the owner.

`spawn-agent.py` refuses tier tools outside the agent's tools and
`exec.sandboxed` for any tier other than admin/trusted. The job-runner
applies the same tier rule to `job.<agent>.req` from a household agent.
Tests: `test-task-agent.py` (Household, ClaimFormats),
`apps/job-runner/test-job-runner.py` (test_11).
