# Agent platform step 3 — per-agent pods

`apps/agents/` is the per-agent pod half of the sandbox runner
(design sections 5.1, 6, 10 step 3). One pod per agent, isolated
by plain Kubernetes primitives: Namespace + ServiceAccount +
NetworkPolicy + PVC + resource limits. No new sandbox framework.

## What is here

- `agents.yaml` (Flux-managed): the `agents` namespace, a
  ResourceQuota, a LimitRange, and the namespace-wide
  `agents-default-deny` NetworkPolicy. It applies to every agent
  pod: ingress deny-all, egress allowlist only (DNS, the llm model
  endpoint :8080, the cluster-read broker :8080, and the PyPI-only
  registry proxy :8080). There is no direct k8s-mcp access and no
  direct public egress — both were removed in the PR #70 rework
  (see below).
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

1. Copy `agent-pod-template.yaml`, rename `agent-template` to the
   agent's name everywhere.
2. `kubectl apply -f <copy>` — the pod lands in `agents`, the
   namespace policy already covers it.
3. Add the agent's grant record in Git (step 1's grant table).
   The pod shape grants nothing by itself; the grant table decides
   which tools the agent may call, and the tool services enforce it.
4. Deleting an agent is deleting its Deployment + PVC. The
   conversation log stays the durable record.

## What was verified live before this PR (throwaway, 4 Dec 2026)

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
- The template pod is a shell, not an agent: no OpenClaw, no
  tools, no memory. Step 6 puts the agent software in it.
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
