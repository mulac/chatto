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
  endpoint :8080, the read-only k8s-mcp tool :8080, and 443 to
  package registries outside the private ranges).
- `agent-pod-template.yaml` (template, NOT Flux-managed): the pod
  shape to copy per agent — Deployment + 2Gi workspace PVC + own
  ServiceAccount with no RBAC. `sleep infinity` on
  python:3.13-slim (multi-arch digest pin); the agent software
  arrives with step 6.

## Spawning an agent (until step 6 automates it)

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
  reached PyPI through the 443 registry egress, and the installed
  package imported.
- workspace persisted: a file written to /workspace survived the
  pod being deleted and recreated (PVC reattached).
- isolation held: the pod could NOT reach a non-allowlisted
  service, and could NOT reach the Kubernetes API. The exact
  matrix is in the PR body.

## Known limits (not hidden)

- The 443 registry egress is an IP-range allowlist, not named
  hosts: NetworkPolicy cannot name hosts. A registry proxy is the
  future tightening.
- Ingress is deny-all until the gateway (step 1) lands and adds
  its one exception. Agent-to-agent traffic goes via the bus.
- The template pod is a shell, not an agent: no OpenClaw, no
  tools, no memory. Step 6 puts the agent software in it.
- NetworkPolicy is bidirectional: the egress allowlist here is
  necessary but not sufficient. Each granted tool service must
  also admit agent pods on ingress, or the call is refused at the
  target even though egress allows it (found live: the probe
  could not reach the model endpoint or k8s-mcp until their
  ingress policies gained an `agents` entry). This PR adds those
  two ingress entries (apps/llm, apps/k8s-mcp). A future tool
  service needs the same entry when it grants agent access.
  Network admission grants no authority by itself: the proxy API
  key and the MCP server's RBAC still decide per call, and agent
  pods hold neither credential.
