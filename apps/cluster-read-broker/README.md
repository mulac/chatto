# Agent platform — cluster-read broker

`apps/cluster-read-broker/` is the grant-enforcing front door for cluster
reads (design sections 4, 5, 7). Agent pods call this broker; they never
call k8s-mcp directly. Added in the PR #70 rework, answering Calum's
review: the k8s-mcp server uses one read-only ServiceAccount for every
caller, so it cannot tell agents apart or enforce per-agent grants. The
broker can, because it identifies the calling pod before forwarding.

## What is here

- `cluster-read-broker.yaml` (Flux-managed): the
  `cluster-read-broker` namespace, the `cluster-read-broker`
  ServiceAccount (token mounted on purpose — the API lookup is this
  pod's job), the Deployment (stock python:3.13-slim, multi-arch digest
  pin), the ClusterIP Service :8080, and the namespace policy (ingress
  only from `agents`; egress only DNS, k8s-mcp :8080, and the Kubernetes
  API — ClusterIP 10.43.0.1:443 plus its real endpoint thor
  192.168.4.26:6443, because kube-router enforces egress against the
  post-DNAT destination).
- `cluster-read-broker.py` (Flux-managed via ConfigMap): the broker.
  MCP Streamable HTTP on :8080 (/mcp). For each POST it resolves the
  caller's source IP to a pod and ServiceAccount in `agents` through
  the API, checks `tools/call` against that agent's grant record, and
  forwards allowed calls to k8s-mcp, relaying the response verbatim.
  `initialize`, `tools/list`, `ping` and notifications are forwarded
  after identification only — they reveal tool schemas, not data.
  Every decision is one JSON audit line on stdout.
- `grants.json` (Flux-managed via ConfigMap): the grant table. Empty
  today — no agent exists yet. Step 6 adds one record per agent when it
  spawns it (and only then: an agent with no record can identify but
  cannot call any tool).

## Grant record shape

```json
{
  "agents": {
    "demo-task": {
      "namespaces": ["llm", "monitoring"],
      "tools": ["pods_list_in_namespace", "pods_get", "pods_log"],
      "cluster_tools": []
    }
  }
}
```

- The key is the agent's name, which is its ServiceAccount name in
  `agents` (the pod template names the ServiceAccount after the agent).
- `tools`: k8s-mcp core tool names the agent may call, each only with
  a `namespace` argument that is in `namespaces`. A call with no
  namespace is denied unless the tool is in `cluster_tools`.
- A `namespace` argument only counts where k8s-mcp really applies it
  (PR #70 re-review: the upstream generic tools silently ignore it for
  cluster-scoped kinds):
  - namespace-bound tools: `pods_get`, `pods_log`,
    `pods_list_in_namespace`, `pods_top`, `events_list`;
  - `resources_get` / `resources_list`: only for built-in namespaced
    kinds matched on apiVersion **and** kind (Pod, Service, Endpoints,
    PVC, Event, ResourceQuota, LimitRange, Deployment, ReplicaSet,
    StatefulSet, DaemonSet, Job, CronJob, Ingress, NetworkPolicy, HPA,
    PodDisruptionBudget, EndpointSlice). Cluster-scoped kinds (Node,
    Namespace, PersistentVolume, ClusterRole, CRDs, StorageClass, ...),
    CRDs, ServiceAccounts, RBAC objects and kinds with no apiVersion are
    not covered by a namespace grant, even when a namespace is supplied;
  - every other tool (`nodes_top`, `namespaces_list`, `pods_list`,
    `api_resources_list`, anything new) ignores the namespace and is
    allowed only through `cluster_tools`.
- `cluster_tools`: tools the agent may call without a namespace, or
  that are cluster-wide in effect (e.g. `namespaces_list`,
  `nodes_top`). Empty by default; grant sparingly — a cluster-wide list
  sees every namespace. Secret and ConfigMap are still denied here.
- Offline tests: `python3 apps/cluster-read-broker/test-authorize.py`.
- Always denied, whatever the grant says: Secret and ConfigMap kinds,
  and destructive-looking tools (exec/delete/create/update/...).
  k8s-mcp enforces the same limits with its own RBAC and read-only
  mode; the broker is the per-agent layer on top of that.

## Join points

- Step 6 (spawning, PR #67) adds the grant record when it grants an
  agent `k8s.read` (the tool-vocabulary name in that PR's
  `agents-registry.json`). The broker's table is the namespace scoping
  that makes `k8s.read` enforceable per agent; the registry is the
  user-facing grant.
- The gateway (design section 4) will stamp user identity on requests;
  the grant record then gains a user dimension. Until then the broker
  enforces per-agent grants only — it identifies the calling pod, not
  the user behind it.

## Known limits (not hidden)

- The broker's check is the only per-agent namespace enforcement:
  k8s-mcp's ServiceAccount can read cluster-wide, so a broker bug would
  expose that. The PR #70 reviewer's stronger fix, Kubernetes
  credentials that are themselves confined to the permitted namespaces,
  is not built. Until it is, keep `grants.json` empty unless an agent
  genuinely needs cluster reads, and review any grant as a privilege.

- Caller identification is by source pod IP, resolved through the API.
  That is the same trust NetworkPolicy itself uses (policies match by
  pod IP/labels), and a pod cannot present another pod's IP with
  CAP_NET_RAW dropped and non-root. It is not a cryptographic caller
  identity — the gateway-stamped token (design section 4) is the later
  strengthening.
- The broker forwards MCP responses whole (up to 1 MiB); k8s-mcp caps
  results at 26000 bytes, so this is far above anything it returns.
