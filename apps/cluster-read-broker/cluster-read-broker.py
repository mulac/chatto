#!/usr/bin/env python3
"""cluster-read-broker: grant-enforcing front door for cluster reads.

Speaks MCP Streamable HTTP on :8080 (/mcp) and forwards allowed calls to
the read-only k8s-mcp server (http://k8s-mcp.k8s-mcp.svc.cluster.local:8080).
It is the ONLY agent-side caller of k8s-mcp. Agent pods must not call
k8s-mcp directly: that server uses one read-only ServiceAccount for every
caller, so it cannot tell agents apart or enforce per-agent grants
(Calum's review on PR #70).

Access control, from the outside in:
  1. NetworkPolicy: only pods in namespace `agents` can reach :8080,
     and this pod can only egress to DNS, to k8s-mcp :8080, and to the
     Kubernetes API (10.43.0.1:443, for the caller lookup below).
  2. Caller identification: the calling pod is identified by its source
     IP, resolved to a pod and ServiceAccount through the Kubernetes API
     (this pod's own ServiceAccount token, used ONLY for that lookup and
     never forwarded). The agent's name is its ServiceAccount name.
     NetworkPolicy enforcement is by pod IP, so this is the same trust
     the policies themselves use; a pod cannot present another pod's IP
     (CAP_NET_RAW is dropped, non-root). It identifies the calling *pod*,
     not the *user* behind it: user identity arrives with the gateway
     (design section 4), and the grant record then gains a user dimension.
  3. Grant table (grants.json, in Git, Flux-managed): per agent, the MCP
     tools it may call and the namespaces it may call them in, plus
     cluster-scoped tools it may call. Default deny everywhere:
       - a `namespace` argument only counts for tools that are
         genuinely namespace-bound (NAMESPACED_TOOLS) and, for the generic
         resources_get / resources_list, only for kinds that are
         genuinely namespaced (NAMESPACED_KINDS, matched on apiVersion
         AND kind). k8s-mcp ignores `namespace` for everything else, so
         the broker never lets a namespace grant stand in for a
         cluster-wide read: cluster-scoped kinds (Node, Namespace,
         PersistentVolume, ClusterRole, CRDs, ...) and tools without a
         namespace concept (nodes_top, namespaces_list, pods_list, ...)
         are allowed only through `cluster_tools`;
       - a namespaced call is allowed only if the tool is in the agent's
         `tools` and the namespace is in `namespaces`; any other call
         needs the tool in `cluster_tools`;
       - Secret and ConfigMap kinds are always denied;
       - destructive-looking tools (exec/delete/create/update/...) are
         always denied, on top of k8s-mcp's own read-only mode.
  4. k8s-mcp itself: read-only tools only, its own RBAC, Secret and
     ConfigMap denied (see apps/k8s-mcp).

Non-data methods (initialize, tools/list, ping, notifications) are
forwarded after identification only: they reveal tool schemas, not data.
Every decision is logged as one JSON line (allow / deny / identify_fail)
so a denied call is auditable.

Image: stock python:3.13-slim, code arrives via ConfigMap from Git, the
same pattern as monitoring-mcp. No third-party packages.
"""

import http.client
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MCP_HOST = os.environ.get(
    "MCP_HOST", "k8s-mcp.k8s-mcp.svc.cluster.local"
)
MCP_PORT = int(os.environ.get("MCP_PORT", "8080"))
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/grants.json")
PORT = int(os.environ.get("PORT", "8080"))
UPSTREAM_TIMEOUT_S = 20
MAX_BODY_BYTES = 1_048_576
CALLER_CACHE_TTL_S = 60

SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
K8S_API = "https://kubernetes.default.svc"

# Kinds this broker never forwards, whatever the grant says.
DENIED_KINDS = {"secret", "secrets", "configmap", "configmaps"}
# k8s-mcp (core toolset) tools whose `namespace` argument really scopes the
# call. Every other tool ignores `namespace` upstream (nodes_top,
# namespaces_list, api_resources_list, pods_list), so a namespace grant must
# never authorise it. events_list and pods_top accept an optional namespace:
# with one they are namespaced, without one they are cluster-wide and need
# `cluster_tools`.
NAMESPACED_TOOLS = frozenset({
    "pods_get", "pods_log", "pods_list_in_namespace", "pods_top",
    "events_list",
})
# Generic tools that take apiVersion + kind. Upstream applies `namespace`
# only if the kind is namespaced and silently ignores it for cluster-scoped
# kinds, so the broker decides from this allowlist, not from the argument.
GENERIC_RESOURCE_TOOLS = frozenset({"resources_get", "resources_list"})
# (apiVersion, kind), lower-cased, of built-in namespaced kinds a namespace
# grant may read through the generic tools. Anything not listed (every
# cluster-scoped kind, every CRD, namespaced RBAC objects, ServiceAccounts)
# is denied there and reachable only through `cluster_tools`.
# Secret and ConfigMap are namespaced but are in DENIED_KINDS below.
NAMESPACED_KINDS = frozenset({
    ("v1", "pod"), ("v1", "service"), ("v1", "endpoints"),
    ("v1", "persistentvolumeclaim"), ("v1", "event"),
    ("v1", "resourcequota"), ("v1", "limitrange"),
    ("apps/v1", "deployment"), ("apps/v1", "replicaset"),
    ("apps/v1", "statefulset"), ("apps/v1", "daemonset"),
    ("batch/v1", "job"), ("batch/v1", "cronjob"),
    ("networking.k8s.io/v1", "ingress"),
    ("networking.k8s.io/v1", "networkpolicy"),
    ("autoscaling/v2", "horizontalpodautoscaler"),
    ("policy/v1", "poddisruptionbudget"),
    ("discovery.k8s.io/v1", "endpointslice"),
})
# Tool-name fragments that are never read-only. k8s-mcp's read_only mode
# already blocks these; this is defence in depth at the broker.
DESTRUCTIVE_FRAGMENTS = (
    "exec", "delete", "create", "update", "patch", "apply",
    "scale", "restart", "rollout", "cordon", "drain",
)


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "event": event}
    rec.update(fields)
    try:
        print(json.dumps(rec, sort_keys=True), flush=True)
    except Exception:
        pass


def load_grants():
    try:
        with open(GRANTS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        agents = data.get("agents")
        return agents if isinstance(agents, dict) else {}
    except Exception as exc:  # unreadable or invalid: deny everything
        audit("grants_load_fail", error=str(exc))
        return {}


_caller_cache = {}
_caller_lock = threading.Lock()


def identify_caller(ip):
    """Map a source pod IP to its ServiceAccount name in `agents`.

    Returns the agent (ServiceAccount) name, or None if unresolvable.
    """
    now = time.monotonic()
    with _caller_lock:
        hit = _caller_cache.get(ip)
        if hit and hit[1] > now:
            return hit[0]
    try:
        with open(SA_TOKEN_PATH, encoding="utf-8") as f:
            token = f.read().strip()
    except Exception as exc:
        audit("identify_fail", ip=ip, error="no serviceaccount token: %s" % exc)
        return None
    ctx = ssl.create_default_context(cafile=SA_CA_PATH)
    query = urllib.parse.urlencode(
        {"fieldSelector": "status.podIP=%s" % ip})
    url = "%s/api/v1/namespaces/agents/pods?%s" % (K8S_API, query)
    req = urllib.request.Request(
        url, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            data = json.load(resp)
    except Exception as exc:
        audit("identify_fail", ip=ip, error=str(exc))
        return None
    items = data.get("items") or []
    if not items:
        audit("identify_fail", ip=ip, error="no pod with that IP in agents")
        return None
    name = (items[0].get("spec") or {}).get("serviceAccountName")
    if not name:
        audit("identify_fail", ip=ip, error="pod has no serviceAccountName")
        return None
    with _caller_lock:
        _caller_cache[ip] = (name, now + CALLER_CACHE_TTL_S)
    return name


def authorize(grant, tool, args):
    """Return (allowed, reason) for one tools/call.

    A `namespace` argument is only trusted where k8s-mcp really applies it:
    NAMESPACED_TOOLS, and the generic resources_* tools for kinds in
    NAMESPACED_KINDS. Everything else is cluster-wide in effect and needs
    the tool in the agent's `cluster_tools`.
    """
    if not isinstance(args, dict):
        args = {}
    if not isinstance(tool, str) or not tool:
        return False, "tool name missing"
    for frag in DESTRUCTIVE_FRAGMENTS:
        if frag in tool:
            return False, "tool %s looks destructive" % tool
    kind = args.get("kind") or args.get("resourceType") or ""
    if not isinstance(kind, str):
        return False, "kind must be a string"
    if kind.lower() in DENIED_KINDS:
        return False, "kind %s is denied" % kind
    api_version = args.get("apiVersion") or ""
    if not isinstance(api_version, str):
        return False, "apiVersion must be a string"
    ns = args.get("namespace")
    if ns is not None and not isinstance(ns, str):
        return False, "namespace must be a string"
    ns = ns or ""
    cluster_tools = grant.get("cluster_tools", [])

    # Which scope does this call really have upstream?
    if tool in GENERIC_RESOURCE_TOOLS:
        namespaced = bool(ns) and (
            (api_version.lower(), kind.lower()) in NAMESPACED_KINDS)
        if ns and not namespaced:
            # A namespace was supplied for a kind we cannot prove is
            # namespaced (cluster-scoped, CRD, unknown). Upstream would
            # ignore the namespace; never let it count as a namespace read.
            if tool in cluster_tools:
                return True, ""
            return False, (
                "%s/%s is not a known namespaced kind: a namespace grant "
                "does not cover it (needs cluster_tools)"
                % (api_version or "?", kind or "?"))
    else:
        namespaced = bool(ns) and tool in NAMESPACED_TOOLS
        if ns and not namespaced:
            # Tool ignores `namespace` upstream (nodes_top, pods_list, ...).
            if tool in cluster_tools:
                return True, ""
            return False, (
                "tool %s is not namespace-bound: a namespace grant does not "
                "cover it (needs cluster_tools)" % tool)

    if namespaced:
        if tool not in grant.get("tools", []):
            return False, "tool %s not granted to this agent" % tool
        if ns not in grant.get("namespaces", []):
            return False, "namespace %s not granted to this agent" % ns
        return True, ""
    # No namespace on the call: only an explicitly granted
    # cluster-scoped tool may run cluster-wide.
    if tool in cluster_tools:
        return True, ""
    return False, (
        "tool %s needs a namespace in a granted namespace, "
        "or a cluster_tools grant" % tool)


def forward_mcp(body):
    """POST body to k8s-mcp /mcp, return (status, content_type, resp_body)."""
    conn = http.client.HTTPConnection(
        MCP_HOST, MCP_PORT, timeout=UPSTREAM_TIMEOUT_S)
    try:
        conn.request(
            "POST", "/mcp", body=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            })
        resp = conn.getresponse()
        data = resp.read(MAX_BODY_BYTES + 1)
        return resp.status, resp.getheader("Content-Type") or "application/json", data
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep stdout to audit lines only
        pass

    def _send(self, status, body, content_type="application/json"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _jsonrpc_error(self, req_id, code, message):
        self._send(200, json.dumps({
            "jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}))

    def do_GET(self):
        if self.path in ("/healthz", "/readyz"):
            if self.path == "/readyz":
                try:
                    with open(GRANTS_PATH, encoding="utf-8") as f:
                        data = json.load(f)
                    if not isinstance(data.get("agents"), dict):
                        raise ValueError("grants.json has no agents object")
                except Exception as exc:
                    audit("readyz_fail", error=str(exc))
                    self._send(503, "grants unreadable\n", "text/plain")
                    return
            self._send(200, "ok\n", "text/plain")
            return
        self._send(404, "not found\n", "text/plain")

    def do_POST(self):
        if self.path != "/mcp":
            self._send(404, "not found\n", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send(413, "body too large or empty\n", "text/plain")
            return
        raw = self.rfile.read(length)
        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send(400, "invalid JSON\n", "text/plain")
            return
        req_id = msg.get("id") if isinstance(msg, dict) else None
        method = msg.get("method") if isinstance(msg, dict) else None

        # 1. Identify the calling pod. No identity, no forwarding.
        agent = identify_caller(self.client_address[0])
        if not agent:
            audit("identify_fail", ip=self.client_address[0])
            self._jsonrpc_error(req_id, -32001, "caller could not be identified")
            return

        # 2. Data calls go through the grant table; the rest (initialize,
        #    tools/list, ping, notifications) reveal no data.
        if method == "tools/call":
            params = msg.get("params") or {}
            tool = params.get("name") or ""
            args = params.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            grant = load_grants().get(agent, {})
            allowed, reason = authorize(grant, tool, args)
            audit("call", agent=agent, tool=tool,
                  namespace=args.get("namespace") if isinstance(args, dict) else None,
                  decision="allow" if allowed else "deny", reason=reason)
            if not allowed:
                self._jsonrpc_error(req_id, -32002, "denied by cluster-read-broker: " + reason)
                return
        else:
            audit("passthrough", agent=agent, method=method)

        # 3. Forward to k8s-mcp and relay the response verbatim.
        try:
            status, ctype, data = forward_mcp(raw)
        except Exception as exc:
            audit("upstream_fail", agent=agent, error=str(exc))
            self._jsonrpc_error(req_id, -32003, "k8s-mcp unreachable: %s" % exc)
            return
        if len(data) > MAX_BODY_BYTES:
            self._jsonrpc_error(req_id, -32004, "upstream response too large")
            return
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    audit("start", port=PORT, mcp="%s:%d" % (MCP_HOST, MCP_PORT))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
