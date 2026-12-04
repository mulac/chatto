#!/usr/bin/env python3
"""monitoring-mcp: read-only VictoriaMetrics tool server for Open WebUI.

Speaks MCP Streamable HTTP on :8080 (/mcp) so Open WebUI can call it
as a tool server (apps/openwebui TOOL_SERVER_CONNECTIONS, admin-only).
It answers exactly three tools, each running a fixed PromQL query
against the in-cluster VictoriaMetrics single node
(http://vmsingle-vm.monitoring.svc.cluster.local:8428). There is no
way for a caller to supply its own PromQL, metric name, or label
selector: the only caller-controlled input is an optional node filter
(thor | slate | flint), validated against a fixed list.

  monitoring_power  lab power draw in watts, per node and rail
                    (lab_power_watts, from the node-exporter
                    textfile powerlog).
  monitoring_gpu    Flint RTX 3070 temperature (C) and utilisation
                    ratio (DCGM_FI_DEV_GPU_TEMP_CELSIUS and
                    DCGM_FI_DEV_GPU_UTIL_RATIO).
  monitoring_temps  node temperatures in C: CPU core temps
                    (node_hwmon_temp_celsius on the coretemp chip,
                    where present) and the lab GPU temp
                    (lab_gpu_temperature_celsius).

Access control, from the outside in:
  1. Open WebUI: the connection has no access_grants, which means
     admin-only (see apps/openwebui).
  2. chatto-web adapter: a chat request carrying one of these tools
     is 403 unless the user is an admin or granted monitoring_tools
     in apps/family-agent/chatto-web-grants.json.
  3. This server, on every tools/call: it verifies the signed
     per-request user JWT Open WebUI forwards
     (X-OpenWebUI-User-Jwt, HS256, same secret the adapter uses)
     and authorises the original requester against the same grant
     table (apps/mcp_auth.py; grants.json is a CI-checked copy of
     the adapter's table). An admin passes, or a user explicitly
     granted monitoring_tools; anyone else -- including a caller
     with no identity at all -- is denied at execution, before
     any query runs. The plain X-OpenWebUI-User-* headers are
     never trusted: without the shared secret they are forgeable.
  4. NetworkPolicy: only pods labelled app=openwebui in namespace
     openwebui can reach port 8080, and this pod can only egress to
     DNS and to the VictoriaMetrics service.
  5. This server: fixed queries only, result caps, no credentials.

Image: stock python:3.13-slim, code arrives via ConfigMap from Git,
the same pattern as the chatto-web adapter. No third-party packages.
"""

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mcp_auth

TOOL_CLASS = "monitoring"

VM_BASE_URL = os.environ.get(
    "VM_BASE_URL", "http://vmsingle-vm.monitoring.svc.cluster.local:8428"
)
PORT = int(os.environ.get("PORT", "8080"))
QUERY_TIMEOUT_S = 10
MAX_SERIES = 50
MAX_CHARS = 8000
PROTOCOL_VERSION = "2025-06-18"

# Node name -> LAN IP, for filtering series whose only node label is
# the node-exporter instance (192.168.4.x:9100). Lab layout, fixed.
NODE_IPS = {
    "thor": "192.168.4.26",
    "slate": "192.168.4.28",
    "flint": "192.168.4.32",
}
IP_NODES = {ip: name for name, ip in NODE_IPS.items()}


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(fields)
    try:
        print(json.dumps(rec, sort_keys=True), flush=True)
    except Exception:
        pass


# ---------------------------------------------------------------- queries


def vm_query(promql):
    """Run one fixed instant query. Returns the result list."""
    url = VM_BASE_URL + "/api/v1/query?query=" + urllib.parse.quote(promql, safe="")
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=QUERY_TIMEOUT_S) as resp:
        doc = json.loads(resp.read().decode("utf-8"))
    if doc.get("status") != "success":
        raise ValueError("VictoriaMetrics returned " + str(doc.get("status")))
    result = doc.get("data", {}).get("result") or []
    if not isinstance(result, list):
        raise ValueError("VictoriaMetrics returned an unexpected shape")
    return result


def series_node(metric):
    """Best-effort node name for one series, from hostname or instance."""
    if isinstance(metric.get("hostname"), str):
        return metric["hostname"]
    instance = metric.get("instance") or ""
    ip = instance.split(":")[0]
    return IP_NODES.get(ip, instance)


def filter_node(series, node):
    if not node:
        return series
    return [s for s in series if series_node(s.get("metric") or {}) == node]


def cap_text(text):
    if len(text) <= MAX_CHARS:
        return text
    return text[:MAX_CHARS] + "\n[truncated: output capped at 8000 chars]"


def fmt_power(series):
    lines = []
    for s in series[:MAX_SERIES]:
        m = s.get("metric") or {}
        value = (s.get("value") or [None, "?"])[1]
        lines.append(
            f"node {series_node(m)} | rail {m.get('rail', '?')} | {value} W"
        )
    return lines


def fmt_gpu(temp_series, util_series):
    lines = []
    for s in temp_series[:MAX_SERIES]:
        m = s.get("metric") or {}
        value = (s.get("value") or [None, "?"])[1]
        lines.append(
            f"node {series_node(m)} | gpu {m.get('gpu', '?')} "
            f"({m.get('modelName', '?')}) | temp {value} C"
        )
    for s in util_series[:MAX_SERIES]:
        m = s.get("metric") or {}
        value = (s.get("value") or [None, "?"])[1]
        lines.append(
            f"node {series_node(m)} | gpu {m.get('gpu', '?')} | util {value}"
        )
    return lines


def fmt_temps(cpu_series, gpu_series):
    lines = []
    for s in cpu_series[:MAX_SERIES]:
        m = s.get("metric") or {}
        value = (s.get("value") or [None, "?"])[1]
        lines.append(
            f"node {series_node(m)} | cpu {m.get('sensor', '?')} "
            f"({m.get('chip', '?')}) | {value} C"
        )
    for s in gpu_series[:MAX_SERIES]:
        m = s.get("metric") or {}
        value = (s.get("value") or [None, "?"])[1]
        lines.append(f"node {series_node(m)} | gpu {m.get('gpu', '?')} | {value} C")
    return lines


def run_tool(name, args, auth):
    """Run one tool. Returns (text, is_error).

    auth is the mcp_auth.authorize() result for the original
    requester; it is only used for the audit log (hashed user id,
    role, chat id -- never email or name).
    """
    if not isinstance(args, dict):
        return "arguments must be an object", True
    node = args.get("node")
    if node is not None and node not in NODE_IPS:
        return "unknown node: must be thor, slate, or flint", True
    extra = {k: v for k, v in args.items() if k != "node"}
    if extra:
        return "unknown arguments: " + ", ".join(sorted(extra)), True
    started = time.time()
    try:
        if name == "monitoring_power":
            series = filter_node(vm_query("lab_power_watts"), node)
            lines = fmt_power(series)
            head = "Lab power draw (watts, per node and rail):"
        elif name == "monitoring_gpu":
            temps = filter_node(
                vm_query("DCGM_FI_DEV_GPU_TEMP_CELSIUS"), node
            )
            utils = filter_node(vm_query("DCGM_FI_DEV_GPU_UTIL_RATIO"), node)
            lines = fmt_gpu(temps, utils)
            head = "GPU temperature (C) and utilisation (0-1, Flint RTX 3070):"
        elif name == "monitoring_temps":
            cpu = filter_node(
                vm_query(
                    'node_hwmon_temp_celsius{chip="platform_coretemp_0"}'
                ),
                node,
            )
            gpu = filter_node(vm_query("lab_gpu_temperature_celsius"), node)
            lines = fmt_temps(cpu, gpu)
            head = "Node temperatures (C):"
        else:
            return "unknown tool: " + str(name)[:64], True
    except Exception as e:
        audit(
            "tool.error",
            decision="error",
            tool=name,
            node=node,
            user_hash=mcp_auth.user_hash(auth["user_id"]),
            role=auth["role"],
            chat_id=auth["chat_id"],
            took_ms=int((time.time() - started) * 1000),
        )
        return "VictoriaMetrics query failed: " + str(e)[:150], True
    audit(
        "tool.ok",
        decision="allow",
        tool=name,
        node=node,
        user_hash=mcp_auth.user_hash(auth["user_id"]),
        role=auth["role"],
        chat_id=auth["chat_id"],
        series=len(lines),
        took_ms=int((time.time() - started) * 1000),
    )
    if not lines:
        return head + "\n(no series returned)", False
    return cap_text(head + "\n" + "\n".join(lines)), False


# ---------------------------------------------------------------- MCP


TOOLS = [
    {
        "name": "monitoring_power",
        "description": "Lab power draw in watts, per node and rail, from VictoriaMetrics (read-only). Pass node thor, slate, or flint to filter to one node; omit it for all nodes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {
                    "type": "string",
                    "enum": ["thor", "slate", "flint"],
                    "description": "Node to filter to. Omit for all nodes.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "monitoring_gpu",
        "description": "Flint RTX 3070 temperature in Celsius and utilisation ratio (0-1) from DCGM via VictoriaMetrics (read-only). The lab has one GPU, on flint; node=flint is the only filter that returns data.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {
                    "type": "string",
                    "enum": ["thor", "slate", "flint"],
                    "description": "Node to filter to. Omit for all nodes.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "monitoring_temps",
        "description": "Node temperatures in Celsius from VictoriaMetrics (read-only): CPU core temps where the coretemp sensor exists, and the lab GPU temp. Pass node thor, slate, or flint to filter to one node; omit it for all nodes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {
                    "type": "string",
                    "enum": ["thor", "slate", "flint"],
                    "description": "Node to filter to. Omit for all nodes.",
                }
            },
            "additionalProperties": False,
        },
    },
]

TOOL_NAMES = {t["name"] for t in TOOLS}


def rpc_result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def rpc_error(req_id, code, message):
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def handle_rpc(req, headers=None):
    """Handle one JSON-RPC request. Returns (status, body-or-None).

    headers is the HTTP request headers. tools/call is the only
    method that executes anything, and it authorises the original
    requester first (mcp_auth.authorize): a call with no verifiable
    user JWT, or from a user with no monitoring grant, is denied
    before any query runs. initialize / tools/list / ping stay open:
    they execute nothing and Open WebUI calls them with no user.
    """
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        return 400, rpc_error(None, -32600, "request must be a JSON-RPC 2.0 object")
    method = req.get("method")
    req_id = req.get("id")
    is_notification = req_id is None
    if method == "initialize":
        params = req.get("params") or {}
        version = params.get("protocolVersion")
        if not isinstance(version, str) or not version.startswith("2025-"):
            version = PROTOCOL_VERSION
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "monitoring-mcp", "version": "0.1.0"},
        }
        if is_notification:
            return 202, None
        return 200, rpc_result(req_id, result)
    if method in ("notifications/initialized", "notifications/cancelled"):
        return 202, None
    if method == "ping":
        if is_notification:
            return 202, None
        return 200, rpc_result(req_id, {})
    if method == "tools/list":
        if is_notification:
            return 202, None
        return 200, rpc_result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            auth = mcp_auth.authorize(headers, TOOL_CLASS)
        except mcp_auth.AuthError as e:
            audit(
                "tool.denied",
                decision="deny",
                reason=e.message,
                tool=name if isinstance(name, str) else None,
                user_hash=e.user_hash,
                role=e.role,
                chat_id=mcp_auth._header(headers, "X-OpenWebUI-Chat-Id"),
            )
            if is_notification:
                return 202, None
            return 200, rpc_error(
                req_id,
                -32000,
                "forbidden: the requesting user is not authorised for this tool",
            )
        if name not in TOOL_NAMES:
            if is_notification:
                return 202, None
            return 200, rpc_error(req_id, -32602, "unknown tool: " + str(name)[:64])
        text, is_error = run_tool(name, args, auth)
        result = {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }
        if is_notification:
            return 202, None
        return 200, rpc_result(req_id, result)
    if is_notification:
        return 202, None
    return 200, rpc_error(req_id, -32601, "method not found: " + str(method)[:64])


# ---------------------------------------------------------------- HTTP


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send_json(self, status, obj, extra_headers=None):
        body = b"" if obj is None else json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        try:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            elif self.path == "/readyz":
                problems = []
                if not mcp_auth.FORWARD_JWT_SECRET:
                    # Without the shared secret no requester can be
                    # verified, so every tools/call would deny: fail
                    # the rollout loudly instead of serving denials.
                    problems.append("forward JWT secret is not configured")
                try:
                    vm_query("up")
                except Exception as e:
                    problems.append(str(e)[:150])
                if problems:
                    self._send_json(
                        503, {"ok": False, "problems": problems}
                    )
                else:
                    self._send_json(200, {"ok": True})
            elif self.path == "/mcp":
                self._sse_stream()
            else:
                self._send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self._send_json(500, {"error": str(e)[:150]})
            except Exception:
                pass

    def do_DELETE(self):
        # MCP session termination. This server is stateless, so there
        # is nothing to tear down; 204 says so cleanly instead of the
        # default 501 (the Open WebUI client logs a warning on 501).
        try:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _sse_stream(self):
        # Streamable HTTP GET stream: held open so an MCP client that
        # opens one does not fail. No server-initiated messages are
        # ever sent; tool results travel on the POST responses.
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Mcp-Session-Id", "monitoring-mcp")
        self.end_headers()
        try:
            while True:
                self.wfile.write(b": ping\n\n")
                self.wfile.flush()
                time.sleep(20)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        try:
            if self.path != "/mcp":
                self._send_json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send_json(411, {"error": "Content-Length is required"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(413, {"error": "body must be 1..1048576 bytes"})
                return
            try:
                req = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(
                    400,
                    rpc_error(None, -32700, "body is not valid JSON"),
                )
                return
            status, body = handle_rpc(req, self.headers)
            extra = None
            if (
                isinstance(req, dict)
                and req.get("method") == "initialize"
                and status == 200
            ):
                extra = {"Mcp-Session-Id": "monitoring-mcp"}
            self._send_json(status, body, extra_headers=extra)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self._send_json(500, {"error": str(e)[:150]})
            except Exception:
                pass


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(
        f"monitoring-mcp listening on :{PORT} vm={VM_BASE_URL} "
        f"forward_jwt={'configured' if mcp_auth.FORWARD_JWT_SECRET else 'MISSING'}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
