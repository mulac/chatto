"""Prove monitoring-mcp works, from inside the cluster.

Run it in a throwaway pod in namespace openwebui, labelled
app=openwebui (so the monitoring-mcp NetworkPolicy admits it), with
no Secret mounted. It reads nothing secret and prints no secret --
only statuses, short result excerpts (watts, temperatures), and a
PASS/FAIL summary.

Checks: healthz/readyz, MCP initialize, tools/list returns exactly
the three fixed tools, and -- the execution authorisation -- every
tools/call WITHOUT a signed forward user JWT is denied, as is a call
with a JWT signed by the wrong secret. There is no tool that accepts
arbitrary PromQL (no such tool is listed).

The granted/ungranted live-data checks live in
verify-monitoring-mcp-auth.py: this pod holds no secret, so it
cannot mint the forward JWTs Open WebUI mints. That script runs
inside the Open WebUI pod (which holds the signing secret in env)
and proves a granted user gets live series and an ungranted user is
denied at execution, plus a real tool call through Open WebUI's own
MCP client.

  python3 verify-monitoring-mcp.py
"""
import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://monitoring-mcp.monitoring-mcp.svc.cluster.local:8080"
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def call(method, path, body=None, timeout=30, headers=None):
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    hdrs.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def rpc(method, params=None, req_id=1, headers=None):
    status, raw = call("POST", "/mcp", {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}, headers=headers)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception:
        return status, {}


def tool_text(name, args=None, headers=None):
    status, doc = rpc("tools/call", {"name": name, "arguments": args or {}}, req_id=2, headers=headers)
    if status != 200 or "result" not in doc:
        return status, True, ""
    result = doc["result"]
    text = ""
    for part in result.get("content") or []:
        if part.get("type") == "text":
            text += part.get("text", "")
    return status, bool(result.get("isError")), text


def tool_error_text(name, args=None, headers=None):
    """tools/call error text (JSON-RPC error message), or ''."""
    status, doc = rpc("tools/call", {"name": name, "arguments": args or {}}, req_id=2, headers=headers)
    err = doc.get("error") or {}
    return status, str(err.get("message") or "")


def _b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def forged_jwt():
    """A well-formed forward JWT signed with the WRONG secret.

    Minting a forgery needs no real secret -- that is the point:
    the server must reject it on the signature alone.
    """
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({
        "iss": "open-webui", "sub": "forged-user", "email": "forged@example.invalid",
        "role": "admin", "exp": now + 300,
    }).encode())
    signing_input = header + "." + payload
    sig = hmac.new(b"not-the-real-secret", signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64url(sig)


def main():
    s, _ = call("GET", "/healthz")
    record("healthz 200", s == 200, f"status={s}")
    s, _ = call("GET", "/readyz")
    record("readyz 200 (VictoriaMetrics reachable)", s == 200, f"status={s}")

    s, doc = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verify", "version": "0.1.0"}}, req_id=1)
    ok = s == 200 and (doc.get("result") or {}).get("serverInfo", {}).get("name") == "monitoring-mcp"
    record("MCP initialize", ok, f"status={s}")

    s, doc = rpc("tools/list", {}, req_id=3)
    names = sorted(t["name"] for t in (doc.get("result") or {}).get("tools", []))
    record(
        "tools/list is exactly the three fixed tools",
        names == ["monitoring_gpu", "monitoring_power", "monitoring_temps"],
        f"tools={names}",
    )

    s, msg = tool_error_text("monitoring_power")
    record("tools/call with no identity is denied", s == 200 and "forbidden" in msg, f"status={s} msg={msg[:60]}")
    s, msg = tool_error_text("monitoring_power", headers={"X-OpenWebUI-User-Jwt": forged_jwt()})
    record("tools/call with a forged JWT is denied", s == 200 and "forbidden" in msg, f"status={s} msg={msg[:60]}")
    s, msg = tool_error_text("monitoring_power", headers={"X-OpenWebUI-User-Id": "admin", "X-OpenWebUI-User-Role": "admin"})
    record("plain unsigned user headers are not trusted", s == 200 and "forbidden" in msg, f"status={s} msg={msg[:60]}")

    s, err, text = tool_text("monitoring_query", {"query": "up"})
    record("no arbitrary-PromQL tool exists", err or "unknown tool" in text, f"status={s} err={err}")

    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
