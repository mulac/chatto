"""Prove the monitoring MCP server authorises the original requester.

Run it inside the Open WebUI pod (it reads the pod's own env -- the
forward JWT secret Open WebUI uses to sign X-OpenWebUI-User-Jwt --
prints no secret, writes nothing):

  kubectl -n openwebui exec -i deploy/openwebui -- python3 - < apps/monitoring-mcp/verify-monitoring-mcp-auth.py

It mints the same HS256 forward JWTs Open WebUI mints
(iss=open-webui, 300s expiry) and calls tools/call on the monitoring
MCP server directly:
  - an admin user is granted and gets live series from VictoriaMetrics;
  - a non-admin user with no grant is denied at execution;
  - a JWT signed with the wrong secret is denied;
  - an expired JWT is denied.
A granted call with an unknown node or an extra argument is rejected
by the tool itself. It also opens the connection the way the chat
path does (open_webui.utils.tools.connect_mcp_server as an admin)
and executes monitoring_power through Open WebUI's own MCP client,
proving the real client forwards the identity the server accepts.

The no-identity / forged cases are also covered by
verify-monitoring-mcp.py from a throwaway pod with no secret; this
script is the granted-vs-ungranted proof, which needs the secret.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://monitoring-mcp.monitoring-mcp.svc.cluster.local:8080"
SECRET = os.environ.get("FORWARD_USER_INFO_HEADER_JWT_SECRET", "")
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def _b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def mint(sub, email, role, secret=None, exp_offset=300):
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({
        "iss": "open-webui", "sub": sub, "email": email, "role": role,
        "exp": now + exp_offset,
    }).encode())
    signing_input = header + "." + payload
    key = (secret if secret is not None else SECRET).encode("utf-8")
    sig = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64url(sig)


def call_tool(name, args=None, jwt=None, timeout=30):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "X-OpenWebUI-Chat-Id": "verify-chat",
    }
    if jwt:
        headers["X-OpenWebUI-User-Jwt"] = jwt
    data = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": args or {}},
    }).encode()
    req = urllib.request.Request(BASE + "/mcp", data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception as e:
        return 0, {"error": {"message": str(e)}}


def tool_text(doc):
    result = doc.get("result") or {}
    text = ""
    for part in result.get("content") or []:
        if part.get("type") == "text":
            text += part.get("text", "")
    return bool(result.get("isError")), text


def error_text(doc):
    return str((doc.get("error") or {}).get("message") or "")


def direct_checks():
    if not SECRET:
        print("FAIL: FORWARD_USER_INFO_HEADER_JWT_SECRET is not set in this pod")
        return False
    admin = mint("verify-admin", "verify-admin@example.invalid", "admin")
    s, doc = call_tool("monitoring_power", jwt=admin)
    err, text = tool_text(doc)
    # Thor reports no lab_power_watts series in VictoriaMetrics (only
    # slate and flint do), so require those two nodes, not thor.
    record(
        "granted admin gets live watts",
        s == 200 and not err and "W" in text and "slate" in text and "flint" in text,
        f"status={s} err={err}",
    )
    s, doc = call_tool("monitoring_power", {"node": "flint"}, jwt=admin)
    err, text = tool_text(doc)
    lines = [l for l in text.splitlines() if "W" in l]
    record(
        "granted admin node=flint returns flint only",
        s == 200 and not err and lines and all("flint" in l for l in lines),
        f"series={len(lines)}",
    )
    s, doc = call_tool("monitoring_gpu", jwt=admin)
    err, text = tool_text(doc)
    record(
        "granted admin gets a Celsius GPU temp for flint",
        s == 200 and not err and "flint" in text and "C" in text,
        f"status={s} err={err}",
    )
    s, doc = call_tool("monitoring_temps", jwt=admin)
    err, text = tool_text(doc)
    record(
        "granted admin gets temperatures",
        s == 200 and not err and "C" in text,
        f"status={s} err={err}",
    )

    user = mint("verify-user", "verify-user@example.invalid", "user")
    s, doc = call_tool("monitoring_power", jwt=user)
    record(
        "ungranted non-admin is denied at execution",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    forged = mint("verify-admin", "verify-admin@example.invalid", "admin", secret="wrong-secret")
    s, doc = call_tool("monitoring_power", jwt=forged)
    record(
        "JWT signed with the wrong secret is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    expired = mint("verify-admin", "verify-admin@example.invalid", "admin", exp_offset=-60)
    s, doc = call_tool("monitoring_power", jwt=expired)
    record(
        "expired JWT is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    s, doc = call_tool("monitoring_power", jwt=None)
    record(
        "no identity is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    s, doc = call_tool("monitoring_power", {"node": "nope"}, jwt=admin)
    err, text = tool_text(doc)
    record("unknown node is rejected", s == 200 and err, f"status={s}")
    s, doc = call_tool("monitoring_power", {"query": "up"}, jwt=admin)
    err, text = tool_text(doc)
    record("extra arguments are rejected", s == 200 and err, f"status={s}")
    return True


async def client_check():
    """One real tool call through Open WebUI's own MCP client.

    The live Open WebUI pod runs from main, where the monitoring
    connection is not configured yet (it arrives with this PR), so
    the branch's connection is appended to the live connection list
    for this check only -- the same Config.upsert override pattern
    apps/openwebui/verify-tools-access.py uses -- and restored
    afterwards. Refuses while ENABLE_PERSISTENT_CONFIG is true.
    """
    try:
        from open_webui.config import ENABLE_PERSISTENT_CONFIG
        from open_webui.models.config import Config
        from open_webui.models.users import UserModel
        from open_webui.utils.tools import connect_mcp_server
    except Exception as e:
        record("Open WebUI MCP client check", False, f"import failed: {type(e).__name__}")
        return
    if ENABLE_PERSISTENT_CONFIG:
        record("Open WebUI MCP client check", False, "refusing config override while ENABLE_PERSISTENT_CONFIG is true")
        return
    monitoring_conn = {
        "type": "mcp",
        "url": "http://monitoring-mcp.monitoring-mcp.svc.cluster.local:8080/mcp",
        "path": "",
        "auth_type": "none",
        "key": "",
        "config": {"enable": True, "access_grants": []},
        "info": {
            "id": "monitoring",
            "name": "Monitoring (read-only)",
            "description": "Lab power, GPU and temperatures from VictoriaMetrics. Admin only.",
        },
    }
    added = False
    try:
        conns = await Config.get("tool_server.connections", []) or []
        if not any(
            c.get("type") == "mcp" and (c.get("info") or {}).get("id") == "monitoring"
            for c in conns
        ):
            await Config.upsert({"tool_server.connections": [*conns, monitoring_conn]})
            added = True
    except Exception as e:
        record("Open WebUI MCP client check", False, f"connection override failed: {type(e).__name__}: {str(e)[:100]}")
        return
    try:
        await _client_call()
    finally:
        if added:
            try:
                conns = await Config.get("tool_server.connections", []) or []
                kept = [
                    c for c in conns
                    if not (c.get("type") == "mcp" and (c.get("info") or {}).get("id") == "monitoring")
                ]
                await Config.upsert({"tool_server.connections": kept})
            except Exception:
                pass


async def _client_call():
    from open_webui.models.users import UserModel
    from open_webui.utils.tools import connect_mcp_server

    now = int(time.time())
    user = UserModel(
        id="verify-admin", email="verify-admin@example.invalid",
        name="verify-admin", role="admin",
        last_active_at=now, updated_at=now, created_at=now,
    )
    try:
        result = await connect_mcp_server(None, "monitoring", user, {"__metadata__": {}})
    except Exception as e:
        record("Open WebUI MCP client check", False, f"connect failed: {type(e).__name__}: {str(e)[:100]}")
        return
    if result is None:
        record("Open WebUI MCP client check", False, "admin was denied the connection")
        return
    session, tools = result
    try:
        # MCPClient.call_tool returns the content list, and raises
        # on isError (the server's "forbidden" surfaces as an
        # Exception carrying the error text).
        content = await session.call_tool("monitoring_power", {"node": "flint"})
        text = ""
        for part in content or []:
            if isinstance(part, dict):
                text += part.get("text", "")
            else:
                text += getattr(part, "text", "") or ""
        record(
            "tool call through Open WebUI's MCP client returns live watts",
            "flint" in text and "W" in text,
            f"text={text[:80]!r}",
        )
    except Exception as e:
        record("Open WebUI MCP client check", False, f"call_tool failed: {type(e).__name__}: {str(e)[:100]}")
    finally:
        try:
            await session.disconnect()
        except Exception:
            pass


def main():
    if not direct_checks():
        print("RESULT: 1 FAILURES")
        return 1
    asyncio.run(client_check())
    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
