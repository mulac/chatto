"""Prove calendar-mcp fails closed with no credentials, from inside the cluster.

Run it in a throwaway pod in namespace openwebui, labelled
app=openwebui (so the calendar-mcp NetworkPolicy admits it), with no
Secret mounted. It reads nothing secret and prints no secret, no
mail, and no calendar content -- only statuses and a PASS/FAIL
summary.

With no Google credentials installed, the expected result is:
healthz/readyz answer, MCP initialize works, tools/list returns
exactly the three read tools (calendar_events, email_search,
email_read), and every tools/call WITHOUT a signed forward user JWT
is denied at execution ("forbidden") -- the authorisation happens
before the credentials check, so this pod cannot tell whether
credentials exist. There must be no write tool listed at all (no
send, create, update, delete, or label tool).

The granted path (a granted user gets "not configured", proving the
call passed authorisation and then failed closed on credentials) is
covered by verify-calendar-mcp-auth.py, which runs inside the
calendar-mcp pod itself so it can use the real mapped identity.
Re-run after Calum installs the calendar-mcp-credentials Secret to
prove the live read path; that run needs Calum and is out of scope
for this check.

  python3 verify-calendar-mcp.py
"""
import json
import sys
import urllib.error
import urllib.request

BASE = "http://calendar-mcp.calendar-mcp.svc.cluster.local:8080"
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def call(method, path, body=None, timeout=30):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def rpc(method, params=None, req_id=1):
    status, raw = call("POST", "/mcp", {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception:
        return status, {}


def tool_call(name, args=None):
    status, doc = rpc("tools/call", {"name": name, "arguments": args or {}}, req_id=2)
    if status != 200 or "result" not in doc:
        return status, True, ""
    result = doc["result"]
    text = ""
    for part in result.get("content") or []:
        if part.get("type") == "text":
            text += part.get("text", "")
    return status, bool(result.get("isError")), text


def tool_error_text(name, args=None):
    """tools/call error text (JSON-RPC error message), or ''."""
    status, doc = rpc("tools/call", {"name": name, "arguments": args or {}}, req_id=2)
    err = doc.get("error") or {}
    return status, str(err.get("message") or "")


def main():
    s, _ = call("GET", "/healthz")
    record("healthz 200", s == 200, f"status={s}")
    s, raw = call("GET", "/readyz")
    try:
        configured = json.loads(raw.decode("utf-8")).get("configured")
    except Exception:
        configured = None
    record("readyz 200 and reports unconfigured", s == 200 and configured is False, f"status={s} configured={configured}")

    s, doc = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verify", "version": "0.1.0"}}, req_id=1)
    ok = s == 200 and (doc.get("result") or {}).get("serverInfo", {}).get("name") == "calendar-mcp"
    record("MCP initialize", ok, f"status={s}")

    s, doc = rpc("tools/list", {}, req_id=3)
    names = sorted(t["name"] for t in (doc.get("result") or {}).get("tools", []))
    record(
        "tools/list is exactly the three read tools",
        names == ["calendar_events", "email_read", "email_search"],
        f"tools={names}",
    )
    write_words = ("send", "create", "update", "delete", "trash", "label", "write")
    record(
        "no write tool is listed",
        not any(w in n for n in names for w in write_words),
        f"tools={names}",
    )

    for tool, args in (
        ("calendar_events", {}),
        ("email_search", {"query": "test"}),
        ("email_read", {"message_id": "x"}),
    ):
        s, msg = tool_error_text(tool, args)
        record(
            f"{tool} with no identity is denied at execution",
            s == 200 and "forbidden" in msg,
            f"status={s} msg={msg[:60]}",
        )

    s, err, text = tool_call("email_send", {"to": "x", "body": "y"})
    record("no send tool exists", err or "unknown tool" in text, f"status={s}")

    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
