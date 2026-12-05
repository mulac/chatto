"""Prove the calendar MCP server authorises the original requester.

Run it inside the calendar-mcp pod itself, over loopback (the pod's
own server; the NetworkPolicy is proven separately by
verify-calendar-mcp.py from a throwaway pod). The pod holds the
signing secret in env and the identity map and grant table on disk,
so this script can mint a forward JWT for the actually-granted user
as well as for ungranted ones. It reads secrets only into memory and
prints no secret, no email, no name, and no mail or calendar content
-- only PASS/FAIL and statuses:

  kubectl -n calendar-mcp exec -i deploy/calendar-mcp -- python3 - < apps/calendar-mcp/verify-calendar-mcp-auth.py

  - the granted user passes authorisation, and the call then fails
    closed with "not configured" (no Google credentials are
    installed yet -- that is the point: authorisation is proven
    before any account is connected);
  - an admin WITHOUT the grant is denied at execution (no admin
    bypass -- the Evan case);
  - a non-admin without the grant is denied;
  - a JWT signed with the wrong secret is denied;
  - an expired JWT is denied;
  - a call with no identity is denied.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"
SECRET = os.environ.get("FORWARD_JWT_SECRET", "")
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


def granted_email():
    """Email of a calendar_tools-granted user, from the pod's own
    mounts. Returns None if the grants/identity pair cannot resolve
    one (which would mean the out-of-band identity Secret is
    incomplete). Prints nothing identifying."""
    try:
        with open("/grants/grants.json", encoding="utf-8") as f:
            grants = json.load(f)
        with open("/identity/identity.json", encoding="utf-8") as f:
            identity = json.load(f)
    except Exception:
        return None
    granted_users = {
        user for user, entry in (grants.get("users") or {}).items()
        if isinstance(entry, dict) and entry.get("calendar_tools")
    }
    emails = identity.get("emails") or {}
    for email, username in emails.items():
        if username in granted_users:
            return email
    return None


def main():
    if not SECRET:
        print("FAIL: FORWARD_JWT_SECRET is not set in this pod")
        print("RESULT: 1 FAILURES")
        return 1

    email = granted_email()
    if email is None:
        record(
            "a granted calendar user resolves from grants+identity",
            False,
            "no calendar_tools user in the grant table maps from the identity Secret",
        )
    else:
        # The granted user is an admin too (as in the live table), so
        # this also proves the grant path, not just the admin role:
        # the admin-without-grant case below is denied.
        granted = mint("verify-granted", email, "admin")
        s, doc = call_tool("calendar_events", jwt=granted)
        err, text = tool_text(doc)
        record(
            "granted user passes authorisation, then fails closed with no credentials",
            s == 200 and err and "not configured" in text,
            f"status={s} err={err}",
        )

    ungranted_admin = mint("verify-admin", "verify-admin@example.invalid", "admin")
    s, doc = call_tool("calendar_events", jwt=ungranted_admin)
    record(
        "admin without the grant is denied at execution (no admin bypass)",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    user = mint("verify-user", "verify-user@example.invalid", "user")
    s, doc = call_tool("email_search", {"query": "test"}, jwt=user)
    record(
        "ungranted non-admin is denied at execution",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    forged = mint("verify-admin", "verify-admin@example.invalid", "admin", secret="wrong-secret")
    s, doc = call_tool("calendar_events", jwt=forged)
    record(
        "JWT signed with the wrong secret is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    expired = mint("verify-admin", "verify-admin@example.invalid", "admin", exp_offset=-60)
    s, doc = call_tool("calendar_events", jwt=expired)
    record(
        "expired JWT is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )
    s, doc = call_tool("calendar_events", jwt=None)
    record(
        "no identity is denied",
        s == 200 and "forbidden" in error_text(doc),
        f"status={s} msg={error_text(doc)[:60]}",
    )

    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
