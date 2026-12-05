"""Prove chatto-web works, from inside the cluster.

Run it in a throwaway pod in namespace openwebui, labelled
app=openwebui (so the chatto-web NetworkPolicy admits it), with the
openwebui-chatto-web Secret mounted at /secrets (keys api-key,
forward-jwt-secret). It reads no other Secret and prints no secret,
token, email, message, or reply content -- only statuses, the
expected-marker match, and a PASS/FAIL summary. The pod manifest is
applied from thor at test time (not Flux-managed); the script file is
copied into the pod with kubectl cp.

  python3 verify-chatto-web.py \
    --admin-id <calum-openwebui-user-id> --admin-email <calum-email> \
    --user-id <non-admin-openwebui-user-id> --user-email <non-admin-email>

User ids/emails come from Open WebUI (Admin > Users, or webui.db);
the script mints the same signed forward JWT Open WebUI mints, with
the mounted secret, so it proves exactly what Open WebUI will send.

Step 2 adds the monitoring and calendar/email grant checks: a
non-admin gets 403 on both tool classes; Calum (admin, granted both)
passes the adapter on both; Evan (admin role, granted monitoring but
NOT calendar -- the calendar grant is explicit-only, with no admin
bypass) passes monitoring but gets 403 on calendar. Pass
--evan-id/--evan-email to run the Evan checks; without them those
two are skipped with a note.

With --pocket-id-test it also runs the Pocket ID device-code flow
with the public Conduit client: it prints a user code for approval,
polls for the token (token stays in memory, never printed), and calls
the adapter with it. That token is live at Pocket ID but issued for
the Conduit client, so the adapter must reject it with 403: the
audience is not this service. That is the regression test for the
PR #63 flaw (userinfo alone accepted any live token).
"""
import argparse
import base64
import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ADAPTER = "http://chatto-web.family-agent.svc.cluster.local:8080"
CONDUIT_CLIENT_ID = "b6eabecb-08ff-47c3-97fe-52b41cfb155d"
POCKET_ID = "https://id.tail1bf2c0.ts.net"

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    print(f"{status}: {name} {detail}")


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mint_forward_jwt(secret, user_id, email, name, role):
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(
        json.dumps(
            {
                "sub": user_id,
                "email": email,
                "name": name,
                "role": role,
                "iss": "open-webui",
                "iat": now,
                "exp": now + 300,
            }
        ).encode()
    )
    sig = _b64(
        hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    return f"{header}.{payload}.{sig}"


def call(method, path, api_key=None, jwt=None, chat_id=None, body=None, token=None, timeout=180):
    headers = {"Content-Type": "application/json"}
    if api_key is not None:
        headers["Authorization"] = "Bearer " + api_key
    elif token is not None:
        headers["Authorization"] = "Bearer " + token
    if jwt:
        headers["X-OpenWebUI-User-Jwt"] = jwt
    if chat_id:
        headers["X-OpenWebUI-Chat-Id"] = chat_id
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ADAPTER + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, raw, dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:
        return 0, str(e).encode(), {}


def read_secret(name):
    with open("/secrets/" + name, encoding="utf-8") as f:
        return f.read().strip()


def chat_body(marker):
    return {
        "model": "chatto",
        "stream": False,
        "messages": [
            {"role": "user", "content": f"Reply with exactly the word {marker} and nothing else."}
        ],
    }


def stream_chat(api_key, jwt, chat_id, marker):
    status, raw, headers = call(
        "POST", "/v1/chat/completions", api_key=api_key, jwt=jwt, chat_id=chat_id,
        body={"model": "chatto", "stream": True, "messages": [
            {"role": "user", "content": f"Reply with exactly the word {marker} and nothing else."}
        ]},
    )
    text = raw.decode("utf-8", "replace")
    # Parse the SSE properly: a marker can straddle two data: chunks, so
    # it never appears contiguously in the raw stream even though the
    # relayed reply contains it verbatim. Join delta.content first.
    parts = []
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload == "[DONE]":
            continue
        try:
            delta = json.loads(payload)["choices"][0]["delta"]
        except Exception:
            continue
        if delta.get("content"):
            parts.append(delta["content"])
    return status, marker in "".join(parts), headers.get("X-Chatto-Run-Id", ""), text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-id", required=True)
    ap.add_argument("--admin-email", required=True)
    ap.add_argument("--user-id", required=True)
    ap.add_argument("--user-email", required=True)
    ap.add_argument("--evan-id", default="")
    ap.add_argument("--evan-email", default="")
    ap.add_argument("--pocket-id-test", action="store_true")
    args = ap.parse_args()

    api_key = read_secret("api-key")
    fwd_secret = read_secret("forward-jwt-secret")
    admin_jwt = mint_forward_jwt(fwd_secret, args.admin_id, args.admin_email, "Admin", "admin")
    user_jwt = mint_forward_jwt(fwd_secret, args.user_id, args.user_email, "User", "user")
    evan_jwt = mint_forward_jwt(fwd_secret, args.evan_id, args.evan_email, "Evan", "admin") if args.evan_email else None

    s, _, _ = call("GET", "/healthz")
    record("healthz 200", s == 200, f"status={s}")
    s, _, _ = call("GET", "/readyz")
    record("readyz 200", s == 200, f"status={s}")

    s, raw, _ = call("GET", "/v1/models")
    record("models without auth is 401", s == 401, f"status={s}")
    s, raw, _ = call("GET", "/v1/models", api_key=api_key, jwt=admin_jwt)
    try:
        models = [m["id"] for m in json.loads(raw).get("data", [])]
    except Exception:
        models = []
    record("models lists chatto", s == 200 and models == ["chatto"], f"status={s} models={models}")

    s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, chat_id="c1", body=chat_body("MARKER-A"))
    record("chat without forward JWT is 401", s == 401, f"status={s}")
    s, _, _ = call(
        "POST", "/v1/chat/completions", api_key=api_key,
        jwt=mint_forward_jwt("wrong-secret", args.admin_id, args.admin_email, "Admin", "admin"),
        chat_id="c1", body=chat_body("MARKER-A"),
    )
    record("chat with bad forward JWT is 401", s == 401, f"status={s}")
    s, _, _ = call("POST", "/v1/chat/completions", api_key="wrong-key", jwt=admin_jwt, chat_id="c1", body=chat_body("MARKER-A"))
    record("chat with wrong adapter key is 401", s == 401, f"status={s}")

    # Non-admin + Kubernetes tool: denied at the adapter, before OpenClaw.
    k8s_tool = {
        "type": "function",
        "function": {"name": "nodes_top", "description": "x", "parameters": {"type": "object", "properties": {}}},
    }
    body = chat_body("MARKER-A")
    body["tools"] = [k8s_tool]
    s, raw, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=user_jwt, chat_id="c2", body=body)
    record("non-admin k8s tool is 403", s == 403, f"status={s}")

    # Admin + Kubernetes tool: passes the adapter (OpenClaw decides the call).
    s, raw, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=admin_jwt, chat_id="c3", body=body)
    record("admin k8s tool passes adapter", s == 200, f"status={s}")

    # Step 2: monitoring and calendar/email tools, same pattern.
    def tool_body(tool_name):
        b = chat_body("MARKER-A")
        b["tools"] = [{
            "type": "function",
            "function": {"name": tool_name, "description": "x", "parameters": {"type": "object", "properties": {}}},
        }]
        return b

    s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=user_jwt, chat_id="c4", body=tool_body("monitoring_power"))
    record("non-admin monitoring tool is 403", s == 403, f"status={s}")
    s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=admin_jwt, chat_id="c5", body=tool_body("monitoring_power"))
    record("admin monitoring tool passes adapter", s == 200, f"status={s}")
    s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=user_jwt, chat_id="c6", body=tool_body("calendar_events"))
    record("non-admin calendar tool is 403", s == 403, f"status={s}")
    s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=admin_jwt, chat_id="c7", body=tool_body("calendar_events"))
    record("admin (Calum) calendar tool passes adapter", s == 200, f"status={s}")
    if evan_jwt is not None:
        # Evan is an admin in Open WebUI and is granted monitoring,
        # but calendar_tools is explicit-grant only with no admin
        # bypass, so his calendar request must still be 403.
        s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=evan_jwt, chat_id="c8", body=tool_body("monitoring_gpu"))
        record("Evan monitoring tool passes adapter", s == 200, f"status={s}")
        s, _, _ = call("POST", "/v1/chat/completions", api_key=api_key, jwt=evan_jwt, chat_id="c9", body=tool_body("email_search"))
        record("Evan calendar tool is 403 despite admin role", s == 403, f"status={s}")
    else:
        print("SKIP: Evan checks (no --evan-email)")

    # Plain chat round-trip, streaming, admin.
    s, matched, run_id, _ = stream_chat(api_key, admin_jwt, "chat-A", "MARKER-A")
    record("admin streaming chat returns own marker", s == 200 and matched and bool(run_id), f"status={s} run_id_set={bool(run_id)}")

    # Two simultaneous chats get their own replies.
    outcomes = {}

    def run_chat(tag, jwt, chat_id, marker):
        outcomes[tag] = stream_chat(api_key, jwt, chat_id, marker)

    threads = [
        threading.Thread(target=run_chat, args=("one", admin_jwt, "chat-sim-1", "MARKER-ONE")),
        threading.Thread(target=run_chat, args=("two", user_jwt, "chat-sim-2", "MARKER-TWO")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=180)
    one = outcomes.get("one", (0, False, "", ""))
    two = outcomes.get("two", (0, False, "", ""))
    record(
        "two simultaneous chats get their own replies",
        one[0] == 200 and one[1] and two[0] == 200 and two[1] and one[2] != two[2],
        f"one_status={one[0]} one_match={one[1]} two_status={two[0]} two_match={two[1]} run_ids_differ={one[2] != two[2]}",
    )

    if args.pocket_id_test:
        pocket_id_test(api_key)

    failed = [r for r in RESULTS if not r[1]]
    print("RESULT:", "ALL PASS" if not failed else f"{len(failed)} FAILURES")
    return 0 if not failed else 1


def pocket_id_test(api_key):
    """Device-code flow; the token is live but for the wrong audience."""
    data = urllib.parse.urlencode(
        {"client_id": CONDUIT_CLIENT_ID, "scope": "openid profile email groups"}
    ).encode()
    req = urllib.request.Request(
        POCKET_ID + "/api/oidc/device/authorize", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        d = json.load(resp)
    print("POCKET_ID_USER_CODE:", d["user_code"])
    print("POCKET_ID_VERIFY_URI:", d["verification_uri_complete"])
    print("Approve the code above, then wait; polling for up to 14 minutes.")
    token = None
    deadline = time.time() + 840
    while time.time() < deadline:
        data = urllib.parse.urlencode(
            {
                "client_id": CONDUIT_CLIENT_ID,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": d["device_code"],
            }
        ).encode()
        req = urllib.request.Request(
            POCKET_ID + "/api/oidc/token", data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                token = json.load(resp)["access_token"]
                break
        except urllib.error.HTTPError as e:
            err = json.loads(e.read().decode() or "{}").get("error", "")
            if err == "authorization_pending":
                time.sleep(5)
                continue
            record("pocket-id device flow token acquired", False, f"error={err}")
            return
        except Exception as e:
            record("pocket-id device flow token acquired", False, f"error={type(e).__name__}")
            return
    if not token:
        record("pocket-id device flow token acquired", False, "device code expired without approval")
        return
    record("pocket-id device flow token acquired", True)
    # Decode the audience claim only (never print the token).
    try:
        payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==").decode())
        aud = payload.get("aud")
    except Exception:
        aud = None
    s, _, _ = call(
        "POST", "/v1/chat/completions", token=token, body=chat_body("MARKER-A"), timeout=30
    )
    record(
        "live Pocket ID token for another audience is 403",
        s == 403,
        f"status={s} token_aud={aud!r}",
    )


if __name__ == "__main__":
    sys.exit(main())
