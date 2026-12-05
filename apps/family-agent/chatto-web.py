#!/usr/bin/env python3
"""chatto-web: private server-side adapter between Open WebUI and Chatto.

Chatto is the OpenClaw gateway in this same pod (family-agent). Its
OpenAI-compatible streaming HTTP API is enabled in openclaw.json
(gateway.http.endpoints.chatCompletions) on the loopback listener only
(bind stays loopback; there is no Service for the gateway itself, and
no change to the WhatsApp channel, pairing, or allowlist). This adapter
runs as a sidecar in the same pod, so it can reach OpenClaw at
127.0.0.1:18789, and it is the only thing that holds the gateway token
outside the gateway container.

What it does, per request to POST /v1/chat/completions:
  1. Authenticates the caller in exactly one of two ways:
     a. Web path (Open WebUI): the caller presents the adapter API key
        AND the signed forward JWT Open WebUI mints per request
        (X-OpenWebUI-User-Jwt, HS256, iss=open-webui, 300s expiry).
        The adapter verifies the signature with the shared secret, so
        the user id / email / role in it is verified web identity, not
        a self-asserted header. The API key alone is never enough.
     b. Direct path (Pocket ID access token): the caller presents a
        Pocket ID JWT. The adapter validates it locally against
        Pocket ID's JWKS (RS256 signature, iss, exp) and requires the
        audience to be this service (aud contains
        POCKET_ID_EXPECTED_AUD) and, when the token carries a scope /
        permissions claim, that it includes chat:chatto. A live token
        issued for any other audience is rejected, even though Pocket
        ID itself would accept it -- this is the fix for the PR #63
        flaw where userinfo alone accepted any live Pocket ID token.
  2. Checks the grant table (grants.json, from Git): chat for the
     user, plus whether the user may use the read-only Kubernetes,
     monitoring, and calendar/email tools. The table is keyed by
     Pocket ID preferred_username; the web identity carries an email,
     so an out-of-band identity Secret maps email -> username (same
     pattern as the WhatsApp allowlist), and unmapped users get the
     defaults. Monitoring follows the Kubernetes pattern (an Open
     WebUI admin role also passes). Calendar/email is explicit-grant
     only: the adapter does not let an admin role bypass it, because
     the calendar service reads Calum's personal mailbox and Evan is
     an Open WebUI admin too. The Kubernetes tools themselves are
     enforced twice more downstream: Open WebUI only offers the k8s
     and monitoring MCP connections to admins, and the k8s MCP
     server is read-only by RBAC while the monitoring MCP server
     only runs fixed queries. The calendar MCP connection is
     deliberately not wired into Open WebUI yet (see the PR): Open
     WebUI cannot scope a connection to one admin, so wiring it
     would let any admin read Calum's mail.
  3. Maps the conversation to one OpenClaw session: the upstream
     `user` field is derived from the verified user id and the
     Open WebUI chat id (X-OpenWebUI-Chat-Id), so one Open WebUI
     conversation is one OpenClaw session, and two conversations
     never share a session. A per-request run id is generated, logged,
     and returned in the X-Chatto-Run-Id response header, and the
     upstream response id is logged alongside it, so a reply can be
     traced to exactly one run.
  4. Forwards the request to OpenClaw's /v1/chat/completions and
     relays the SSE stream back verbatim (streaming) or the JSON body
     (non-streaming). It never re-frames OpenClaw's protocol: the
     only parsing is reading the upstream response `id` and
     `finish_reason` (and tool names, when present) for the audit log.

Tools: `tools` / `tool_choice` from the client are passed through to
OpenClaw, which returns them as client tool calls for Open WebUI to
execute (the k8s and monitoring MCP tools live in Open WebUI, not in
Chatto -- Chatto itself still has no tools). If the request carries a
read-only Kubernetes or monitoring tool and the user is not an admin
(and not granted that tool class in the grant table), or a calendar /
email tool and the user is not explicitly granted it, the adapter
rejects the request with 403 before calling OpenClaw at all.

Audit: one JSON line per decision to stdout. Sizes, ids and tool
names only -- never message or reply content, tokens, emails, or
names. The upstream gateway token is read from the environment (from
the existing family-agent/openclaw-gateway Secret); it is never
logged and never leaves this pod.

Image: stock python:3.13-slim, code arrives via ConfigMap from Git,
the same pattern as the inference proxy (apps/llm). No third-party
packages: the OpenAI SDK is deliberately not pip-installed here --
there is no image-build step in this repo, and installing it at pod
start would couple the live WhatsApp pod to PyPI. The adapter does
not implement any OpenClaw protocol logic (no WebSocket framing, no
handshake state); it relays OpenClaw's maintained HTTP/SSE surface
byte-for-byte. If an SDK-based client is wanted later, that is an
image-build change, not a protocol change.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OPENCLAW_HOST = os.environ.get("OPENCLAW_HOST", "127.0.0.1")
OPENCLAW_PORT = int(os.environ.get("OPENCLAW_PORT", "18789"))
OPENCLAW_PATH = "/v1/chat/completions"
OPENCLAW_TOKEN = os.environ.get("OPENCLAW_GATEWAY_TOKEN", "")
ADAPTER_API_KEY = os.environ.get("ADAPTER_API_KEY", "")
FORWARD_JWT_SECRET = os.environ.get("FORWARD_JWT_SECRET", "")
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/grants.json")
IDENTITY_PATH = os.environ.get("IDENTITY_PATH", "/identity/identity.json")
POCKET_ID_ISSUER = os.environ.get(
    "POCKET_ID_ISSUER", "https://id.tail1bf2c0.ts.net"
)
POCKET_ID_JWKS_URL = os.environ.get(
    "POCKET_ID_JWKS_URL",
    "http://pocket-id.auth.svc.cluster.local/.well-known/jwks.json",
)
POCKET_ID_EXPECTED_AUD = os.environ.get(
    "POCKET_ID_EXPECTED_AUD", "https://chatto-web.tail1bf2c0.ts.net"
)
PORT = int(os.environ.get("PORT", "8080"))
# agent-gateway sidecar (M4), loopback in this pod. Empty = disabled.
AGENT_GATEWAY_URL = os.environ.get("AGENT_GATEWAY_URL", "")
MODEL_NAME = "chatto"
UPSTREAM_MODEL = "openclaw/default"
MAX_BODY = 1_048_576
RUN_TIMEOUT_S = 170
IDLE_TIMEOUT_S = 30
JWKS_CACHE_S = 300

# ---------------------------------------------------------------- audit


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(fields)
    try:
        print(json.dumps(rec, sort_keys=True), flush=True)
    except Exception:
        pass


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- agent-bus


def notify_gateway(chan, username, run_id, chars, auth_mode):
    """Tell the agent-gateway sidecar about an authenticated, granted
    request so it can publish a signed reference envelope to agent-bus
    (in.<chan>.<user>). Fire-and-forget on a daemon thread with a short
    timeout: the chat path never waits for, or fails on, the bus. Sends
    ids and sizes only, never message content."""
    if not AGENT_GATEWAY_URL or not username:
        return
    body = json.dumps({"chan": chan, "username": username,
                       "ref": {"run_id": run_id, "chars": chars,
                               "auth": auth_mode}}).encode("utf-8")

    def _send():
        status = None
        try:
            req = urllib.request.Request(
                AGENT_GATEWAY_URL.rstrip("/") + "/inbound", data=body,
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=2) as resp:
                status = resp.status
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception:
            status = "unreachable"
        audit("gateway.notify", run_id=run_id, status=status)

    threading.Thread(target=_send, daemon=True).start()


# ---------------------------------------------------------------- grants


def load_grants():
    with open(GRANTS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "defaults" not in doc:
        raise ValueError("grants file must have defaults")
    return doc


def load_identity_map():
    """Out-of-band email -> Pocket ID preferred_username map.

    The web identity (Open WebUI forward JWT) carries an email; the
    grant table is keyed by preferred_username, following the PR #63
    convention, so emails other than a user's own username stay out
    of Git. Missing file or Secret means no mappings exist yet.
    Returns {"emails": {"<email>": "<username>", ...}}.
    """
    try:
        with open(IDENTITY_PATH, encoding="utf-8") as f:
            doc = json.load(f)
    except (FileNotFoundError, OSError, ValueError):
        return {}
    if not isinstance(doc, dict):
        return {}
    return doc.get("emails") or {}


def effective_grants(grants, username):
    entry = None
    if username:
        entry = grants.get("users", {}).get(username)
    if entry is None:
        entry = grants["defaults"]
    limits = entry.get("limits") or {}
    return {
        "chat": bool(entry.get("chat", True)),
        "k8s_tools": bool(entry.get("k8s_tools", False)),
        "monitoring_tools": bool(entry.get("monitoring_tools", False)),
        "calendar_tools": bool(entry.get("calendar_tools", False)),
        "limits": {
            "messages_per_hour": int(limits.get("messages_per_hour", 60)),
            "max_body_chars": int(limits.get("max_body_chars", 100000)),
        },
    }


def tool_names_for(grants, key):
    names = grants.get(key) or []
    return {n for n in names if isinstance(n, str)}


def k8s_tool_names(grants):
    return tool_names_for(grants, "k8s_tool_names")


def monitoring_tool_names(grants):
    return tool_names_for(grants, "monitoring_tool_names")


def calendar_tool_names(grants):
    return tool_names_for(grants, "calendar_tool_names")


def _is_named_tool(name, known):
    if not isinstance(name, str):
        return False
    if name in known:
        return True
    # Open WebUI may prefix MCP tool names with the server id
    # (e.g. "k8s_nodes_top"); match on the suffix too.
    for known_name in known:
        if name.endswith("_" + known_name):
            return True
    return False


def _is_k8s_tool(name, known):
    return _is_named_tool(name, known)


# ---------------------------------------------------------------- rate limit

_rate_lock = threading.Lock()
_rate_buckets = {}


def check_rate_limit(key, limit):
    now = time.time()
    with _rate_lock:
        bucket = _rate_buckets.setdefault(key, deque())
        while bucket and now - bucket[0] > 3600:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


# ---------------------------------------------------------------- JWT helpers (stdlib only)


def _b64url_decode(data):
    data = data.strip()
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _jwt_parts(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    return header, payload, parts[0] + "." + parts[1], parts[2]


def verify_forward_jwt(token):
    """Open WebUI's signed forward JWT: HS256, iss=open-webui.

    Returns the identity {user_id, email, role}. Raises ValueError.
    """
    if not FORWARD_JWT_SECRET:
        raise ValueError("forward JWT secret is not configured")
    header, payload, signing_input, signature = _jwt_parts(token)
    if header.get("alg") != "HS256":
        raise ValueError("forward JWT alg is not HS256")
    expected = hmac.new(
        FORWARD_JWT_SECRET.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        given = _b64url_decode(signature)
    except Exception:
        raise ValueError("forward JWT signature is not base64url")
    if not hmac.compare_digest(given, expected):
        raise ValueError("forward JWT signature mismatch")
    if payload.get("iss") != "open-webui":
        raise ValueError("forward JWT iss is not open-webui")
    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= now:
        raise ValueError("forward JWT is expired")
    user_id = payload.get("sub")
    email = payload.get("email")
    role = payload.get("role")
    if not user_id or not email or not role:
        raise ValueError("forward JWT is missing sub/email/role")
    return {"user_id": str(user_id), "email": str(email), "role": str(role)}


# ---------------------------------------------------------------- Pocket ID (RS256 via JWKS)

_jwks_cache = {"at": 0.0, "keys": {}}
_jwks_lock = threading.Lock()

# SHA-256 DigestInfo prefix for RSASSA-PKCS1-v1_5 verification.
_SHA256_DER_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def _fetch_jwks():
    with _jwks_lock:
        now = time.time()
        if _jwks_cache["keys"] and now - _jwks_cache["at"] < JWKS_CACHE_S:
            return _jwks_cache["keys"]
        req = urllib.request.Request(POCKET_ID_JWKS_URL, method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
        keys = {}
        for key in doc.get("keys") or []:
            if key.get("kty") == "RSA" and key.get("kid") and key.get("n") and key.get("e"):
                keys[key["kid"]] = key
        if not keys:
            raise ValueError("no RSA keys in Pocket ID JWKS")
        _jwks_cache["keys"] = keys
        _jwks_cache["at"] = now
        return keys


def _verify_rs256(token, keys):
    """Verify an RS256 JWT against a {kid: JWK} map. Returns the payload.

    RSA verification is a modular exponentiation on public values only;
    no private key is involved. Raises ValueError on any failure.
    """
    header, payload, signing_input, signature = _jwt_parts(token)
    if header.get("alg") != "RS256":
        raise ValueError("token alg is not RS256")
    kid = header.get("kid")
    key = keys.get(kid) if kid else None
    if key is None:
        raise ValueError("unknown kid in token header")
    try:
        n = int.from_bytes(_b64url_decode(key["n"]), "big")
        e = int.from_bytes(_b64url_decode(key["e"]), "big")
        sig = int.from_bytes(_b64url_decode(signature), "big")
    except Exception:
        raise ValueError("malformed RSA key or signature")
    if sig >= n:
        raise ValueError("signature out of range")
    em = pow(sig, e, n).to_bytes((n.bit_length() + 7) // 8, "big")
    digest = hashlib.sha256(signing_input.encode("ascii")).digest()
    expected = b"\x00\x01" + b"\xff" * (len(em) - len(_SHA256_DER_PREFIX) - len(digest) - 3) + b"\x00" + _SHA256_DER_PREFIX + digest
    if not hmac.compare_digest(em, expected):
        raise ValueError("RS256 signature mismatch")
    return payload


def verify_pocket_id_token(token):
    """Validate a Pocket ID access token locally.

    Signature (JWKS/RS256), issuer, expiry, and -- the check PR #63
    was missing -- audience: aud must contain this service's expected
    audience, and a scope/permissions claim, when present, must include
    chat:chatto. Returns the identity {user_id, email, role}.
    Raises ValueError.
    """
    keys = _fetch_jwks()
    try:
        payload = _verify_rs256(token, keys)
    except ValueError as e:
        if "unknown kid" in str(e):
            # Keys may have rotated; refresh once and retry.
            with _jwks_lock:
                _jwks_cache["keys"] = {}
                _jwks_cache["at"] = 0.0
            payload = _verify_rs256(token, _fetch_jwks())
        else:
            raise
    if payload.get("iss") != POCKET_ID_ISSUER:
        raise ValueError("token iss is not this Pocket ID instance")
    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= now:
        raise ValueError("token is expired")
    aud = payload.get("aud")
    audiences = aud if isinstance(aud, list) else ([aud] if isinstance(aud, str) else [])
    if POCKET_ID_EXPECTED_AUD not in audiences:
        raise ValueError("token audience is not this service")
    scope = payload.get("scope")
    scopes = scope.split() if isinstance(scope, str) else []
    perms = payload.get("permissions")
    if isinstance(perms, list):
        scopes.extend(str(p) for p in perms)
    if scopes and "chat:chatto" not in scopes:
        raise ValueError("token scope does not include chat:chatto")
    email = payload.get("email")
    sub = payload.get("sub")
    if not email or not sub:
        raise ValueError("token is missing email/sub")
    username = payload.get("preferred_username") or ""
    return {
        "user_id": "pocket:" + str(sub),
        "email": str(email),
        "role": "user",
        "username": str(username),
    }


# ---------------------------------------------------------------- upstream (OpenClaw HTTP API)


class UpstreamError(Exception):
    def __init__(self, status, body):
        super().__init__(f"upstream {status}")
        self.status = status
        self.body = body


def upstream_chat(body, run_id):
    """POST /v1/chat/completions on the loopback gateway.

    Returns the http.client response object; the caller streams it.
    """
    if not OPENCLAW_TOKEN:
        raise UpstreamError(502, b"openclaw gateway token is not configured")
    conn = http.client.HTTPConnection(
        OPENCLAW_HOST, OPENCLAW_PORT, timeout=10
    )
    conn.request(
        "POST",
        OPENCLAW_PATH,
        body=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + OPENCLAW_TOKEN,
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json",
            "X-Chatto-Run-Id": run_id,
        },
    )
    if conn.sock is not None:
        conn.sock.settimeout(IDLE_TIMEOUT_S)
    return conn, conn.getresponse()


def _sse_probe(line):
    """Best-effort parse of one SSE `data:` line for audit fields only.

    Returns (upstream_id, finish_reason, tool_names) found in it.
    Never raises; the relay passes the line through untouched.
    """
    if not line.startswith(b"data:"):
        return None, None, []
    text = line[5:].strip()
    if not text or text == b"[DONE]":
        return None, None, []
    try:
        obj = json.loads(text.decode("utf-8"))
    except Exception:
        return None, None, []
    if not isinstance(obj, dict):
        return None, None, []
    upstream_id = obj.get("id") if isinstance(obj.get("id"), str) else None
    finish = None
    tools = []
    for choice in obj.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        if isinstance(choice.get("finish_reason"), str):
            finish = choice["finish_reason"]
        msg = choice.get("message") or choice.get("delta") or {}
        if isinstance(msg, dict):
            for call in msg.get("tool_calls") or []:
                if isinstance(call, dict):
                    fn = (call.get("function") or {}).get("name")
                    if isinstance(fn, str):
                        tools.append(fn)
    return upstream_id, finish, tools


# ---------------------------------------------------------------- HTTP API


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    # -- helpers

    def _send_json(self, status, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, err):
        self._send_json(
            err.status, {"error": {"code": err.code, "message": err.message}}
        )

    def _bearer(self):
        auth = self.headers.get("Authorization") or ""
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise ApiError(401, "unauthorized", "missing Bearer token")
        return token.strip()

    def _authenticate(self):
        """Return (identity, auth_mode). Raises ApiError.

        Web path: adapter API key + signed Open WebUI forward JWT.
        Direct path: Pocket ID JWT with this service as audience.
        """
        token = self._bearer()
        if ADAPTER_API_KEY and hmac.compare_digest(token, ADAPTER_API_KEY):
            jwt = self.headers.get("X-OpenWebUI-User-Jwt") or ""
            if not jwt:
                raise ApiError(
                    401,
                    "unauthorized",
                    "adapter key without a verified Open WebUI user JWT",
                )
            try:
                identity = verify_forward_jwt(jwt)
            except ValueError as e:
                raise ApiError(401, "unauthorized", "forward JWT rejected: " + str(e))
            return identity, "web"
        if token.count(".") == 2:
            try:
                identity = verify_pocket_id_token(token)
            except ValueError as e:
                raise ApiError(403, "forbidden", "Pocket ID token rejected: " + str(e))
            except Exception as e:
                raise ApiError(502, "upstream_error", "Pocket ID check failed: " + str(e)[:150])
            return identity, "direct"
        raise ApiError(401, "unauthorized", "unrecognized Bearer token")

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(411, "length_required", "Content-Length is required")
        if length <= 0 or length > MAX_BODY:
            raise ApiError(413, "body_too_large", "body must be 1..1048576 bytes")
        try:
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "bad_request", "body is not valid JSON")
        if not isinstance(body, dict):
            raise ApiError(400, "bad_request", "body must be a JSON object")
        return body

    # -- routes

    def do_GET(self):
        try:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            elif self.path == "/readyz":
                self._readyz()
            elif self.path == "/v1/models":
                self._models()
            elif self.path.startswith("/v1/models/"):
                self._model_one()
            else:
                raise ApiError(404, "not_found", "unknown path")
        except ApiError as e:
            self._error(e)
        except Exception as e:
            self._error(ApiError(500, "internal", str(e)[:200]))

    def do_POST(self):
        try:
            if self.path == "/v1/chat/completions":
                self._chat()
            else:
                raise ApiError(404, "not_found", "unknown path")
        except ApiError as e:
            self._error(e)
        except Exception as e:
            self._error(ApiError(500, "internal", str(e)[:200]))

    def _readyz(self):
        problems = []
        try:
            load_grants()
        except Exception as e:
            problems.append("grants: " + str(e)[:120])
        if not OPENCLAW_TOKEN:
            problems.append("openclaw gateway token is not configured")
        if not ADAPTER_API_KEY:
            problems.append("adapter API key is not configured")
        if not FORWARD_JWT_SECRET:
            problems.append("forward JWT secret is not configured")
        try:
            conn = http.client.HTTPConnection(
                OPENCLAW_HOST, OPENCLAW_PORT, timeout=2
            )
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status >= 400:
                problems.append(f"openclaw healthz returned {resp.status}")
        except Exception as e:
            problems.append("openclaw gateway unreachable: " + str(e)[:120])
        if problems:
            self._send_json(503, {"ok": False, "problems": problems})
        else:
            self._send_json(200, {"ok": True})

    def _models(self):
        self._authenticate()
        self._send_json(
            200,
            {
                "object": "list",
                "data": [
                    {
                        "id": MODEL_NAME,
                        "object": "model",
                        "created": 0,
                        "owned_by": "chatto",
                    }
                ],
            },
        )

    def _model_one(self):
        self._authenticate()
        wanted = self.path[len("/v1/models/"):]
        if wanted != MODEL_NAME:
            raise ApiError(404, "not_found", "unknown model: " + wanted[:64])
        self._send_json(
            200,
            {"id": MODEL_NAME, "object": "model", "created": 0, "owned_by": "chatto"},
        )

    def _chat(self):
        started = time.time()
        run_id = uuid.uuid4().hex
        identity = None
        auth_mode = None
        chat_id = None
        tool_names = []
        try:
            body = self._read_json_body()
            identity, auth_mode = self._authenticate()
            chat_id = self.headers.get("X-OpenWebUI-Chat-Id") or ""
            if auth_mode == "web" and not chat_id:
                raise ApiError(
                    400, "bad_request", "X-OpenWebUI-Chat-Id header is required"
                )
            if body.get("model") != MODEL_NAME:
                raise ApiError(404, "not_found", "unknown model: " + str(body.get("model"))[:64])
            try:
                grants_doc = load_grants()
            except Exception as e:
                raise ApiError(503, "unavailable", "grants unavailable: " + str(e)[:150])
            if auth_mode == "web":
                username = load_identity_map().get(identity["email"].lower())
            else:
                username = identity.get("username") or None
            grants = effective_grants(grants_doc, username)
            if not grants["chat"]:
                raise ApiError(403, "forbidden", "user may not use chat")
            if not check_rate_limit(
                identity["user_id"], grants["limits"]["messages_per_hour"]
            ):
                raise ApiError(429, "rate_limited", "hourly message limit reached")
            messages = body.get("messages")
            if not isinstance(messages, list) or not messages:
                raise ApiError(400, "bad_request", "messages must be a non-empty list")
            total_chars = 0
            for m in messages:
                if not isinstance(m, dict) or not isinstance(m.get("role"), str):
                    raise ApiError(400, "bad_request", "each message needs a role")
                content = m.get("content")
                if isinstance(content, str):
                    total_chars += len(content)
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            total_chars += len(part["text"])
            if total_chars > grants["limits"]["max_body_chars"]:
                raise ApiError(400, "bad_request", "messages exceed the char limit")
            tools = body.get("tools")
            if tools is not None and not isinstance(tools, list):
                raise ApiError(400, "bad_request", "tools must be a list")
            for tool in tools or []:
                if isinstance(tool, dict):
                    fn = (tool.get("function") or {}).get("name")
                    if isinstance(fn, str):
                        tool_names.append(fn)
            # Read-tool classes, each gated on its own grant. Kubernetes
            # and monitoring follow the same rule (admin role or an
            # explicit grant passes); calendar/email is explicit-grant
            # only, with no admin-role bypass, because it reaches
            # Calum's personal mailbox and Evan is an Open WebUI
            # admin too. The first forbidden class denies the whole
            # request before OpenClaw is called.
            is_admin = identity.get("role") == "admin"
            tool_classes = (
                ("k8s", k8s_tool_names(grants_doc), is_admin or grants["k8s_tools"], "user may not use the Kubernetes tools"),
                ("monitoring", monitoring_tool_names(grants_doc), is_admin or grants["monitoring_tools"], "user may not use the monitoring tools"),
                ("calendar", calendar_tool_names(grants_doc), grants["calendar_tools"], "user may not use the calendar/email tools"),
            )
            for tool_class, known, allowed, message in tool_classes:
                if any(_is_named_tool(n, known) for n in tool_names) and not allowed:
                    audit(
                        "chat.denied",
                        decision="deny",
                        reason="tool_forbidden",
                        tool_class=tool_class,
                        auth=auth_mode,
                        user_hash=_sha(identity["user_id"])[:16],
                        role=identity.get("role"),
                        chat_id=chat_id,
                        tools=tool_names,
                        run_id=run_id,
                    )
                    raise ApiError(403, "forbidden", message)
            # One OpenClaw session per (verified user, Open WebUI
            # conversation). Direct-path callers have no chat id, so
            # their session is per user.
            if auth_mode == "web":
                session_user = f"web:{identity['user_id']}:{chat_id}"
            else:
                session_user = "direct:" + _sha(identity["email"])[:16]
            notify_gateway("web", username, run_id, total_chars, auth_mode)
            upstream_body = {"model": UPSTREAM_MODEL, "messages": messages, "user": session_user}
            for key in (
                "stream",
                "temperature",
                "top_p",
                "max_tokens",
                "max_completion_tokens",
                "frequency_penalty",
                "presence_penalty",
                "stop",
                "seed",
                "tools",
                "tool_choice",
                "stream_options",
            ):
                if key in body:
                    upstream_body[key] = body[key]
            if "stream" not in upstream_body:
                upstream_body["stream"] = False
            stream = bool(upstream_body["stream"])
            try:
                conn, resp = upstream_chat(upstream_body, run_id)
            except UpstreamError as e:
                raise ApiError(502, "upstream_error", "Chatto failed: " + str(e)[:150])
            except Exception as e:
                raise ApiError(502, "upstream_error", "Chatto failed: " + str(e)[:150])
            try:
                if stream:
                    self._relay_stream(conn, resp, run_id, identity, auth_mode, chat_id, tool_names, started)
                else:
                    self._relay_json(conn, resp, run_id, identity, auth_mode, chat_id, tool_names, started)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        except ApiError as e:
            # Audit every denied/errored chat attempt, including
            # unauthenticated ones (then identity is None).
            if e.code != "tool_forbidden":
                audit(
                    "chat.denied" if e.status in (401, 403, 429) else "chat.error",
                    decision="deny" if e.status in (401, 403, 429) else "error",
                    reason=e.code,
                    auth=auth_mode,
                    user_hash=_sha(identity["user_id"])[:16] if identity else None,
                    chat_id=chat_id,
                    run_id=run_id,
                )
            raise

    def _relay_json(self, conn, resp, run_id, identity, auth_mode, chat_id, tool_names, started):
        data = resp.read(1_048_576)
        if resp.status != 200:
            audit(
                "chat.error",
                decision="error",
                reason="upstream_" + str(resp.status),
                auth=auth_mode,
                user_hash=_sha(identity["user_id"])[:16],
                chat_id=chat_id,
                run_id=run_id,
                took_ms=int((time.time() - started) * 1000),
            )
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Chatto-Run-Id", run_id)
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        upstream_id = None
        finish = None
        called = list(tool_names)
        reply_chars = 0
        try:
            obj = json.loads(data.decode("utf-8"))
            if isinstance(obj, dict):
                if isinstance(obj.get("id"), str):
                    upstream_id = obj["id"]
                for choice in obj.get("choices") or []:
                    if isinstance(choice, dict):
                        if isinstance(choice.get("finish_reason"), str):
                            finish = choice["finish_reason"]
                        msg = choice.get("message") or {}
                        if isinstance(msg, dict):
                            if isinstance(msg.get("content"), str):
                                reply_chars += len(msg["content"])
                            for call in msg.get("tool_calls") or []:
                                if isinstance(call, dict):
                                    fn = (call.get("function") or {}).get("name")
                                    if isinstance(fn, str) and fn not in called:
                                        called.append(fn)
        except Exception:
            pass
        audit(
            "chat.ok",
            decision="allow",
            auth=auth_mode,
            user_hash=_sha(identity["user_id"])[:16],
            role=identity.get("role"),
            chat_id=chat_id,
            tools=called,
            upstream_id=upstream_id,
            finish_reason=finish,
            reply_chars=reply_chars,
            took_ms=int((time.time() - started) * 1000),
            run_id=run_id,
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Chatto-Run-Id", run_id)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _relay_stream(self, conn, resp, run_id, identity, auth_mode, chat_id, tool_names, started):
        if resp.status != 200:
            data = resp.read(65536)
            audit(
                "chat.error",
                decision="error",
                reason="upstream_" + str(resp.status),
                auth=auth_mode,
                user_hash=_sha(identity["user_id"])[:16],
                chat_id=chat_id,
                run_id=run_id,
                took_ms=int((time.time() - started) * 1000),
            )
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Chatto-Run-Id", run_id)
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("X-Chatto-Run-Id", run_id)
        self.end_headers()
        upstream_id = None
        finish = None
        called = list(tool_names)
        relayed = 0
        deadline = started + RUN_TIMEOUT_S
        buf = b""
        try:
            while True:
                if time.time() > deadline:
                    break
                chunk = resp.read(8192)
                if not chunk:
                    break
                relayed += len(chunk)
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    uid, fin, tools = _sse_probe(line + b"\n")
                    if uid and not upstream_id:
                        upstream_id = uid
                    if fin:
                        finish = fin
                    for t in tools:
                        if t not in called:
                            called.append(t)
                self._chunk(chunk)
        except (TimeoutError, OSError):
            pass
        finally:
            try:
                self._chunk(b"")
            except (BrokenPipeError, ConnectionResetError):
                pass
        audit(
            "chat.ok",
            decision="allow",
            auth=auth_mode,
            user_hash=_sha(identity["user_id"])[:16],
            role=identity.get("role"),
            chat_id=chat_id,
            tools=called,
            upstream_id=upstream_id,
            finish_reason=finish,
            reply_chars=relayed,
            took_ms=int((time.time() - started) * 1000),
            run_id=run_id,
        )

    def _chunk(self, data):
        self.wfile.write(f"{len(data):X}\r\n".encode())
        self.wfile.write(data)
        self.wfile.write(b"\r\n")
        self.wfile.flush()


def main():
    for name in ("OPENCLAW_GATEWAY_TOKEN", "ADAPTER_API_KEY", "FORWARD_JWT_SECRET"):
        if not os.environ.get(name):
            print(f"chatto-web: {name} is not set; that auth path will fail", flush=True)
    try:
        load_grants()
    except Exception as e:
        print(f"chatto-web: grants failed to load at startup: {e}", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(f"chatto-web listening on :{PORT} upstream={OPENCLAW_HOST}:{OPENCLAW_PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
