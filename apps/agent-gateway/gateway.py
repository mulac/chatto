# Agent gateway v1 — identity + routing + grant checks in front of Chatto.
#
# Stdlib-only Python 3.12. No third-party packages: the container image is
# stock python:3.12-slim and this file arrives via ConfigMap from Git.
#
# What it does, per request to POST /v1/route:
#   1. Takes a Pocket ID access token (Authorization: Bearer) and verifies it
#      against Pocket ID itself via the OIDC userinfo endpoint. A token
#      Pocket ID rejects is rejected here; no local JWT validation in v1.
#   2. Resolves the user (Pocket ID preferred_username) and groups.
#   3. Checks the grant table (grants.json, from Git, re-read per request):
#      which agents the user may use, which tools, and rate/char limits.
#      Users without an entry get `defaults` (read-only). Groups are NOT
#      used for grants in v1 on purpose: a Pocket ID group such as
#      homelab-admins does not confer agent-platform admin.
#   4. For channel "whatsapp", additionally requires a WhatsApp binding for
#      that user in the out-of-band bindings Secret (number -> user). The
#      gateway only checks that a binding EXISTS for the user; the number
#      itself never leaves the Secret and is never logged.
#   5. Delivers the message to Chatto over the OpenClaw gateway WebSocket
#      protocol (chat.send) on a per-user session key, waits for the final
#      reply, and returns it.
#
# Identity downstream in v1 is the per-user session key plus the audit log
# (who, which agent, which channel, which tools, sizes, timing). The message
# text sent to Chatto is NOT modified. Per-message identity stamping inside
# the agent turn needs OpenClaw-side support and is deferred.
#
# Audit: one JSON line per decision to stdout and to AUDIT_PATH. Never logs
# message/reply content, tokens, or phone numbers — sizes only.
import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ISSUER = os.environ.get("POCKET_ID_ISSUER", "https://id.tail1bf2c0.ts.net")
OPENCLAW_WS = os.environ.get(
    "OPENCLAW_WS", "ws://family-agent-gateway.family-agent.svc.cluster.local:18789"
)
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/grants.json")
BINDINGS_PATH = os.environ.get("BINDINGS_PATH", "/bindings/bindings.json")
TOKEN_FILE = os.environ.get("TOKEN_FILE", "/secrets/token")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/data/audit.log")
PORT = int(os.environ.get("PORT", "8080"))
RUN_TIMEOUT_S = 150
USERINFO_CACHE_S = 60
DISCOVERY_CACHE_S = 3600

AGENT_ID = "chatto"  # the only agent wired in v1


def log_line(obj):
    line = json.dumps(obj, sort_keys=True)
    try:
        print(line, flush=True)
    except Exception:
        pass
    if AUDIT_PATH:
        try:
            with open(AUDIT_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(fields)
    log_line(rec)


# ---------------------------------------------------------------- OIDC

_discovery_cache = {"at": 0.0, "doc": None}
_discovery_lock = threading.Lock()
_userinfo_cache = {}
_userinfo_lock = threading.Lock()


def fetch_json(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_discovery():
    with _discovery_lock:
        now = time.time()
        if _discovery_cache["doc"] and now - _discovery_cache["at"] < DISCOVERY_CACHE_S:
            return _discovery_cache["doc"]
        doc = fetch_json(ISSUER.rstrip("/") + "/.well-known/openid-configuration")
        if doc.get("issuer") != ISSUER:
            raise ValueError("issuer mismatch in discovery document")
        if "userinfo_endpoint" not in doc:
            raise ValueError("no userinfo_endpoint in discovery document")
        _discovery_cache["doc"] = doc
        _discovery_cache["at"] = now
        return doc


def verify_token(token):
    """Verify a Pocket ID access token via the userinfo endpoint.

    Pocket ID itself validates the token; a 401 here means it is not a
    live token. Returns the userinfo claims (sub, preferred_username,
    email, groups). Cached briefly per token hash.
    """
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _userinfo_lock:
        hit = _userinfo_cache.get(key)
        if hit and time.time() < hit[0]:
            return hit[1]
    doc = get_discovery()
    try:
        info = fetch_json(
            doc["userinfo_endpoint"],
            headers={"Authorization": "Bearer " + token},
            timeout=10,
        )
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ValueError("token rejected by Pocket ID")
        raise
    if not isinstance(info, dict) or not info.get("sub") or not info.get("preferred_username"):
        raise ValueError("userinfo missing sub/preferred_username")
    info = {
        "sub": info["sub"],
        "username": info["preferred_username"],
        "email": info.get("email"),
        "groups": info.get("groups") or [],
    }
    with _userinfo_lock:
        _userinfo_cache[key] = (time.time() + USERINFO_CACHE_S, info)
    return info


# ---------------------------------------------------------------- grants

def load_grants():
    with open(GRANTS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "users" not in doc or "defaults" not in doc:
        raise ValueError("grants file must have users and defaults")
    return doc


def load_bindings():
    """Out-of-band WhatsApp bindings: {"bindings": {"<number>": "<user>"}}.

    Missing file or Secret means no WhatsApp bindings exist yet.
    """
    try:
        with open(BINDINGS_PATH, encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {}
    if not isinstance(doc, dict):
        return {}
    return doc.get("bindings") or {}


def effective_grants(grants, username):
    entry = grants["users"].get(username)
    if entry is None:
        entry = grants["defaults"]
    agents = entry.get("agents") or []
    tools = entry.get("tools") or []
    limits = entry.get("limits") or {}
    return {
        "agents": agents,
        "tools": tools,
        "limits": {
            "messages_per_hour": int(limits.get("messages_per_hour", 30)),
            "max_message_chars": int(limits.get("max_message_chars", 2000)),
        },
    }


def granted(granted_list, wanted):
    return "*" in granted_list or wanted in granted_list


# ---------------------------------------------------------------- rate limit

_rate_lock = threading.Lock()
_rate_buckets = {}


def check_rate_limit(username, limit):
    now = time.time()
    with _rate_lock:
        bucket = _rate_buckets.setdefault(username, deque())
        while bucket and now - bucket[0] > 3600:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


# ---------------------------------------------------------------- OpenClaw WS client (stdlib RFC 6455)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("websocket closed while reading")
        buf += chunk
    return buf


class WSClient:
    def __init__(self, url, timeout=10):
        if not url.startswith("ws://"):
            raise ValueError("only ws:// URLs are supported in v1")
        rest = url[5:]
        hostport, _, path = rest.partition("/")
        host, _, port = hostport.partition(":")
        self.host = host
        self.port = int(port or 80)
        self.path = "/" + path if path else "/"
        self.timeout = timeout
        self.sock = None
        self._buf = b""

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("websocket handshake: connection closed")
            resp += chunk
            if len(resp) > 65536:
                raise ConnectionError("websocket handshake: response too large")
        head, _, rest = resp.partition(b"\r\n\r\n")
        self._buf = rest
        lines = head.decode("latin-1").split("\r\n")
        if " 101 " not in lines[0]:
            raise ConnectionError("websocket handshake failed: " + lines[0][:120])
        accept = None
        for line in lines[1:]:
            if line.lower().startswith("sec-websocket-accept:"):
                accept = line.split(":", 1)[1].strip()
        expect = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode()).digest()
        ).decode()
        if accept != expect:
            raise ConnectionError("websocket handshake: bad accept key")

    def _read_from_buf(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_text(self, text):
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self):
        """Return the next complete text message, or None on close."""
        fragments = []
        while True:
            b1, b2 = self._read_from_buf(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._read_from_buf(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._read_from_buf(8))[0]
            if b2 & 0x80:
                self._read_from_buf(4)  # server frames are not masked; skip if set
            payload = self._read_from_buf(ln) if ln else b""
            if opcode == 9:  # ping -> pong
                self._send_control(0xA, payload)
                continue
            if opcode == 8:  # close
                return None
            if opcode == 10:  # pong
                continue
            if opcode in (1, 0):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")
            # binary frames (2) are ignored

    def _send_control(self, opcode, payload):
        mask = os.urandom(4)
        header = bytes([0x80 | opcode, 0x80 | len(payload)]) + mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(header + masked)

    def close(self):
        try:
            self._send_control(0x8, struct.pack(">H", 1000))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


class OpenClawError(Exception):
    pass


def chat_with_chatto(message, session_key, idempotency_key):
    """Send one message to Chatto via the OpenClaw gateway WS protocol.

    Returns the assistant's final reply text. Raises OpenClawError or
    TimeoutError.
    """
    with open(TOKEN_FILE, encoding="utf-8") as f:
        token = f.read().strip()
    if not token:
        raise OpenClawError("empty OpenClaw gateway token")
    ws = WSClient(OPENCLAW_WS, timeout=10)
    ws.connect()
    deadline = time.time() + RUN_TIMEOUT_S
    next_id = [0]

    def call(method, params, timeout_s=30):
        next_id[0] += 1
        rid = f"gw-{next_id[0]}"
        ws.send_text(json.dumps({"type": "req", "id": rid, "method": method, "params": params}))
        wait_until = time.time() + timeout_s
        pending_events = []
        while time.time() < wait_until:
            remaining = wait_until - time.time()
            ws.sock.settimeout(max(0.1, min(10, remaining)))
            try:
                raw = ws.recv_text()
            except socket.timeout:
                continue
            if raw is None:
                raise OpenClawError("websocket closed during " + method)
            msg = json.loads(raw)
            if msg.get("type") == "res" and msg.get("id") == rid:
                if not msg.get("ok"):
                    raise OpenClawError(
                        f"{method} rejected: {json.dumps(msg.get('error') or msg.get('payload') or {})[:300]}"
                    )
                return msg.get("payload"), pending_events
            pending_events.append(msg)
        raise OpenClawError("timeout waiting for " + method)

    try:
        hello, _ = call(
            "connect",
            {
                "minProtocol": 4,
                "maxProtocol": 4,
                "client": {
                    "id": "gateway-client",
                    "version": "0.1.0",
                    "platform": "linux",
                    "mode": "backend",
                },
                "role": "operator",
                "scopes": ["operator.read", "operator.write"],
                "auth": {"token": token},
            },
            timeout_s=15,
        )
        if not isinstance(hello, dict) or "hello-ok" not in hello:
            raise OpenClawError("unexpected hello response")
        ack, _ = call(
            "chat.send",
            {
                "sessionKey": session_key,
                "message": message,
                "idempotencyKey": idempotency_key,
            },
            timeout_s=30,
        )
        if not isinstance(ack, dict) or ack.get("status") not in ("started", "ok"):
            raise OpenClawError("chat.send not started: " + json.dumps(ack)[:200])
        deltas = []
        final_text = None
        while time.time() < deadline:
            ws.sock.settimeout(max(0.1, min(10, deadline - time.time())))
            try:
                raw = ws.recv_text()
            except socket.timeout:
                continue
            except (ConnectionError, OSError) as e:
                raise OpenClawError("websocket closed during run: " + str(e))
            if raw is None:
                raise OpenClawError("websocket closed during run")
            msg = json.loads(raw)
            if msg.get("type") != "event":
                continue
            payload = msg.get("payload") or {}
            if msg.get("event") == "chat":
                state = payload.get("state")
                if state == "delta":
                    delta = payload.get("delta") or {}
                    if isinstance(delta.get("text"), str):
                        deltas.append(delta["text"])
                elif state == "final":
                    message_obj = payload.get("message") or {}
                    parts = message_obj.get("content") or []
                    texts = [p.get("text", "") for p in parts if p.get("type") == "text"]
                    final_text = "".join(texts)
                    return final_text if final_text else "".join(deltas)
        raise TimeoutError(f"Chatto did not finish within {RUN_TIMEOUT_S}s")
    finally:
        ws.close()


# ---------------------------------------------------------------- HTTP API

class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def sanitize_username(username):
    return re.sub(r"[^A-Za-z0-9._-]", "-", username)[:64].strip("-") or "user"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep stdout for audit JSON only
        pass

    def _send_json(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, err):
        self._send_json(err.status, {"error": {"code": err.code, "message": err.message}})

    def _bearer_token(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            raise ApiError(401, "unauthorized", "missing Bearer token")
        token = auth[7:].strip()
        if not token:
            raise ApiError(401, "unauthorized", "empty Bearer token")
        return token

    def _authenticate(self):
        token = self._bearer_token()
        try:
            user = verify_token(token)
        except ValueError as e:
            raise ApiError(401, "unauthorized", str(e))
        except Exception as e:
            raise ApiError(502, "upstream_error", "Pocket ID userinfo failed: " + str(e)[:200])
        return user

    def do_GET(self):
        try:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            elif self.path == "/readyz":
                self._readyz()
            elif self.path == "/v1/whoami":
                self._whoami()
            else:
                raise ApiError(404, "not_found", "unknown path")
        except ApiError as e:
            self._error(e)
        except Exception as e:
            self._error(ApiError(500, "internal", str(e)[:200]))

    def do_POST(self):
        try:
            if self.path == "/v1/route":
                self._route()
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
        try:
            get_discovery()
        except Exception as e:
            problems.append("pocket-id discovery: " + str(e)[:120])
        if not os.path.isfile(TOKEN_FILE):
            problems.append("openclaw token file missing")
        try:
            hostport = OPENCLAW_WS[5:].partition("/")[0]
            host, _, port = hostport.partition(":")
            with socket.create_connection((host, int(port or 80)), timeout=2):
                pass
        except Exception as e:
            problems.append("openclaw gateway unreachable: " + str(e)[:120])
        if problems:
            self._send_json(503, {"ok": False, "problems": problems})
        else:
            self._send_json(200, {"ok": True})

    def _whoami(self):
        user = self._authenticate()
        try:
            grants = effective_grants(load_grants(), user["username"])
        except Exception as e:
            raise ApiError(503, "unavailable", "grants unavailable: " + str(e)[:150])
        self._send_json(
            200,
            {
                "user": user["username"],
                "email": user.get("email"),
                "groups": user["groups"],
                "agents": grants["agents"],
                "tools": grants["tools"],
                "limits": grants["limits"],
            },
        )

    def _route(self):
        started = time.time()
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 65536:
            raise ApiError(400, "bad_request", "body must be 1..65536 bytes")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "bad_request", "body is not valid JSON")
        if not isinstance(body, dict):
            raise ApiError(400, "bad_request", "body must be a JSON object")

        user = None
        try:
            user = self._authenticate()
        except ApiError as e:
            audit("route.denied", decision="deny", reason=e.code, user=None,
                  channel=body.get("channel", "web") if isinstance(body, dict) else "web",
                  agent=body.get("agent") if isinstance(body, dict) else None,
                  tools=body.get("tools") or ["chat"] if isinstance(body, dict) else ["chat"])
            raise
        username = user["username"]
        channel = body.get("channel", "web")
        if channel not in ("web", "whatsapp"):
            raise ApiError(400, "bad_request", "channel must be web or whatsapp")
        agent = body.get("agent")
        message = body.get("message")
        wanted_tools = body.get("tools") or ["chat"]
        if not isinstance(wanted_tools, list) or not all(isinstance(t, str) for t in wanted_tools):
            raise ApiError(400, "bad_request", "tools must be a list of strings")

        try:
            grants_doc = load_grants()
        except Exception as e:
            raise ApiError(503, "unavailable", "grants unavailable: " + str(e)[:150])
        grants = effective_grants(grants_doc, username)

        audit_fields = {
            "user": username,
            "groups": user["groups"],
            "channel": channel,
            "agent": agent,
            "tools": wanted_tools,
        }
        try:
            if agent != AGENT_ID:
                raise ApiError(404, "not_found", f"unknown agent: {agent}")
            if not granted(grants["agents"], agent):
                raise ApiError(403, "forbidden", f"user may not use agent {agent}")
            for tool in wanted_tools:
                if not granted(grants["tools"], tool):
                    raise ApiError(403, "forbidden", f"user may not use tool {tool}")
            if not isinstance(message, str) or not message.strip():
                raise ApiError(400, "bad_request", "message must be a non-empty string")
            if len(message) > grants["limits"]["max_message_chars"]:
                raise ApiError(
                    400,
                    "bad_request",
                    f"message exceeds {grants['limits']['max_message_chars']} chars",
                )
            if channel == "whatsapp":
                bindings = load_bindings()
                bound_users = set(bindings.values())
                if username not in bound_users:
                    raise ApiError(403, "forbidden", "no WhatsApp binding for this user")
            if not check_rate_limit(username, grants["limits"]["messages_per_hour"]):
                raise ApiError(429, "rate_limited", "hourly message limit reached")
        except ApiError as e:
            audit("route.denied", decision="deny", reason=e.code, **audit_fields)
            raise

        session_key = (
            f"agent:default:gateway-{sanitize_username(username)}"
        )
        idempotency_key = body.get("idempotency_key") or uuid.uuid4().hex
        try:
            reply = chat_with_chatto(message, session_key, idempotency_key)
        except TimeoutError as e:
            audit("route.error", decision="error", reason="timeout",
                  message_chars=len(message), **audit_fields)
            raise ApiError(504, "upstream_timeout", str(e))
        except Exception as e:
            audit("route.error", decision="error", reason="upstream",
                  message_chars=len(message), **audit_fields)
            raise ApiError(502, "upstream_error", "Chatto failed: " + str(e)[:200])
        took_ms = int((time.time() - started) * 1000)
        audit(
            "route.ok",
            decision="allow",
            message_chars=len(message),
            reply_chars=len(reply or ""),
            took_ms=took_ms,
            **audit_fields,
        )
        self._send_json(
            200,
            {
                "user": username,
                "agent": agent,
                "channel": channel,
                "session_key": session_key,
                "reply": reply,
                "reply_chars": len(reply or ""),
                "took_ms": took_ms,
            },
        )


def main():
    try:
        load_grants()
    except Exception as e:
        print(f"gateway: grants failed to load at startup: {e}", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print(f"agent-gateway listening on :{PORT} issuer={ISSUER}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
