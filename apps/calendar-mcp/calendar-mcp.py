#!/usr/bin/env python3
"""calendar-mcp: read-only Google Calendar + Gmail tool server for Open WebUI.

Speaks MCP Streamable HTTP on :8080 (/mcp). It answers exactly three
tools, all reads -- there is no send, create, update, or delete code
path anywhere in this file:

  calendar_events  upcoming events on the primary calendar
                   (summary, start, end). No calendar writes.
  email_search     search mail (subject/from/date/snippet per hit).
                   No send, no labels, no trash.
  email_read       read one message body (text only, truncated).

Provider decision (design doc section 11 left this open; recon for
step 2 found no calendar or mail service anywhere in the repo or the
cluster -- no Gmail/Calendar/Fastmail/CalDAV config in Git, no mail
or calendar namespace -- so the default stands): Google Calendar +
Gmail, read-only. If Calum later picks another provider, this
service is replaced, not extended with writes.

Credentials live out-of-band only, in the optional
calendar-mcp-credentials Secret (key google-credentials.json):
{"client_id", "client_secret", "refresh_token"}. The refresh token
must have been issued with read-only scopes only
(calendar.readonly, gmail.readonly); the service never requests any
other scope and never sees a password. The access token is refreshed
in memory and never logged. With no credentials configured, every
tool call fails closed with a plain "not configured" error -- the
pod still runs and answers healthz/readyz, it just returns no data.

Access control, from the outside in:
  1. chatto-web adapter: a chat request carrying one of these tools
     is 403 unless the user is explicitly granted calendar_tools in
     apps/family-agent/chatto-web-grants.json. There is NO admin-role
     bypass here, because this service reads Calum's personal mailbox
     and Evan is an Open WebUI admin too. Only Calum is granted.
  2. This server, on every tools/call: it verifies the signed
     per-request user JWT Open WebUI forwards
     (X-OpenWebUI-User-Jwt, HS256, same secret the adapter uses)
     and authorises the original requester against the same grant
     table (apps/mcp_auth.py; grants.json is a CI-checked copy of
     the adapter's table). Only an explicitly granted calendar_tools
     user passes -- an admin without the grant is denied at
     execution, before anything is read. The plain
     X-OpenWebUI-User-* headers are never trusted: without the
     shared secret they are forgeable. This check lands BEFORE any
     real account is connected: no Google credentials exist for
     this service yet, and none are created by this change.
  3. Open WebUI: this connection is deliberately NOT wired into
     TOOL_SERVER_CONNECTIONS yet. The per-user execution check
     above now exists, but there are still no credentials, so
     wiring it would only serve "not configured" errors. Wiring
     waits on Calum installing the credentials Secret and a
     decision to list it. Until then the tool is verified directly
     at the MCP layer.
  4. NetworkPolicy: only pods labelled app=openwebui in namespace
     openwebui can reach port 8080 (the verify pod runs with that
     label), and this pod can only egress to DNS and to public
     HTTPS (Google APIs).
  5. This server: read endpoints only, result caps, no caller-
     supplied URLs, hosts, or credentials.

Image: stock python:3.13-slim, code arrives via ConfigMap from Git,
the same pattern as the chatto-web adapter. No third-party packages.
"""

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mcp_auth

TOOL_CLASS = "calendar"

CREDENTIALS_PATH = os.environ.get(
    "CREDENTIALS_PATH", "/credentials/google-credentials.json"
)
PORT = int(os.environ.get("PORT", "8080"))
QUERY_TIMEOUT_S = 15
MAX_CHARS = 8000
PROTOCOL_VERSION = "2025-06-18"
TOKEN_URL = "https://oauth2.googleapis.com/token"
CALENDAR_URL = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
GMAIL_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages"

NOT_CONFIGURED = (
    "Calendar/email is not configured: no Google credentials are "
    "installed for this service. Nothing was read."
)

_credentials = None  # loaded once at startup; None means unconfigured
_token = {"access_token": None, "expires_at": 0.0}
_token_lock = threading.Lock()


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(fields)
    try:
        print(json.dumps(rec, sort_keys=True), flush=True)
    except Exception:
        pass


def load_credentials():
    global _credentials
    try:
        with open(CREDENTIALS_PATH, encoding="utf-8") as f:
            doc = json.load(f)
        if not (
            isinstance(doc, dict)
            and isinstance(doc.get("client_id"), str)
            and isinstance(doc.get("client_secret"), str)
            and isinstance(doc.get("refresh_token"), str)
        ):
            raise ValueError("credentials file is missing a field")
        _credentials = doc
    except Exception as e:
        _credentials = None
        print(f"calendar-mcp: no usable Google credentials: {e}", flush=True)


def access_token():
    """Refresh the OAuth access token if needed. Returns str or None."""
    if _credentials is None:
        return None
    with _token_lock:
        now = time.time()
        if _token["access_token"] and now < _token["expires_at"] - 60:
            return _token["access_token"]
        body = urllib.parse.urlencode(
            {
                "client_id": _credentials["client_id"],
                "client_secret": _credentials["client_secret"],
                "refresh_token": _credentials["refresh_token"],
                "grant_type": "refresh_token",
            }
        ).encode()
        req = urllib.request.Request(
            TOKEN_URL, data=body, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=QUERY_TIMEOUT_S) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
        token = doc.get("access_token")
        if not isinstance(token, str) or not token:
            return None
        _token["access_token"] = token
        _token["expires_at"] = now + int(doc.get("expires_in", 3600))
        return token


def google_get(url, params):
    """GET a Google API URL with the access token. Returns parsed JSON."""
    token = access_token()
    if token is None:
        raise ValueError("not configured")
    full = url + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(
        full, method="GET", headers={"Authorization": "Bearer " + token}
    )
    try:
        with urllib.request.urlopen(req, timeout=QUERY_TIMEOUT_S) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ValueError("Google API returned " + str(e.code))


def _iso(value, default):
    if value is None:
        return default
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("time must be an ISO-8601 string")
    return value


def _max_results(value, default, cap):
    if value is None:
        return default
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("max_results must be an integer")
    if value < 1 or value > cap:
        raise ValueError(f"max_results must be 1..{cap}")
    return value


def _headers(payload):
    out = {}
    for h in payload.get("headers") or []:
        if isinstance(h, dict) and isinstance(h.get("name"), str):
            out[h["name"].lower()] = h.get("value") or ""
    return out


def _body_text(payload):
    """First text/plain part of a Gmail payload, decoded, truncated."""
    if not isinstance(payload, dict):
        return ""
    mime = payload.get("mimeType") or ""
    if mime == "text/plain":
        data = (payload.get("body") or {}).get("data") or ""
        try:
            raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
            return raw.decode("utf-8", "replace")
        except Exception:
            return ""
    for part in payload.get("parts") or []:
        text = _body_text(part)
        if text:
            return text
    return ""


def _cap(text):
    if len(text) <= MAX_CHARS:
        return text
    return text[:MAX_CHARS] + "\n[truncated: output capped at 8000 chars]"


def run_tool(name, args, auth):
    """Run one tool. Returns (text, is_error).

    auth is the mcp_auth.authorize() result for the original
    requester; it is only used for the audit log (hashed user id,
    role, chat id -- never email or name). Authorisation already
    happened before this is called, so a granted call with no
    credentials still returns "not configured" here.
    """
    if _credentials is None:
        return NOT_CONFIGURED, True
    if not isinstance(args, dict):
        return "arguments must be an object", True
    started = time.time()
    try:
        if name == "calendar_events":
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            later = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 7 * 86400)
            )
            params = {
                "timeMin": _iso(args.get("time_min"), now),
                "timeMax": _iso(args.get("time_max"), later),
                "maxResults": _max_results(args.get("max_results"), 10, 50),
                "singleEvents": "true",
                "orderBy": "startTime",
            }
            extra = {k for k in args if k not in ("time_min", "time_max", "max_results")}
            if extra:
                return "unknown arguments: " + ", ".join(sorted(extra)), True
            doc = google_get(CALENDAR_URL, params)
            lines = ["Upcoming calendar events:"]
            for ev in doc.get("items") or []:
                start = (ev.get("start") or {}).get("dateTime") or (ev.get("start") or {}).get("date") or "?"
                end = (ev.get("end") or {}).get("dateTime") or (ev.get("end") or {}).get("date") or "?"
                lines.append(f"{start} - {end}: {ev.get('summary') or '(no title)'}")
            text, count = _cap("\n".join(lines)), len(doc.get("items") or [])
        elif name == "email_search":
            query = args.get("query")
            if not isinstance(query, str) or not query.strip() or len(query) > 500:
                return "query must be a non-empty string (max 500 chars)", True
            extra = {k for k in args if k not in ("query", "max_results")}
            if extra:
                return "unknown arguments: " + ", ".join(sorted(extra)), True
            limit = _max_results(args.get("max_results"), 10, 20)
            doc = google_get(GMAIL_URL, {"q": query, "maxResults": limit})
            lines = [f"Mail matching {query!r}:"]
            count = 0
            for msg in doc.get("messages") or []:
                meta = google_get(
                    GMAIL_URL + "/" + msg["id"],
                    {"format": "metadata", "metadataHeaders": "Subject,From,Date"},
                )
                h = _headers(meta.get("payload") or {})
                lines.append(
                    f"id {msg['id']} | {h.get('date', '?')} | "
                    f"from {h.get('from', '?')} | {h.get('subject', '(no subject)')}"
                )
                count += 1
            text = _cap("\n".join(lines))
        elif name == "email_read":
            message_id = args.get("message_id")
            if not isinstance(message_id, str) or not message_id.strip() or len(message_id) > 128:
                return "message_id must be a non-empty string", True
            extra = {k for k in args if k != "message_id"}
            if extra:
                return "unknown arguments: " + ", ".join(sorted(extra)), True
            if "/" in message_id or ".." in message_id:
                return "invalid message_id", True
            doc = google_get(
                GMAIL_URL + "/" + message_id, {"format": "full"}
            )
            h = _headers(doc.get("payload") or {})
            body = _body_text(doc.get("payload") or {})
            text = _cap(
                f"Subject: {h.get('subject', '(no subject)')}\n"
                f"From: {h.get('from', '?')}\n"
                f"Date: {h.get('date', '?')}\n\n{body}"
            )
            count = 1
        else:
            return "unknown tool: " + str(name)[:64], True
    except ValueError as e:
        audit(
            "tool.error",
            decision="error",
            tool=name,
            user_hash=mcp_auth.user_hash(auth["user_id"]),
            role=auth["role"],
            chat_id=auth["chat_id"],
            took_ms=int((time.time() - started) * 1000),
        )
        return "Calendar/email read failed: " + str(e)[:150], True
    except Exception as e:
        audit(
            "tool.error",
            decision="error",
            tool=name,
            user_hash=mcp_auth.user_hash(auth["user_id"]),
            role=auth["role"],
            chat_id=auth["chat_id"],
            took_ms=int((time.time() - started) * 1000),
        )
        return "Calendar/email read failed: " + type(e).__name__, True
    audit(
        "tool.ok",
        decision="allow",
        tool=name,
        user_hash=mcp_auth.user_hash(auth["user_id"]),
        role=auth["role"],
        chat_id=auth["chat_id"],
        results=count,
        took_ms=int((time.time() - started) * 1000),
    )
    return text, False


# ---------------------------------------------------------------- MCP


TOOLS = [
    {
        "name": "calendar_events",
        "description": "List upcoming events on the primary Google Calendar (read-only). Optional time_min/time_max are ISO-8601; defaults to now through 7 days ahead. No calendar writes exist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "time_min": {"type": "string", "description": "Earliest event start, ISO-8601. Defaults to now."},
                "time_max": {"type": "string", "description": "Latest event start, ISO-8601. Defaults to 7 days ahead."},
                "max_results": {"type": "integer", "description": "Max events, 1-50. Defaults to 10."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "email_search",
        "description": "Search Gmail (read-only) with a Gmail search query. Returns message id, date, sender, and subject per hit. No send, labels, or trash exist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Gmail search query, e.g. 'from:evan subject:lab'."},
                "max_results": {"type": "integer", "description": "Max hits, 1-20. Defaults to 10."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "email_read",
        "description": "Read one Gmail message body as text (read-only). Pass a message_id from email_search.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message_id": {"type": "string", "description": "Gmail message id from email_search."},
            },
            "required": ["message_id"],
            "additionalProperties": False,
        },
    },
]

TOOL_NAMES = {t["name"] for t in TOOLS}


def rpc_result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def rpc_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_rpc(req, headers=None):
    """Handle one JSON-RPC request. Returns (status, body-or-None).

    tools/call authorises the original requester first
    (mcp_auth.authorize): only an explicitly granted calendar_tools
    user passes, admin role or not. A denied call never reaches
    run_tool, so no Google call is ever made for it. initialize /
    tools/list / ping execute nothing and stay open.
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
            "serverInfo": {"name": "calendar-mcp", "version": "0.1.0"},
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
        result = {"content": [{"type": "text", "text": text}], "isError": is_error}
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
                # Ready even when unconfigured: the pod runs and fails
                # closed per tool call, rather than crash-looping.
                # configured=false is reported, not hidden. But the
                # forward JWT secret is required: without it no
                # requester can be verified, so every tools/call
                # would deny -- fail the rollout loudly instead.
                problems = []
                if not mcp_auth.FORWARD_JWT_SECRET:
                    problems.append("forward JWT secret is not configured")
                if problems:
                    self._send_json(
                        503,
                        {
                            "ok": False,
                            "configured": _credentials is not None,
                            "problems": problems,
                        },
                    )
                else:
                    self._send_json(
                        200, {"ok": True, "configured": _credentials is not None}
                    )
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
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Mcp-Session-Id", "calendar-mcp")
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
                self._send_json(400, rpc_error(None, -32700, "body is not valid JSON"))
                return
            status, body = handle_rpc(req, self.headers)
            extra = None
            if (
                isinstance(req, dict)
                and req.get("method") == "initialize"
                and status == 200
            ):
                extra = {"Mcp-Session-Id": "calendar-mcp"}
            self._send_json(status, body, extra_headers=extra)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self._send_json(500, {"error": str(e)[:150]})
            except Exception:
                pass


def main():
    load_credentials()
    print(
        f"calendar-mcp listening on :{PORT} configured={_credentials is not None} "
        f"forward_jwt={'configured' if mcp_auth.FORWARD_JWT_SECRET else 'MISSING'}",
        flush=True,
    )
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
