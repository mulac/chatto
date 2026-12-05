#!/usr/bin/env python3
"""mcp_auth: per-requester authorisation for the read-only MCP servers.

Shared by apps/monitoring-mcp and apps/calendar-mcp -- the two files
are byte-identical, and ci/scripts/validate.py fails the build if
they drift (same for the grants.json copies; see below).

Why this exists: Open WebUI's MCP client calls the tool server
directly, so the adapter's chat-request check is not the execution
check. With ENABLE_FORWARD_USER_INFO_HEADERS=true and
FORWARD_USER_INFO_HEADER_JWT_SECRET set, Open WebUI forwards the
requesting user's identity on every MCP call as a signed HS256 JWT
(X-OpenWebUI-User-Jwt, iss=open-webui, 300s expiry -- the same
header and secret the chatto-web adapter already verifies). This
module verifies that JWT and authorises the original requester
against the same grant table the adapter uses
(apps/family-agent/chatto-web-grants.json, copied into each MCP app
dir; CI enforces the copies match the master).

Rules, per tool class (same as the adapter):
  monitoring: the Open WebUI admin role passes, or an explicit
      monitoring_tools grant. (Lab infrastructure data.)
  calendar:   explicit calendar_tools grant only -- no admin-role
      bypass, because the service reads Calum's personal mailbox
      and Evan is an Open WebUI admin too. Only Calum is granted.

Fail-closed, throughout:
  - No JWT, an unverifiable or expired JWT, or a user with no grant
    for the tool class: denied.
  - The plain X-OpenWebUI-User-* headers are NEVER trusted: without
    the shared secret they are forgeable by anything that can reach
    the port, so they are ignored entirely.
  - FORWARD_JWT_SECRET unset, or the grants file unloadable: denied.
  - Identity is checked on tools/call only. initialize, tools/list,
    ping and healthz stay open: they execute nothing, and Open
    WebUI's connection check calls them with no user attached.
    The connection itself is admin-only in Open WebUI and the
    NetworkPolicy admits only the Open WebUI pod.

Audit: the caller logs one JSON line per decision with the user id
hashed (never the email or name) plus role, tool and chat id.
"""

import base64
import hashlib
import hmac
import json
import os
import time

FORWARD_JWT_SECRET = os.environ.get("FORWARD_JWT_SECRET", "")
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/grants/grants.json")
IDENTITY_PATH = os.environ.get("IDENTITY_PATH", "/identity/identity.json")


class AuthError(Exception):
    """The requester is not authorised for this tool call."""

    def __init__(self, message, user_hash=None, role=None):
        super().__init__(message)
        self.message = message
        self.user_hash = user_hash
        self.role = role


def user_hash(user_id):
    return hashlib.sha256(str(user_id).encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------- JWT (HS256, stdlib only)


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
    Same verification as the chatto-web adapter.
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


# ---------------------------------------------------------------- grants (same semantics as the adapter)


def load_grants():
    with open(GRANTS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "defaults" not in doc:
        raise ValueError("grants file must have defaults")
    return doc


def load_identity_map():
    """Out-of-band email -> Pocket ID preferred_username map.

    Same Secret pattern as the adapter (chatto-web-identity): the
    web identity carries an email, the grant table is keyed by
    preferred_username. Missing file or Secret means no mappings
    exist yet. Returns {"<email>": "<username>", ...}.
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
    return {
        "chat": bool(entry.get("chat", True)),
        "k8s_tools": bool(entry.get("k8s_tools", False)),
        "monitoring_tools": bool(entry.get("monitoring_tools", False)),
        "calendar_tools": bool(entry.get("calendar_tools", False)),
    }


# ---------------------------------------------------------------- authorise one tool call


def _header(headers, name):
    if headers is None:
        return ""
    try:
        return headers.get(name) or ""
    except Exception:
        return ""


def authorize(headers, tool_class):
    """Verify the forwarded user JWT and authorise one tool class.

    headers is the HTTP request headers (or a plain dict in tests).
    tool_class is "monitoring" or "calendar".
    Returns {"user_id", "email", "role", "username", "chat_id"}.
    Raises AuthError on any failure; the message is safe to log
    (no token, email, or name in it).
    """
    if not FORWARD_JWT_SECRET:
        raise AuthError("forward JWT secret is not configured")
    token = _header(headers, "X-OpenWebUI-User-Jwt")
    if not token:
        raise AuthError("no verified user identity was forwarded")
    try:
        identity = verify_forward_jwt(token)
    except ValueError as e:
        raise AuthError("forward JWT rejected: " + str(e))
    try:
        grants_doc = load_grants()
    except Exception as e:
        raise AuthError(
            "grants unavailable: " + str(e)[:120],
            user_hash=user_hash(identity["user_id"]),
            role=identity.get("role"),
        )
    username = load_identity_map().get(identity["email"].lower())
    grants = effective_grants(grants_doc, username)
    if tool_class == "monitoring":
        allowed = identity.get("role") == "admin" or grants["monitoring_tools"]
    elif tool_class == "calendar":
        allowed = grants["calendar_tools"]
    else:
        raise AuthError(
            "unknown tool class: " + tool_class,
            user_hash=user_hash(identity["user_id"]),
            role=identity.get("role"),
        )
    if not allowed:
        raise AuthError(
            "user is not authorised for this tool class",
            user_hash=user_hash(identity["user_id"]),
            role=identity.get("role"),
        )
    return {
        "user_id": identity["user_id"],
        "email": identity["email"],
        "role": identity["role"],
        "username": username,
        "chat_id": _header(headers, "X-OpenWebUI-Chat-Id"),
    }
