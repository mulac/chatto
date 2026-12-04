# Admin broker v1 — gated SSH to nodes and direct cluster writes, admin-only.
#
# Design doc sections 7, 10 step 5. The agent NEVER gets a key, an SSH
# key, or kubectl credentials. This service is the only thing that holds
# them: it runs a command over Tailscale SSH, or applies a Kubernetes
# API call, only for a request stamped with an admin identity, and it
# logs every decision (allowed and denied).
#
# Stdlib-only Python 3.12. No third-party packages: the container image
# is stock python:3.12-slim (arm64 digest, pinned in admin-broker.yaml
# — the pod is pinned to thor) and this file arrives via ConfigMap.
#
# Authentication, two paths (same as chatto-web, apps/family-agent):
#   a. Web path: Authorization: Bearer <broker API key> (out-of-band
#      Secret, held by the calling platform component) PLUS
#      X-OpenWebUI-User-Jwt, the signed forward JWT Open WebUI mints
#      (HS256, iss=open-webui, 300s expiry). The email in the JWT is
#      mapped to a Pocket ID username by the out-of-band identity
#      Secret (same file shape as chatto-web-identity).
#   b. Direct path: Authorization: Bearer <Pocket ID JWT>, validated
#      locally against Pocket ID's JWKS (RS256 signature, iss, exp)
#      and requiring this service as audience
#      (aud contains POCKET_ID_EXPECTED_AUD). A live token issued for
#      any other audience is rejected — the PR #63 lesson. No scope
#      is enforced: Pocket ID clients here carry no broker scope and
#      the audience is the binding check.
# Either path yields a Pocket ID preferred_username; the grant table
# (admin-grants.json, in Git, re-read per request) decides whether that
# user may use `ssh` or `cluster-write`. Calum only, in v1.
#
# Authorization is enforced here AND by RBAC (the pod's ServiceAccount
# can only do what the ClusterRole allows) AND by the allowlists below.
# A request that fails any layer is refused and audited; nothing is
# executed for a non-admin identity.
#
# SSH: the broker shells out to `tailscale ssh <node> -- <argv>` with
# no shell (argv only, subprocess, no shell=True). The node must be
# thor, slate or flint, and the command must match an exact template
# below. There is no free-form command, no flag injection (templates
# fix the argv), and no SSH key anywhere: the pod's own Tailscale
# identity is the credential, via the tailscaled it supervises (see
# ensure_tailscale). When the broker runs on a host whose own daemon
# is already up (the thor test run), it uses that daemon instead.
#
# Cluster writes: structured JSON ops over the Kubernetes API using
# the pod's ServiceAccount token (or KUBECONFIG when set, for the
# thor test run). No kubectl binary is involved. Ops in v1:
#   get            read-only, fixed kind list, never Secrets/ConfigMaps
#   rollout-restart  Deployment/StatefulSet/DaemonSet, patch only
#   apply          one object, kinds Deployment/StatefulSet/DaemonSet/
#                  Service/ConfigMap, host-escape fields rejected
#   delete-pod     one pod (restart-by-delete), never in kube-system
#                  or flux-system
# Mutating ops are refused in kube-system and flux-system in v1.
# Nothing else exists: no exec, no port-forward, no proxy, no
# arbitrary apply, no delete of anything but a single pod.
#
# Audit: one JSON line per decision to stdout and to AUDIT_PATH
# (PVC). Who, which tool, what shape, allowed/denied, exit code,
# timing, output sizes. Never message content, tokens, keys, JWTs,
# or manifest bodies — kind/name/namespace only.
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
BROKER_API_KEY = os.environ.get("BROKER_API_KEY", "")
FORWARD_JWT_SECRET = os.environ.get("FORWARD_JWT_SECRET", "")
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/admin-grants.json")
IDENTITY_PATH = os.environ.get("IDENTITY_PATH", "/identity/identity.json")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/data/audit.log")
POCKET_ID_ISSUER = os.environ.get(
    "POCKET_ID_ISSUER", "https://id.tail1bf2c0.ts.net"
)
# JWKS comes from the issuer over the tailnet, NOT from the
# in-cluster pocket-id Service: pocket-id-ingress admits only the
# tailscale namespace on 1411, so no consumer pod can reach the
# ClusterIP URL (proven live: connection refused from an
# unpolicied pod). The issuer serves the same keys; the broker's
# egress already admits 100.64.0.0/10:443 for this.
POCKET_ID_JWKS_URL = os.environ.get(
    "POCKET_ID_JWKS_URL",
    "https://id.tail1bf2c0.ts.net/.well-known/jwks.json",
)
POCKET_ID_EXPECTED_AUD = os.environ.get(
    "POCKET_ID_EXPECTED_AUD", "https://admin-broker.tail1bf2c0.ts.net"
)
KUBECONFIG = os.environ.get("KUBECONFIG", "")
TAILSCALE_BIN = os.environ.get("TAILSCALE_BIN", "tailscale")
TAILSCALE_SOCKET = os.environ.get("TAILSCALE_SOCKET", "")
TAILSCALE_AUTHKEY = os.environ.get("TAILSCALE_AUTHKEY", "")
TAILSCALE_HOSTNAME = os.environ.get("TAILSCALE_HOSTNAME", "admin-broker")
MAX_BODY = 65_536
MAX_OUTPUT = 32_768
SSH_TIMEOUT_S = 60
K8S_TIMEOUT_S = 30
JWKS_CACHE_S = 300
RATE_PER_HOUR = 60

ALLOWED_NODES = {"thor", "slate", "flint"}
# systemctl units the broker may query or restart. k3s (the control
# plane itself) is deliberately NOT restartable through the broker in
# v1; k3s-agent restarts are the known-safe path (see design notes).
SSH_STATUS_UNITS = {"k3s", "k3s-agent", "lab-flint-fans"}
SSH_RESTART_UNITS = {"k3s-agent", "lab-flint-fans"}
# Namespaces mutating ops are refused in, in v1.
PROTECTED_NAMESPACES = {"kube-system", "flux-system"}

# ---------------------------------------------------------------- audit


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(fields)
    line = json.dumps(rec, sort_keys=True)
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


# ---------------------------------------------------------------- grants


def load_grants():
    with open(GRANTS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "defaults" not in doc:
        raise ValueError("grants file must have defaults")
    return doc


def load_identity_map():
    """Out-of-band email -> Pocket ID preferred_username map.

    Same file shape as chatto-web-identity. Missing file or Secret
    means no mappings exist yet.
    """
    try:
        with open(IDENTITY_PATH, encoding="utf-8") as f:
            doc = json.load(f)
    except (FileNotFoundError, OSError, ValueError):
        return {}
    if not isinstance(doc, dict):
        return {}
    return doc.get("emails") or {}


def effective_tools(grants, username):
    entry = None
    if username:
        entry = grants.get("users", {}).get(username)
    if entry is None:
        entry = grants["defaults"]
    tools = entry.get("tools") or []
    return [t for t in tools if isinstance(t, str)]


def granted(tools, wanted):
    return "*" in tools or wanted in tools


# ---------------------------------------------------------------- rate limit

_rate_lock = threading.Lock()
_rate_buckets = {}


def check_rate_limit(key, limit=RATE_PER_HOUR):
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

    Returns {user_id, email, role}. Raises ValueError.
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

_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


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
    """Verify an RS256 JWT against a {kid: JWK} map. Returns payload.

    RSA verification is a modular exponentiation on public values
    only; no private key is involved. Raises ValueError.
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
    expected = (
        b"\x00\x01"
        + b"\xff" * (len(em) - len(_SHA256_DER_PREFIX) - len(digest) - 3)
        + b"\x00"
        + _SHA256_DER_PREFIX
        + digest
    )
    if not hmac.compare_digest(em, expected):
        raise ValueError("RS256 signature mismatch")
    return payload


def verify_pocket_id_token(token):
    """Validate a Pocket ID JWT locally: signature, iss, exp, aud.

    Returns {user_id, email, role, username}. Raises ValueError.
    """
    keys = _fetch_jwks()
    try:
        payload = _verify_rs256(token, keys)
    except ValueError as e:
        if "unknown kid" in str(e):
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


# ---------------------------------------------------------------- tailscale supervision


def _ts_base_cmd():
    cmd = [TAILSCALE_BIN]
    if TAILSCALE_SOCKET:
        cmd += ["--socket", TAILSCALE_SOCKET]
    return cmd


def _tailscaled_bin():
    d = os.path.dirname(TAILSCALE_BIN)
    return os.path.join(d, "tailscaled") if d else "tailscaled"


def _ts_env(extra=None):
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
    }
    if extra:
        env.update(extra)
    return env


def tailscale_usable():
    """True if a tailscaled answers `tailscale status` right now."""
    try:
        r = subprocess.run(
            _ts_base_cmd() + ["status"],
            capture_output=True,
            timeout=15,
            env=_ts_env(),
        )
        return r.returncode == 0
    except Exception:
        return False


_ts_state = {"proc": None, "up": False, "lock": threading.Lock()}


def ensure_tailscale_once():
    """Bring up this pod's own tailscaled, once, if an auth key exists.

    With TAILSCALE_AUTHKEY set (out-of-band Secret), the broker runs
    its own tailscaled in userspace-networking mode (no NET_ADMIN,
    runs as nobody) and brings it up with the key, tagged
    tag:admin-broker. The Tailscale ACL must allow that tag to SSH
    as root to thor/slate/flint — an admin-console step, see the PR.
    Without an auth key, the broker uses whatever daemon already
    answers (the thor test run); in the cluster that means it is not
    ready until the Secret exists.
    """
    if not TAILSCALE_AUTHKEY:
        return tailscale_usable()
    with _ts_state["lock"]:
        if _ts_state["up"] and tailscale_usable():
            return True
        sock = TAILSCALE_SOCKET or "/tmp/ts/tailscaled.sock"
        state = os.environ.get("TAILSCALE_STATE", "/tmp/ts/tailscaled.state")
        try:
            os.makedirs(os.path.dirname(sock), exist_ok=True)
        except Exception:
            pass
        proc = _ts_state["proc"]
        if proc is None or proc.poll() is not None:
            try:
                proc = subprocess.Popen(
                    [
                        _tailscaled_bin(),
                        "--socket",
                        sock,
                        "--state",
                        state,
                        "--tun=userspace-networking",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=_ts_env(),
                )
                _ts_state["proc"] = proc
            except Exception as e:
                audit("broker.tailscale_error", error=str(e)[:150])
                return False
        for _ in range(30):
            if tailscale_usable():
                break
            time.sleep(1)
        if not tailscale_usable():
            return False
        try:
            r = subprocess.run(
                _ts_base_cmd()
                + [
                    "up",
                    "--hostname",
                    TAILSCALE_HOSTNAME,
                    "--advertise-tags=tag:admin-broker",
                    "--accept-dns=false",
                ],
                capture_output=True,
                timeout=60,
                env=_ts_env({"TS_AUTHKEY": TAILSCALE_AUTHKEY}),
            )
            if r.returncode != 0:
                audit(
                    "broker.tailscale_error",
                    error=r.stderr.decode("utf-8", "replace")[:150],
                )
                return False
        except Exception as e:
            audit("broker.tailscale_error", error=str(e)[:150])
            return False
        _ts_state["up"] = True
        return True


def _tailscale_supervisor():
    while True:
        try:
            ensure_tailscale_once()
        except Exception:
            pass
        time.sleep(30)


# ---------------------------------------------------------------- SSH allowlist


class Denied(ValueError):
    """A request refused before execution. status is the HTTP code."""


    def __init__(self, message, status=403):
        super().__init__(message)
        self.status = status


def validate_ssh(node, command):
    """Validate an SSH request. Returns (argv, is_write).

    argv is the exact command to run on the node. Raises Denied.
    No shell is ever involved: the caller passes argv to subprocess.
    """
    if not isinstance(node, str) or node not in ALLOWED_NODES:
        raise Denied("unknown or disallowed node", 403)
    if (
        not isinstance(command, list)
        or not command
        or len(command) > 6
        or not all(isinstance(c, str) and c and len(c) <= 128 for c in command)
        or any("\n" in c or "\x00" in c for c in command)
    ):
        raise Denied("command must be a short argv list", 400)
    read_only = [
        ["hostname"],
        ["uptime"],
        ["uname", "-a"],
        ["nvidia-smi"],
        # kubectl over SSH works on a node with a kubeconfig (thor);
        # slate/flint have none, so it fails there with kubectl's own
        # connection error, faithfully returned.
        ["kubectl", "get", "nodes"],
        ["kubectl", "get", "pods", "-A"],
    ]
    if command in read_only:
        return command, False
    if len(command) == 3 and command[0] == "systemctl":
        if command[1] in ("status", "is-active") and command[2] in SSH_STATUS_UNITS:
            return command, False
        if command[1] == "restart" and command[2] in SSH_RESTART_UNITS:
            return command, True
    raise Denied("command is not on the SSH allowlist", 403)


def run_ssh(node, argv, timeout=SSH_TIMEOUT_S):
    """Run an allowlisted command on a node over Tailscale SSH."""
    cmd = _ts_base_cmd() + ["ssh", node, "--"] + argv
    try:
        r = subprocess.run(
            cmd, capture_output=True, timeout=timeout, env=_ts_env()
        )
    except subprocess.TimeoutExpired:
        raise Denied("ssh command timed out", 504)
    except FileNotFoundError:
        raise Denied("tailscale binary is not available", 503)
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace")
    return r.returncode, out, err


# ---------------------------------------------------------------- Kubernetes API client


def _b64_field(text, name):
    m = re.search(
        r"(?m)^\s*" + re.escape(name) + r":\s*(\S+)\s*$", text
    )
    if not m:
        raise ValueError("kubeconfig is missing " + name)
    return base64.b64decode(m.group(1))


def _plain_field(text, name):
    m = re.search(
        r"(?m)^\s*" + re.escape(name) + r":\s*(\S+)\s*$", text
    )
    if not m:
        raise ValueError("kubeconfig is missing " + name)
    return m.group(1)


class K8sClient:
    """Minimal Kubernetes API client over stdlib urllib.

    Credentials: KUBECONFIG file when set (thor test run), else the
    pod's ServiceAccount token + CA (in-cluster). No kubectl binary.
    """

    def __init__(self):
        if KUBECONFIG:
            with open(KUBECONFIG, encoding="utf-8") as f:
                text = f.read()
            server = _plain_field(text, "server")
            ca_data = _b64_field(text, "certificate-authority-data")
            cert_data = _b64_field(text, "client-certificate-data")
            key_data = _b64_field(text, "client-key-data")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=ca_data.decode("utf-8"))
            tmp = "/tmp/broker-k8s-client.pem"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(cert_data.decode("utf-8"))
                f.write(key_data.decode("utf-8"))
            os.chmod(tmp, 0o600)
            ctx.load_cert_chain(tmp)
            self.server = server.rstrip("/")
            self.ctx = ctx
            self.token = None
            return
        token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ca_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        with open(token_path, encoding="utf-8") as f:
            self.token = f.read().strip()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=ca_path)
        self.server = "https://kubernetes.default.svc:443"
        self.ctx = ctx

    def request(self, method, path, body=None):
        url = self.server + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        if isinstance(body, dict) and body.get("_patch_type"):
            headers["Content-Type"] = body.pop("_patch_type")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=K8S_TIMEOUT_S, context=self.ctx) as resp:
                raw = resp.read()
                return resp.status, raw
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except Exception as e:
            raise Denied("kubernetes API unreachable: " + str(e)[:150], 502)

    def request_json(self, method, path, body=None):
        status, raw = self.request(method, path, body)
        try:
            return status, json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            return status, {"_raw": raw.decode("utf-8", "replace")[:MAX_OUTPUT]}


_k8s_client = None
_k8s_lock = threading.Lock()


def get_k8s_client():
    global _k8s_client
    with _k8s_lock:
        if _k8s_client is None:
            _k8s_client = K8sClient()
        return _k8s_client


# ---------------------------------------------------------------- kubectl op validation

READ_KINDS = {
    "nodes": ("api", "/api/v1/nodes"),
    "pods": ("api", "/api/v1/namespaces/{ns}/pods"),
    "deployments": ("apps", "/apis/apps/v1/namespaces/{ns}/deployments"),
    "statefulsets": ("apps", "/apis/apps/v1/namespaces/{ns}/statefulsets"),
    "daemonsets": ("apps", "/apis/apps/v1/namespaces/{ns}/daemonsets"),
    "replicasets": ("apps", "/apis/apps/v1/namespaces/{ns}/replicasets"),
    "services": ("api", "/api/v1/namespaces/{ns}/services"),
    "events": ("api", "/api/v1/namespaces/{ns}/events"),
    "jobs": ("batch", "/apis/batch/v1/namespaces/{ns}/jobs"),
    "cronjobs": ("batch", "/apis/batch/v1/namespaces/{ns}/cronjobs"),
    "namespaces": ("api", "/api/v1/namespaces"),
    "persistentvolumeclaims": (
        "api",
        "/api/v1/namespaces/{ns}/persistentvolumeclaims",
    ),
}
NAMESPACED_READ = {
    "pods",
    "deployments",
    "statefulsets",
    "daemonsets",
    "replicasets",
    "services",
    "events",
    "jobs",
    "cronjobs",
    "persistentvolumeclaims",
}
RESTART_KINDS = {
    "deployment": "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
    "statefulset": "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}",
    "daemonset": "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}",
}
APPLY_KINDS = {
    ("apps/v1", "Deployment"): "/apis/apps/v1/namespaces/{ns}/deployments",
    ("apps/v1", "StatefulSet"): "/apis/apps/v1/namespaces/{ns}/statefulsets",
    ("apps/v1", "DaemonSet"): "/apis/apps/v1/namespaces/{ns}/daemonsets",
    ("v1", "Service"): "/api/v1/namespaces/{ns}/services",
    ("v1", "ConfigMap"): "/api/v1/namespaces/{ns}/configmaps",
}
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def _check_name(value, what="name"):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise Denied("invalid " + what, 400)
    if not NAME_RE.match(value):
        raise Denied("invalid " + what, 400)
    return value


def _check_namespace(ns, mutating=False):
    _check_name(ns, "namespace")
    if mutating and ns in PROTECTED_NAMESPACES:
        raise Denied("mutating ops are refused in " + ns, 403)
    return ns


def validate_pod_template(spec, where):
    """Reject host-escape fields in a pod template spec."""
    if not isinstance(spec, dict):
        raise Denied("invalid pod spec in " + where, 400)
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(field) is True:
            raise Denied(where + " sets " + field, 403)
    for vol in spec.get("volumes") or []:
        if isinstance(vol, dict) and "hostPath" in vol:
            raise Denied(where + " uses a hostPath volume", 403)
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for c in spec.get(key) or []:
            if not isinstance(c, dict):
                raise Denied("invalid container in " + where, 400)
            if not isinstance(c.get("image"), str) or not c.get("image"):
                raise Denied("container without an image in " + where, 400)
            sc = c.get("securityContext") or {}
            if isinstance(sc, dict) and sc.get("privileged") is True:
                raise Denied(where + " requests a privileged container", 403)
            for p in c.get("ports") or []:
                if isinstance(p, dict) and p.get("hostPort"):
                    raise Denied(where + " requests a hostPort", 403)


def validate_apply_manifest(manifest):
    """Validate one object to apply. Returns (collection_path, ns, name)."""
    if not isinstance(manifest, dict):
        raise Denied("manifest must be a JSON object", 400)
    key = (manifest.get("apiVersion"), manifest.get("kind"))
    if key not in APPLY_KINDS:
        raise Denied("kind is not applyable through the broker", 403)
    meta = manifest.get("metadata")
    if not isinstance(meta, dict):
        raise Denied("manifest needs metadata", 400)
    ns = _check_namespace(meta.get("namespace") or "", mutating=True)
    name = _check_name(meta.get("name") or "")
    if manifest["kind"] in ("Deployment", "StatefulSet", "DaemonSet"):
        template = ((manifest.get("spec") or {}).get("template") or {}).get("spec")
        validate_pod_template(template, manifest["kind"] + "/" + name)
    return APPLY_KINDS[key].format(ns=ns), ns, name


def validate_kubectl_op(body):
    """Validate a /v1/kubectl body. Returns a normalised op dict."""
    if not isinstance(body, dict):
        raise Denied("body must be a JSON object", 400)
    op = body.get("op")
    if op == "get":
        kind = body.get("kind")
        if kind not in READ_KINDS:
            raise Denied("kind is not readable through the broker", 403)
        ns = body.get("namespace")
        name = body.get("name")
        if kind in NAMESPACED_READ:
            ns = _check_namespace(ns or "default")
            if ns == "all" and kind != "pods":
                raise Denied("namespace 'all' applies to pods only", 400)
        elif ns is not None:
            raise Denied("namespace does not apply to " + kind, 400)
        if name is not None:
            _check_name(name)
        return {"op": "get", "kind": kind, "namespace": ns, "name": name}
    if op == "rollout-restart":
        kind = body.get("kind")
        if kind not in RESTART_KINDS:
            raise Denied("kind is not restartable through the broker", 403)
        ns = _check_namespace(body.get("namespace") or "", mutating=True)
        name = _check_name(body.get("name") or "")
        return {"op": "rollout-restart", "kind": kind, "namespace": ns, "name": name}
    if op == "apply":
        path, ns, name = validate_apply_manifest(body.get("manifest"))
        return {
            "op": "apply",
            "manifest": body["manifest"],
            "path": path,
            "namespace": ns,
            "name": name,
        }
    if op == "delete-pod":
        ns = _check_namespace(body.get("namespace") or "", mutating=True)
        name = _check_name(body.get("name") or "")
        return {"op": "delete-pod", "namespace": ns, "name": name}
    raise Denied("unknown or missing op", 400)


def run_kubectl_op(op):
    """Execute a validated op. Returns (status, result_dict)."""
    client = get_k8s_client()
    if op["op"] == "get":
        _, base = READ_KINDS[op["kind"]]
        if op["kind"] == "nodes":
            path = "/api/v1/nodes"
        elif op["kind"] == "namespaces":
            path = "/api/v1/namespaces"
        elif op["kind"] == "pods" and op["namespace"] == "all":
            path = "/api/v1/pods"
        else:
            path = base.format(ns=op["namespace"])
        if op.get("name"):
            path += "/" + op["name"]
        status, raw = client.request("GET", path)
        if status >= 400:
            raise Denied("kubernetes API returned " + str(status), 502)
        text = raw.decode("utf-8", "replace")
        if len(text) > MAX_OUTPUT:
            text = text[:MAX_OUTPUT]
        return status, {"output": text, "truncated": len(raw) > MAX_OUTPUT}
    if op["op"] == "rollout-restart":
        path = RESTART_KINDS[op["kind"]].format(
            ns=op["namespace"], name=op["name"]
        )
        patch = {
            "_patch_type": "application/merge-patch+json",
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": time.strftime(
                                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                            )
                        }
                    }
                }
            },
        }
        status, result = client.request_json("PATCH", path, patch)
        if status >= 400:
            raise Denied("kubernetes API returned " + str(status), 502)
        return status, {"restarted": op["kind"] + "/" + op["name"]}
    if op["op"] == "apply":
        manifest = dict(op["manifest"])
        meta = dict(manifest.get("metadata") or {})
        path = op["path"]
        status, existing = client.request_json(
            "GET", path + "/" + op["name"]
        )
        if status == 200:
            meta["resourceVersion"] = existing.get("metadata", {}).get(
                "resourceVersion"
            )
            manifest["metadata"] = meta
            status, _ = client.request_json(
                "PUT", path + "/" + op["name"], manifest
            )
            action = "updated"
        elif status == 404:
            meta.pop("resourceVersion", None)
            manifest["metadata"] = meta
            status, _ = client.request_json("POST", path, manifest)
            action = "created"
        else:
            raise Denied("kubernetes API returned " + str(status), 502)
        if status >= 400:
            raise Denied("kubernetes API returned " + str(status), 502)
        return status, {"applied": action, "name": op["name"]}
    if op["op"] == "delete-pod":
        path = "/api/v1/namespaces/{ns}/pods/{name}".format(
            ns=op["namespace"], name=op["name"]
        )
        status, _ = client.request_json("DELETE", path)
        if status >= 400:
            raise Denied("kubernetes API returned " + str(status), 502)
        return status, {"deleted": "pod/" + op["name"]}
    raise Denied("unknown op", 400)


# ---------------------------------------------------------------- HTTP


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

        identity is {username, email, user_id}. username may be "" for
        an authenticated user with no grant-table entry (defaults).
        """
        token = self._bearer()
        if BROKER_API_KEY and hmac.compare_digest(token, BROKER_API_KEY):
            jwt = self.headers.get("X-OpenWebUI-User-Jwt") or ""
            if not jwt:
                raise ApiError(
                    401,
                    "unauthorized",
                    "broker key without a verified Open WebUI user JWT",
                )
            try:
                identity = verify_forward_jwt(jwt)
            except ValueError as e:
                raise ApiError(
                    401, "unauthorized", "forward JWT rejected: " + str(e)
                )
            username = load_identity_map().get(identity["email"]) or ""
            return {
                "username": username,
                "email": identity["email"],
                "user_id": identity["user_id"],
            }, "web"
        if token.count(".") == 2:
            try:
                identity = verify_pocket_id_token(token)
            except ValueError as e:
                raise ApiError(
                    401, "unauthorized", "Pocket ID token rejected: " + str(e)
                )
            except Exception as e:
                raise ApiError(
                    502,
                    "upstream_error",
                    "Pocket ID check failed: " + str(e)[:150],
                )
            return {
                "username": identity["username"],
                "email": identity["email"],
                "user_id": identity["user_id"],
            }, "direct"
        raise ApiError(401, "unauthorized", "unrecognized Bearer token")

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(411, "length_required", "Content-Length is required")
        if length <= 0 or length > MAX_BODY:
            raise ApiError(413, "body_too_large", "body must be 1..65536 bytes")
        try:
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "bad_request", "body is not valid JSON")
        if not isinstance(body, dict):
            raise ApiError(400, "bad_request", "body must be a JSON object")
        return body

    def _check_admin(self, tool):
        """Authenticate + grant-check for an admin tool.

        Returns (identity, auth_mode, tools). Raises ApiError(401/403).
        The grant decision is audited by the caller via _audit_call.
        """
        identity, auth_mode = self._authenticate()
        try:
            grants = load_grants()
        except Exception as e:
            raise ApiError(
                503, "unavailable", "grants unavailable: " + str(e)[:150]
            )
        tools = effective_tools(grants, identity["username"])
        if not check_rate_limit(identity["username"] or identity["user_id"]):
            raise ApiError(429, "rate_limited", "rate limit exceeded")
        if not granted(tools, tool):
            raise ApiError(
                403,
                "forbidden",
                "user is not granted " + tool,
            )
        return identity, auth_mode, tools

    def _audit_call(
        self, identity, auth_mode, tool, summary, decision, status, **extra
    ):
        audit(
            "broker.request",
            user=identity.get("username") or "",
            user_id=identity.get("user_id") or "",
            auth_mode=auth_mode,
            tool=tool,
            summary=summary,
            decision=decision,
            status=status,
            **extra,
        )

    # -- routes

    def do_GET(self):
        try:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            elif self.path == "/readyz":
                self._readyz()
            else:
                raise ApiError(404, "not_found", "unknown path")
        except ApiError as e:
            self._error(e)
        except Exception as e:
            self._error(ApiError(500, "internal", str(e)[:200]))

    def do_POST(self):
        try:
            if self.path == "/v1/ssh":
                self._ssh()
            elif self.path == "/v1/kubectl":
                self._kubectl()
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
        if not BROKER_API_KEY:
            problems.append("broker API key is not configured")
        if not FORWARD_JWT_SECRET:
            problems.append("forward JWT secret is not configured")
        ts_bin = TAILSCALE_BIN
        if "/" not in ts_bin:
            ts_bin = shutil.which(ts_bin) or ""
        if not ts_bin or not os.path.isfile(ts_bin):
            problems.append("tailscale binary is not available")
        elif not tailscale_usable() and not TAILSCALE_AUTHKEY:
            problems.append("tailscale daemon is not answering")
        try:
            get_k8s_client()
        except Exception as e:
            problems.append("kubernetes credentials: " + str(e)[:120])
        if problems:
            self._send_json(503, {"ok": False, "problems": problems})
        else:
            self._send_json(200, {"ok": True})

    def _ssh(self):
        started = time.time()
        run_id = uuid.uuid4().hex
        identity = {"username": "", "user_id": ""}
        auth_mode = ""
        summary = "tool=ssh"
        audited = False
        try:
            body = self._read_json_body()
            identity, auth_mode, _ = self._check_admin("ssh")
            try:
                argv, is_write = validate_ssh(
                    body.get("node"), body.get("command")
                )
            except Denied as e:
                audited = True
                self._audit_call(
                    identity, auth_mode, "ssh",
                    "node=" + str(body.get("node"))[:32],
                    "denied", e.status, reason=str(e)[:120],
                )
                raise ApiError(e.status, "forbidden", str(e))
            summary = "node=" + body["node"] + " argv=" + " ".join(argv)
            try:
                rc, out, err = run_ssh(body["node"], argv)
            except Denied as e:
                audited = True
                self._audit_call(
                    identity, auth_mode, "ssh", summary, "error",
                    e.status, reason=str(e)[:120],
                )
                raise ApiError(e.status, "upstream_error", str(e))
            ms = int((time.time() - started) * 1000)
            self._audit_call(
                identity, auth_mode, "ssh", summary, "allowed", 200,
                exit_code=rc, ms=ms,
                out_bytes=len(out.encode("utf-8")),
                err_bytes=len(err.encode("utf-8")),
                write=is_write,
            )
            self._send_json(
                200,
                {
                    "node": body["node"],
                    "exit_code": rc,
                    "stdout": out[:MAX_OUTPUT],
                    "stderr": err[:MAX_OUTPUT],
                    "truncated": len(out) > MAX_OUTPUT or len(err) > MAX_OUTPUT,
                    "run_id": run_id,
                },
            )
        except ApiError as e:
            if not audited and e.status in (401, 403, 429, 503):
                self._audit_call(
                    identity, auth_mode, "ssh", summary,
                    "denied", e.status, reason=e.message[:120],
                )
            raise

    def _kubectl(self):
        started = time.time()
        run_id = uuid.uuid4().hex
        identity = {"username": "", "user_id": ""}
        auth_mode = ""
        summary = "tool=cluster-write"
        audited = False
        try:
            body = self._read_json_body()
            identity, auth_mode, _ = self._check_admin("cluster-write")
            try:
                op = validate_kubectl_op(body)
            except Denied as e:
                audited = True
                self._audit_call(
                    identity, auth_mode, "cluster-write",
                    "op=" + str(body.get("op"))[:32],
                    "denied", e.status, reason=str(e)[:120],
                )
                raise ApiError(e.status, "forbidden", str(e))
            summary = "op=" + op["op"]
            if op["op"] == "get":
                summary += " kind=" + op["kind"]
                if op.get("namespace"):
                    summary += " ns=" + op["namespace"]
                if op.get("name"):
                    summary += " name=" + op["name"]
            elif op["op"] == "apply":
                summary += (
                    " kind=" + op["manifest"].get("kind", "")
                    + " ns=" + op["namespace"]
                    + " name=" + op["name"]
                )
            else:
                summary += " ns=" + op.get("namespace", "") + " name=" + op.get("name", "")
            try:
                status, result = run_kubectl_op(op)
            except Denied as e:
                audited = True
                self._audit_call(
                    identity, auth_mode, "cluster-write", summary, "error",
                    e.status, reason=str(e)[:120],
                )
                raise ApiError(e.status, "upstream_error", str(e))
            ms = int((time.time() - started) * 1000)
            self._audit_call(
                identity, auth_mode, "cluster-write", summary, "allowed",
                status, ms=ms,
            )
            result = dict(result)
            result["run_id"] = run_id
            self._send_json(status, result)
        except ApiError as e:
            if not audited and e.status in (401, 403, 429, 503):
                self._audit_call(
                    identity, auth_mode, "cluster-write", summary,
                    "denied", e.status, reason=e.message[:120],
                )
            raise


def main():
    if TAILSCALE_AUTHKEY or os.environ.get("TAILSCALE_SUPERVISE", "") == "1":
        t = threading.Thread(target=_tailscale_supervisor, daemon=True)
        t.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    audit("broker.start", port=PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
