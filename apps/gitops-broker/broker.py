# GitOps write broker v2 — design doc sections 4, 7, 10 step 4.
#
# Stdlib-only Python 3.12. No third-party packages: the container image is
# stock python:3.12-slim and this file arrives via ConfigMap from Git, the
# same pattern as apps/agent-gateway/gateway.py and the family-agent
# sync-config script.
#
# What it does, per request to POST /v1/pr:
#   1. Takes a Pocket ID access token (Authorization: Bearer) and validates
#      it LOCALLY as a JWT against Pocket ID's JWKS (RS256 signature,
#      iss, exp) — the same shape as apps/admin-broker/broker.py — AND
#      requires this service as audience: the token's `aud` must contain
#      POCKET_ID_EXPECTED_AUD (default
#      https://gitops-broker.tail1bf2c0.ts.net, the Pocket ID API
#      resource for this broker). A live Pocket ID token issued for any
#      other audience — e.g. an Open WebUI token, whose aud is the Open
#      WebUI client — is rejected. There is deliberately NO userinfo
#      fallback: userinfo proves the token is a live Pocket ID token,
#      but says nothing about what it was issued for, and a token
#      issued for another service must never authorise a write here.
#      The caller (the agent gateway / Chatto) obtains the token from
#      Pocket ID for this broker's API resource; Pocket ID access
#      tokens are short-lived (60 minutes by default, configurable
#      per client), so a stolen token is only useful briefly and only
#      for this service. Setup is in README.md.
#   2. Keys the grant on the stable Pocket ID subject: the grant table
#      (gitops-grants.json, from Git, re-read per request) is keyed by
#      `sub`, never by username or email — usernames can change, the
#      subject never does. Each grant entry carries a short username
#      handle (used for the agent/<user>/ branch prefix and the audit
#      log — "calum", not the email-shaped Pocket ID username), the
#      tools, the rate limit, and the repos + path prefixes that user
#      may propose changes in. A user with no grant, or a grant without
#      gitops-write, gets 403. No grant, no write — ever.
#   3. Validates the request hard: repo must be in the caller's grant
#      (and in the broker-wide allowlist, mulac/chatto);
#      base must be "main"; the new branch must be agent/<user>/<slug>
#      under the grant's username and must not already exist; EVERY
#      file must fall under one of the granted path prefixes for that
#      repo; files are capped in count and size, must be UTF-8 text,
#      and secret-looking paths (.env, *.pem, *.key, *secret*,
#      credentials*, id_rsa*, .github/workflows) are refused. There is
#      NO code path that writes to main: the broker only creates a
#      branch from main and opens a PR targeting main. Direct push to
#      main is impossible by construction, not just by policy.
#   4. Verifies, on every write, that main is actually protected on
#      GitHub: branch protection must require at least one approving
#      review before merge, apply to administrators, and have no review
#      bypass allowances. Missing or insufficient protection returns
#      503 main_not_protected. This needs Administration: Read-only on the
#      broker's token (see README.md).
#   5. Uses the GitHub credential server-side (a fine-grained token in
#      the out-of-band gitops-broker-github Secret, read from a file).
#      The agent never sees the token, and the token value is never
#      logged. If the Secret is absent, the broker starts but /readyz
#      fails and every write returns 503 credential_not_configured:
#      fail closed.
#   6. Creates the PR through the GitHub git-data API: blobs -> tree ->
#      commit -> branch ref -> pull request. One commit per request.
#   7. Logs every decision as one JSON line to stdout and to AUDIT_PATH:
#      who (username from the grant + Pocket ID sub), repo, branch, file
#      paths + byte sizes, result, PR number/URL. Never file contents,
#      never tokens, never the request body.
#
# dry_run: with "dry_run": true the broker runs steps 1-4 and returns the
# would-be branch, file list and validation result without creating
# anything on GitHub. That is the proof path while no GitHub credential
# exists yet. (Step 4 is skipped in dry_run when no credential exists,
# and reported as unchecked_no_credential.)
#
# Rate limit: per subject, max_prs_per_hour from the grant table
# (default 5). The limit counts accepted (non-dry-run) PR creations.
#
# Endpoints:
#   GET  /healthz  — 200 when the process is up (no auth).
#   GET  /readyz   — 200 only when grants load AND the GitHub token file
#                     exists and is non-empty AND the expected audience
#                     is configured. 503 otherwise.
#   POST /v1/pr    — the write path above. Always JSON in, JSON out.
import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ISSUER = os.environ.get("POCKET_ID_ISSUER", "https://id.tail1bf2c0.ts.net")
# The Pocket ID API resource this broker is. A token is accepted only if
# its aud contains this value. This is the binding Calum's review asked
# for: a token issued for Open WebUI, or for any other service, has a
# different aud and is rejected even though Pocket ID itself issued it.
# The value must match the API resource created in Pocket ID (README.md);
# the default is the resource identifier to create, not a guess.
EXPECTED_AUD = os.environ.get(
    "POCKET_ID_EXPECTED_AUD", "https://gitops-broker.tail1bf2c0.ts.net"
)
JWKS_URL = os.environ.get(
    "POCKET_ID_JWKS_URL", "https://id.tail1bf2c0.ts.net/.well-known/jwks.json"
)
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/gitops-grants.json")
TOKEN_FILE = os.environ.get("GITHUB_TOKEN_FILE", "/secrets/github-token")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/data/audit.log")
GITHUB_API = os.environ.get("GITHUB_API_BASE", "https://api.github.com").rstrip("/")
PORT = int(os.environ.get("PORT", "8080"))
JWKS_CACHE_S = 300

# The only repositories the broker will ever write to. A grant may narrow
# this further per user, never widen it: the agent asked for a repo
# outside this list gets 400, and a repo inside it but outside their
# grant gets 403 repo_not_granted.
ALLOWED_REPOS = {"mulac/chatto"}
ALLOWED_BASE = "main"
BRANCH_RE = re.compile(r"^agent/[a-z0-9][a-z0-9-]{0,31}/[a-z0-9][a-z0-9._-]{0,62}$")
MAX_FILES = 20
MAX_FILE_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 512 * 1024
MAX_TITLE_CHARS = 200
MAX_BODY_CHARS = 8000
# Path fragments that are never writable through the broker. Secrets and
# CI workflows must go through a human with the GitHub web UI, not an
# agent. Matching is on the lowercased path.
DENIED_PATH_RES = [
    re.compile(r"(^|/)\.git(/|$)"),
    re.compile(r"^\.github/workflows/"),
    re.compile(r"(^|/)\.env(\.|$)"),
    re.compile(r"\.pem$"),
    re.compile(r"\.key$"),
    re.compile(r"\.p12$"),
    re.compile(r"\.pfx$"),
    re.compile(r"secret"),
    re.compile(r"credentials"),
    re.compile(r"(^|/)id_rsa"),
    re.compile(r"(^|/)\.ssh(/|$)"),
]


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


# ---------------------------------------------------------------- Pocket ID JWT
# Same shape as apps/admin-broker/broker.py: validate the Pocket ID
# access token locally against the JWKS (RS256 signature, iss, exp)
# and require this service as audience. No userinfo call: userinfo
# proves a token is live, not what it was issued for.

_jwks_cache = {"at": 0.0, "keys": {}}
_jwks_lock = threading.Lock()

_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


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


def _fetch_jwks():
    with _jwks_lock:
        now = time.time()
        if _jwks_cache["keys"] and now - _jwks_cache["at"] < JWKS_CACHE_S:
            return _jwks_cache["keys"]
        req = urllib.request.Request(JWKS_URL, method="GET")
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


def verify_token(token):
    """Validate a Pocket ID access token as a JWT bound to this broker.

    Returns {"sub", "username", "email"} — username/email come from the
    token only if Pocket ID put them there; the grant table (keyed by
    sub) is the authority for who the subject is and what they may do.
    Raises ValueError if the token is not a Pocket ID JWT issued for
    this service. Any other exception (JWKS unreachable, ...) is an
    upstream failure, not a token rejection.
    """
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("not a JWT")
    if not EXPECTED_AUD:
        raise ValueError("broker audience is not configured")
    keys = _fetch_jwks()
    try:
        payload = _verify_rs256(token, keys)
    except ValueError as e:
        if "unknown kid" in str(e):
            # Pocket ID may have rotated keys: refetch once and retry.
            with _jwks_lock:
                _jwks_cache["keys"] = {}
                _jwks_cache["at"] = 0.0
            payload = _verify_rs256(token, _fetch_jwks())
        else:
            raise
    if payload.get("iss") != ISSUER:
        raise ValueError("token iss is not this Pocket ID instance")
    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= now:
        raise ValueError("token is expired")
    aud = payload.get("aud")
    audiences = aud if isinstance(aud, list) else ([aud] if isinstance(aud, str) else [])
    if EXPECTED_AUD not in audiences:
        raise ValueError("token audience is not this service")
    sub = payload.get("sub")
    if not sub or not isinstance(sub, str):
        raise ValueError("token is missing sub")
    return {
        "sub": sub,
        "username": payload.get("preferred_username") or "",
        "email": payload.get("email") or "",
    }


# ---------------------------------------------------------------- grants
# Grants are keyed by Pocket ID subject (sub) — the stable identifier
# that never changes — never by username or email. Each entry carries
# a short username handle (branch prefix + audit display), the tools,
# the rate limit, and the repos + path prefixes the subject may propose
# changes in. "repos" maps repo -> list of allowed path prefixes; "*"
# means the whole repo (still subject to the denylist). A repo absent
# from the map means no access to it at all.

def load_grants():
    with open(GRANTS_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or "users" not in doc or "defaults" not in doc:
        raise ValueError("grants file must have users and defaults")
    return doc


def effective_grants(grants, sub):
    entry = grants["users"].get(sub)
    if entry is None:
        entry = grants["defaults"]
    if not isinstance(entry, dict):
        raise ValueError("grant entry is not an object")
    tools = entry.get("tools") or []
    limits = entry.get("limits") or {}
    repos = entry.get("repos") or {}
    if not isinstance(repos, dict):
        raise ValueError("grant repos must be an object")
    for repo, prefixes in repos.items():
        if not isinstance(prefixes, list) or not all(isinstance(p, str) for p in prefixes):
            raise ValueError("grant repos for %s must be a list of path prefixes" % repo)
    username = entry.get("username") or ""
    return {
        "tools": tools,
        "username": username,
        "repos": repos,
        "limits": {
            "max_prs_per_hour": int(limits.get("max_prs_per_hour", 5)),
        },
    }


def may_write_gitops(tools):
    return "*" in tools or "gitops-write" in tools


def path_allowed(path, prefixes):
    """True if path falls under one of the granted prefixes.

    "*" allows the whole repo. Otherwise a prefix matches the path
    itself or anything beneath it ("docs/" matches "docs/x.md" but
    not "docs2/x.md"). Prefixes are matched on path segments, so a
    granted "apps/foo" can never smuggle in "apps/foobar".
    """
    for prefix in prefixes:
        if prefix == "*":
            return True
        norm = prefix.strip().strip("/")
        if not norm:
            continue
        if path == norm or path.startswith(norm + "/"):
            return True
    return False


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


# ---------------------------------------------------------------- validation

class RequestError(ValueError):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def sanitize_username(username):
    s = re.sub(r"[^a-z0-9-]", "-", username.lower())
    s = re.sub(r"-+", "-", s).strip("-")
    return s[:32] or "user"


def validate_path(path):
    if not isinstance(path, str) or not path:
        raise RequestError(400, "bad_path", "file path must be a non-empty string")
    if path.startswith("/") or "\\" in path or "\x00" in path:
        raise RequestError(400, "bad_path", "file path must be relative, no backslashes: " + path[:80])
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise RequestError(400, "bad_path", "file path must not contain empty, . or .. segments: " + path[:80])
    low = path.lower()
    for rx in DENIED_PATH_RES:
        if rx.search(low):
            raise RequestError(400, "denied_path", "path is not writable through the broker: " + path[:80])
    return path


def validate_request(body, username, allowed_repos):
    """Validate the POST /v1/pr body against the caller's grant.

    username is the grant entry's username (from Git, keyed by sub),
    allowed_repos is the grant's repo -> prefixes map. Returns a
    normalised dict. Raises RequestError with an HTTP status on any
    refusal. Nothing here touches GitHub or the token.
    """
    if not isinstance(body, dict):
        raise RequestError(400, "bad_body", "request body must be a JSON object")
    repo = body.get("repo")
    if repo not in ALLOWED_REPOS:
        raise RequestError(400, "bad_repo", "repo must be one of: " + ", ".join(sorted(ALLOWED_REPOS)))
    prefixes = allowed_repos.get(repo)
    if prefixes is None:
        raise RequestError(403, "repo_not_granted", "your grant does not cover repo: " + str(repo)[:80])
    base = body.get("base", "main")
    if base != ALLOWED_BASE:
        raise RequestError(400, "bad_base", "base must be 'main'; the broker never targets another branch")
    branch = body.get("branch")
    if not isinstance(branch, str) or not BRANCH_RE.match(branch):
        raise RequestError(
            400, "bad_branch",
            "branch must match agent/<user>/<slug>, e.g. agent/calum/docs-typo-fix; never 'main'",
        )
    expected_prefix = "agent/" + sanitize_username(username) + "/"
    if not branch.startswith(expected_prefix):
        raise RequestError(
            400, "bad_branch",
            "branch must start with '" + expected_prefix + "' (your own agent/ prefix)",
        )
    title = body.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE_CHARS:
        raise RequestError(400, "bad_title", "title is required, max %d chars" % MAX_TITLE_CHARS)
    pr_body = body.get("body", "")
    if not isinstance(pr_body, str) or len(pr_body) > MAX_BODY_CHARS:
        raise RequestError(400, "bad_body_text", "body must be a string, max %d chars" % MAX_BODY_CHARS)
    files = body.get("files")
    if not isinstance(files, list) or not files:
        raise RequestError(400, "bad_files", "files must be a non-empty list")
    if len(files) > MAX_FILES:
        raise RequestError(400, "too_many_files", "at most %d files per PR" % MAX_FILES)
    total = 0
    seen = set()
    norm_files = []
    for entry in files:
        if not isinstance(entry, dict):
            raise RequestError(400, "bad_files", "each file must be an object with path and content")
        path = validate_path(entry.get("path"))
        if path in seen:
            raise RequestError(400, "bad_files", "duplicate path: " + path[:80])
        seen.add(path)
        # Every proposed file must fall under a granted prefix for
        # this repo — checked per file, so one out-of-scope file in an
        # otherwise fine PR still refuses the whole request.
        if not path_allowed(path, prefixes):
            raise RequestError(403, "path_not_granted", "path is outside your granted prefixes for this repo: " + path[:80])
        content = entry.get("content")
        if not isinstance(content, str):
            raise RequestError(400, "bad_files", "content for %s must be a UTF-8 string" % path[:80])
        size = len(content.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise RequestError(400, "file_too_large", "file %s exceeds %d bytes" % (path[:80], MAX_FILE_BYTES))
        total += size
        norm_files.append({"path": path, "content": content, "size": size})
    if total > MAX_TOTAL_BYTES:
        raise RequestError(400, "total_too_large", "total content exceeds %d bytes" % MAX_TOTAL_BYTES)
    dry_run = bool(body.get("dry_run", False))
    return {
        "repo": repo, "base": base, "branch": branch,
        "title": title.strip(), "body": pr_body,
        "files": norm_files, "total_bytes": total, "dry_run": dry_run,
    }


# ---------------------------------------------------------------- GitHub

class GitHubError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def read_token():
    try:
        with open(TOKEN_FILE, encoding="utf-8") as f:
            token = f.read().strip()
    except FileNotFoundError:
        return None
    except OSError:
        return None
    return token or None


def gh_request(token, method, path, payload=None):
    url = GITHUB_API + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "gitops-broker/1")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8")[:300]
        except Exception:
            pass
        raise GitHubError(e.code, "GitHub %s %s -> %d %s" % (method, path, e.code, detail))


def check_main_protection(token, repo):
    """Require approving reviews without bypass in classic branch protection."""
    owner, name = repo.split("/", 1)
    try:
        prot = gh_request(token, "GET", "/repos/%s/%s/branches/%s/protection" % (owner, name, ALLOWED_BASE))
    except GitHubError as e:
        if e.status == 404:
            raise RequestError(
                503, "main_not_protected",
                "main has no branch protection on %s; enable required pull request reviews before broker writes" % repo,
            )
        raise
    reviews = prot.get("required_pull_request_reviews") if isinstance(prot, dict) else None
    count = reviews.get("required_approving_review_count") if isinstance(reviews, dict) else None
    if type(count) is not int or count < 1:
        raise RequestError(
            503, "main_not_protected",
            "main branch protection on %s does not require an approving review" % repo,
        )
    admins = prot.get("enforce_admins")
    if not isinstance(admins, dict) or admins.get("enabled") is not True:
        raise RequestError(
            503, "main_not_protected",
            "main branch protection on %s must apply to administrators" % repo,
        )
    allowances = reviews.get("bypass_pull_request_allowances", {})
    if not isinstance(allowances, dict) or any(allowances.values()):
        raise RequestError(
            503, "main_not_protected",
            "main branch protection on %s must have no pull request review bypass allowances" % repo,
        )


def create_pr_via_github(token, req):
    """One commit on a new branch, then a PR. Never touches main."""
    owner, repo = req["repo"].split("/", 1)
    # 1. Resolve main.
    ref = gh_request(token, "GET", "/repos/%s/%s/git/ref/heads/%s" % (owner, repo, ALLOWED_BASE))
    base_sha = ref["object"]["sha"]
    # 2. Branch must not already exist.
    try:
        gh_request(token, "GET", "/repos/%s/%s/git/ref/heads/%s" % (owner, repo, urllib.parse.quote(req["branch"], safe="")))
        raise RequestError(409, "branch_exists", "branch already exists: " + req["branch"])
    except GitHubError as e:
        if e.status != 404:
            raise
    commit = gh_request(token, "GET", "/repos/%s/%s/git/commits/%s" % (owner, repo, base_sha))
    base_tree = commit["tree"]["sha"]
    # 3. Blobs, one per file.
    tree_entries = []
    for f in req["files"]:
        blob = gh_request(token, "POST", "/repos/%s/%s/git/blobs" % (owner, repo),
                          {"content": f["content"], "encoding": "utf-8"})
        tree_entries.append({"path": f["path"], "mode": "100644", "type": "blob", "sha": blob["sha"]})
    # 4. Tree, commit, branch ref — all on the new branch, never on main.
    tree = gh_request(token, "POST", "/repos/%s/%s/git/trees" % (owner, repo),
                      {"base_tree": base_tree, "tree": tree_entries})
    new_commit = gh_request(token, "POST", "/repos/%s/%s/git/commits" % (owner, repo),
                            {"message": req["title"], "tree": tree["sha"], "parents": [base_sha]})
    gh_request(token, "POST", "/repos/%s/%s/git/refs" % (owner, repo),
               {"ref": "refs/heads/" + req["branch"], "sha": new_commit["sha"]})
    # 5. Pull request targeting main.
    pr = gh_request(token, "POST", "/repos/%s/%s/pulls" % (owner, repo),
                    {"title": req["title"], "head": req["branch"], "base": ALLOWED_BASE, "body": req["body"]})
    return {"pr_number": pr.get("number"), "pr_url": pr.get("html_url"), "commit_sha": new_commit["sha"]}


# ---------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep stdout for audit lines only
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > 1024 * 1024:
            raise RequestError(413, "body_too_large", "request body exceeds 1 MiB")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise RequestError(400, "bad_json", "request body must be valid JSON")

    def _bearer(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        token = auth[len("Bearer "):].strip()
        return token or None

    def do_GET(self):
        if self.path == "/healthz":
            self._send(200, {"ok": True, "service": "gitops-broker"})
            return
        if self.path == "/readyz":
            problems = []
            try:
                load_grants()
            except Exception as e:
                problems.append("grants: " + str(e)[:120])
            if read_token() is None:
                problems.append("github_token: not configured (out-of-band Secret gitops-broker-github missing)")
            if not EXPECTED_AUD:
                problems.append("broker_audience: POCKET_ID_EXPECTED_AUD is not configured; no token can be bound to this service")
            if problems:
                self._send(503, {"ok": False, "problems": problems})
                return
            self._send(200, {"ok": True})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/v1/pr":
            self._send(404, {"error": "not_found"})
            return
        try:
            token = self._bearer()
            if token is None:
                audit("auth_missing", path="/v1/pr")
                self._send(401, {"error": "missing_bearer_token"})
                return
            try:
                identity = verify_token(token)
            except ValueError as e:
                # Generic response; the specific reason goes to the audit
                # log only, so a caller cannot probe which check failed.
                audit("auth_rejected", reason=str(e)[:120])
                self._send(401, {"error": "token_rejected"})
                return
            except Exception as e:
                audit("auth_error", reason=str(e)[:120])
                self._send(502, {"error": "identity_unavailable"})
                return
            sub = identity["sub"]
            try:
                grants = load_grants()
            except Exception as e:
                audit("grants_error", user_id=sub, reason=str(e)[:120])
                self._send(500, {"error": "grants_unavailable"})
                return
            try:
                eff = effective_grants(grants, sub)
            except Exception as e:
                audit("grants_error", user_id=sub, reason=str(e)[:120])
                self._send(500, {"error": "grants_unavailable"})
                return
            username = eff["username"]
            if not may_write_gitops(eff["tools"]):
                audit("grant_denied", user=username, user_id=sub, tool="gitops-write")
                self._send(403, {"error": "grant_denied", "tool": "gitops-write"})
                return
            if not username:
                audit("grants_error", user_id=sub, reason="grant entry has no username")
                self._send(500, {"error": "grants_unavailable"})
                return
            try:
                body = self._read_body()
            except RequestError as e:
                audit("bad_request", user=username, user_id=sub, code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            try:
                req = validate_request(body, username, eff["repos"])
            except RequestError as e:
                audit("validation_refused", user=username, user_id=sub, repo=body.get("repo") if isinstance(body, dict) else None,
                      branch=body.get("branch") if isinstance(body, dict) else None, code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            gh_token = read_token()
            if req["dry_run"]:
                protection = "unchecked_no_credential"
                if gh_token is not None:
                    try:
                        check_main_protection(gh_token, req["repo"])
                        protection = "required_reviews"
                    except RequestError as e:
                        audit("main_not_protected", user=username, user_id=sub, repo=req["repo"], code=e.code)
                        self._send(e.status, {"error": e.code, "message": e.message})
                        return
                    except GitHubError as e:
                        audit("github_error", user=username, user_id=sub, repo=req["repo"],
                              status=e.status, reason=e.message[:200])
                        self._send(502, {"error": "github_error", "status": e.status})
                        return
                audit("pr_dry_run", user=username, user_id=sub, repo=req["repo"], branch=req["branch"],
                      files=[f["path"] for f in req["files"]], total_bytes=req["total_bytes"])
                self._send(200, {
                    "dry_run": True, "repo": req["repo"], "base": req["base"],
                    "branch": req["branch"], "title": req["title"],
                    "files": [{"path": f["path"], "size": f["size"]} for f in req["files"]],
                    "total_bytes": req["total_bytes"],
                    "main_protection": protection,
                    "note": "validated only; nothing was written to GitHub",
                })
                return
            if not check_rate_limit(sub, eff["limits"]["max_prs_per_hour"]):
                audit("rate_limited", user=username, user_id=sub, repo=req["repo"], branch=req["branch"])
                self._send(429, {"error": "rate_limited"})
                return
            if gh_token is None:
                # Fail closed: no credential, no write. This is the expected
                # state until Calum creates the GitHub credential (README).
                audit("credential_missing", user=username, user_id=sub, repo=req["repo"], branch=req["branch"])
                self._send(503, {
                    "error": "credential_not_configured",
                    "message": "the GitHub credential is not configured yet; see apps/gitops-broker/README.md",
                })
                return
            try:
                check_main_protection(gh_token, req["repo"])
            except RequestError as e:
                audit("main_not_protected", user=username, user_id=sub, repo=req["repo"], code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            except GitHubError as e:
                audit("github_error", user=username, user_id=sub, repo=req["repo"],
                      status=e.status, reason=e.message[:200])
                self._send(502, {"error": "github_error", "status": e.status})
                return
            try:
                result = create_pr_via_github(gh_token, req)
            except RequestError as e:
                audit("github_refused", user=username, user_id=sub, repo=req["repo"], branch=req["branch"], code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            except GitHubError as e:
                audit("github_error", user=username, user_id=sub, repo=req["repo"], branch=req["branch"],
                      status=e.status, reason=e.message[:200])
                self._send(502, {"error": "github_error", "status": e.status})
                return
            audit("pr_created", user=username, user_id=sub, repo=req["repo"], branch=req["branch"],
                  files=[f["path"] for f in req["files"]], total_bytes=req["total_bytes"],
                  pr_number=result["pr_number"], pr_url=result["pr_url"])
            self._send(201, {
                "repo": req["repo"], "base": req["base"], "branch": req["branch"],
                "commit_sha": result["commit_sha"],
                "pr_number": result["pr_number"], "pr_url": result["pr_url"],
            })
        except Exception as e:  # never leak a stack trace to the caller
            try:
                audit("internal_error", reason=str(e)[:200])
            except Exception:
                pass
            self._send(500, {"error": "internal_error"})


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "event": "startup", "port": PORT}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
