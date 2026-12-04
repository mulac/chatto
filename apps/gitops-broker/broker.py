# GitOps write broker v1 — design doc sections 4, 7, 10 step 4.
#
# Stdlib-only Python 3.12. No third-party packages: the container image is
# stock python:3.12-slim and this file arrives via ConfigMap from Git, the
# same pattern as apps/agent-gateway/gateway.py and the family-agent
# sync-config script.
#
# What it does, per request to POST /v1/pr:
#   1. Takes a Pocket ID access token (Authorization: Bearer) and verifies
#      it against Pocket ID itself via the OIDC userinfo endpoint. A token
#      Pocket ID rejects is rejected here. (Same verify_token as the
#      agent gateway; no local JWT validation in v1.)
#   2. Checks the grant table (gitops-grants.json, from Git, re-read per
#      request): only users whose tools include "gitops-write" (or "*")
#      may use it. Anyone else gets 403. No grant, no write — ever.
#   3. Validates the request hard: repo must be one of the two allowlisted
#      repos (mulac/chatto, mulac/homelab); base must be "main"; the new
#      branch must be agent/<user>/<slug> and must not already exist;
#      files are capped in count and size, must be UTF-8 text, and
#      secret-looking paths (.env, *.pem, *.key, *secret*, credentials*,
#      id_rsa*, .github/workflows) are refused. There is NO code path
#      that writes to main: the broker only creates a branch from main
#      and opens a PR targeting main. Direct push to main is impossible
#      by construction, not just by policy.
#   4. Uses the GitHub credential server-side (a fine-grained token in the
#      out-of-band gitops-broker-github Secret, read from a file). The
#      agent never sees the token, and the token value is never logged.
#      If the Secret is absent, the broker starts but /readyz fails and
#      every write returns 503 credential_not_configured: fail closed.
#   5. Creates the PR through the GitHub git-data API: blobs -> tree ->
#      commit -> branch ref -> pull request. One commit per request.
#   6. Logs every decision as one JSON line to stdout and to AUDIT_PATH:
#      who (username only), repo, branch, file paths + byte sizes, result,
#      PR number/URL. Never file contents, never tokens, never the
#      request body.
#
# dry_run: with "dry_run": true the broker runs steps 1-3 and returns the
# would-be branch, file list and validation result without calling GitHub
# at all. That is the proof path while no GitHub credential exists yet.
#
# Rate limit: per user, max_prs_per_hour from the grant table (default 5).
# The limit counts accepted (non-dry-run) PR creations.
#
# Endpoints:
#   GET  /healthz  — 200 when the process is up (no auth).
#   GET  /readyz   — 200 only when grants load AND the GitHub token file
#                     exists and is non-empty. 503 otherwise.
#   POST /v1/pr    — the write path above. Always JSON in, JSON out.
import hashlib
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
GRANTS_PATH = os.environ.get("GRANTS_PATH", "/config/gitops-grants.json")
TOKEN_FILE = os.environ.get("GITHUB_TOKEN_FILE", "/secrets/github-token")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/data/audit.log")
GITHUB_API = os.environ.get("GITHUB_API_BASE", "https://api.github.com").rstrip("/")
PORT = int(os.environ.get("PORT", "8080"))
USERINFO_CACHE_S = 60
DISCOVERY_CACHE_S = 3600

# The only repositories the broker will ever write to. The agent asked for
# a repo outside this list gets 400, and the request is audited.
ALLOWED_REPOS = {"mulac/chatto", "mulac/homelab"}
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


# ---------------------------------------------------------------- OIDC
# Same shape as apps/agent-gateway/gateway.py: Pocket ID itself validates
# the token via userinfo; a 401 there means it is not a live token.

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


def effective_grants(grants, username):
    entry = grants["users"].get(username)
    if entry is None:
        entry = grants["defaults"]
    tools = entry.get("tools") or []
    limits = entry.get("limits") or {}
    return {
        "tools": tools,
        "limits": {
            "max_prs_per_hour": int(limits.get("max_prs_per_hour", 5)),
        },
    }


def may_write_gitops(tools):
    return "*" in tools or "gitops-write" in tools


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


def validate_request(body, username):
    """Validate the POST /v1/pr body. Returns a normalised dict.

    Raises RequestError with an HTTP status on any refusal. Nothing here
    touches GitHub or the token.
    """
    if not isinstance(body, dict):
        raise RequestError(400, "bad_body", "request body must be a JSON object")
    repo = body.get("repo")
    if repo not in ALLOWED_REPOS:
        raise RequestError(400, "bad_repo", "repo must be one of: " + ", ".join(sorted(ALLOWED_REPOS)))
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
                user = verify_token(token)
            except ValueError as e:
                audit("auth_rejected", reason=str(e)[:120])
                self._send(401, {"error": "token_rejected"})
                return
            except Exception as e:
                audit("auth_error", reason=str(e)[:120])
                self._send(502, {"error": "identity_unavailable"})
                return
            username = user["username"]
            try:
                grants = load_grants()
            except Exception as e:
                audit("grants_error", user=username, reason=str(e)[:120])
                self._send(500, {"error": "grants_unavailable"})
                return
            eff = effective_grants(grants, username)
            if not may_write_gitops(eff["tools"]):
                audit("grant_denied", user=username, tool="gitops-write")
                self._send(403, {"error": "grant_denied", "tool": "gitops-write"})
                return
            try:
                body = self._read_body()
            except RequestError as e:
                audit("bad_request", user=username, code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            try:
                req = validate_request(body, username)
            except RequestError as e:
                audit("validation_refused", user=username, repo=body.get("repo") if isinstance(body, dict) else None,
                      branch=body.get("branch") if isinstance(body, dict) else None, code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            if req["dry_run"]:
                audit("pr_dry_run", user=username, repo=req["repo"], branch=req["branch"],
                      files=[f["path"] for f in req["files"]], total_bytes=req["total_bytes"])
                self._send(200, {
                    "dry_run": True, "repo": req["repo"], "base": req["base"],
                    "branch": req["branch"], "title": req["title"],
                    "files": [{"path": f["path"], "size": f["size"]} for f in req["files"]],
                    "total_bytes": req["total_bytes"],
                    "note": "validated only; nothing was written to GitHub",
                })
                return
            if not check_rate_limit(username, eff["limits"]["max_prs_per_hour"]):
                audit("rate_limited", user=username, repo=req["repo"], branch=req["branch"])
                self._send(429, {"error": "rate_limited"})
                return
            gh_token = read_token()
            if gh_token is None:
                # Fail closed: no credential, no write. This is the expected
                # state until Calum creates the GitHub credential (README).
                audit("credential_missing", user=username, repo=req["repo"], branch=req["branch"])
                self._send(503, {
                    "error": "credential_not_configured",
                    "message": "the GitHub credential is not configured yet; see apps/gitops-broker/README.md",
                })
                return
            try:
                result = create_pr_via_github(gh_token, req)
            except RequestError as e:
                audit("github_refused", user=username, repo=req["repo"], branch=req["branch"], code=e.code)
                self._send(e.status, {"error": e.code, "message": e.message})
                return
            except GitHubError as e:
                audit("github_error", user=username, repo=req["repo"], branch=req["branch"],
                      status=e.status, reason=e.message[:200])
                self._send(502, {"error": "github_error", "status": e.status})
                return
            audit("pr_created", user=username, repo=req["repo"], branch=req["branch"],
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
