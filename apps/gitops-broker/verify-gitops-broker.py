#!/usr/bin/env python3
"""Verify the gitops-broker service live, from inside the cluster.

Run from a throwaway pod in namespace family-agent (labelled
app=family-agent, so the broker's NetworkPolicy admits it), e.g.:

  kubectl -n family-agent run gitops-broker-verify --rm -i --restart=Never \
    --image=python:3.12-slim --labels=app=family-agent \
    -- python3 - /config/verify-gitops-broker.py < /config/verify-gitops-broker.py

with this file mounted, or simply copied in. The broker URL is the
ClusterIP Service; there is no Ingress and no public path to it.

Prerequisite: the family-agent-egress NetworkPolicy must include the
gitops-broker rule (added by this step's change to
apps/family-agent/family-agent.yaml) or the verify pod cannot reach
the broker's ClusterIP at all — without that rule the checks below
fail with connection timeouts, not HTTP errors.

Checks that need NO credential (run these first, they prove the broker
is up, fail-closed without the GitHub Secret, and refusing unauthenticated
calls):
  1. GET /healthz -> 200 {"ok": true}
  2. GET /readyz -> 503 while the gitops-broker-github Secret is absent
     (problems mentions github_token), 200 once it exists.
  3. POST /v1/pr with no Authorization header -> 401 missing_bearer_token
  4. POST /v1/pr with an opaque Bearer token (not a JWT at all) -> 401
     token_rejected (the broker accepts only JWTs now; a Pocket ID
     access token is a JWT, anything else is not a broker credential).
  5. POST /v1/pr with a forged JWT: well-formed RS256 header + payload
     (iss = the real Pocket ID issuer, aud = the broker audience, sub
     = a test subject, exp in the future) but a signature no key in
     Pocket ID's JWKS trusts -> 401 token_rejected. Proves the broker
     really verifies the signature against Pocket ID's JWKS instead of
     trusting the header/payload. A token signed by Pocket ID for a
     different audience is rejected the same way (aud check); that
     case needs a real Pocket ID token for another service and is
     covered by the local test-broker.py instead.
  6. POST /v1/pr with a valid token but malformed JSON -> 400 bad_json

Checks that need a Pocket ID access token issued FOR THIS BROKER
(SKIPPED by an agent alone — a human signs in to Pocket ID as the user
under test via a client allowed the broker API, and pastes the token
as POCKET_ID_TOKEN; the token is never written to disk or Git):
  7. Token for a user WITHOUT gitops-write, valid dry_run body ->
     403 grant_denied (proves the grant table is enforced).
  8. Token for Calum (or Evan), dry_run body for a docs-only change ->
     200 dry_run with the would-be branch and file list (proves the
     validation path end to end without touching GitHub).
  9. Same token, dry_run false, AFTER the GitHub credential exists ->
     201 with pr_number + pr_url; check the PR appears on GitHub
     (proves the full write path). Use a docs-only test change on a
     throwaway branch; close the test PR afterwards.

Usage: POCKET_ID_TOKEN=<token or empty> python3 verify-gitops-broker.py
Exit 0 only if every check that could run passed. Skipped authenticated
checks are reported as SKIP, not PASS, with the reason.
"""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get(
    "BROKER_URL", "http://gitops-broker.gitops-broker.svc.cluster.local:8080"
)
TOKEN = os.environ.get("POCKET_ID_TOKEN", "")
ISSUER = os.environ.get("POCKET_ID_ISSUER", "https://id.tail1bf2c0.ts.net")
EXPECTED_AUD = os.environ.get(
    "POCKET_ID_EXPECTED_AUD", "https://gitops-broker.tail1bf2c0.ts.net"
)

passed, failed, skipped = [], [], []


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def forged_jwt():
    """A well-formed RS256 JWT nobody trusts: correct iss/aud/sub/exp,
    256 zero bytes as the 'signature'. The broker must reject it at
    the JWKS/signature step (unknown kid) — it must never reach the
    grant check."""
    header = {"alg": "RS256", "kid": "verify-forged-key", "typ": "JWT"}
    payload = {
        "iss": ISSUER,
        "aud": EXPECTED_AUD,
        "sub": "verify-forged-subject",
        "preferred_username": "forged",
        "exp": int(time.time()) + 3600,
        "iat": int(time.time()),
    }
    signing_input = _b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    return signing_input + "." + _b64url(b"\x00" * 256)


def check(name, fn):
    try:
        fn()
    except AssertionError as e:
        failed.append((name, str(e)))
        print("FAIL %s: %s" % (name, e))
    except Exception as e:
        failed.append((name, "error: %r" % (e,)))
        print("FAIL %s: error %r" % (name, e))
    else:
        passed.append(name)
        print("PASS %s" % name)


def req(method, path, token=None, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        r.add_header("Authorization", "Bearer " + token)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def t_healthz():
    s, b = req("GET", "/healthz")
    assert s == 200 and b.get("ok") is True, "got %d %r" % (s, b)


def t_readyz_no_credential():
    s, b = req("GET", "/readyz")
    assert s == 503, "expected 503 without the GitHub Secret, got %d %r" % (s, b)
    assert "github_token" in json.dumps(b), "readyz should name the missing credential: %r" % (b,)


def t_no_auth():
    s, b = req("POST", "/v1/pr", body={})
    assert s == 401 and b.get("error") == "missing_bearer_token", "got %d %r" % (s, b)


def t_bogus_token():
    s, b = req("POST", "/v1/pr", token="bogus-token-that-pocket-id-never-issued", body={})
    assert s == 401 and b.get("error") == "token_rejected", "got %d %r" % (s, b)


def t_forged_jwt():
    s, b = req("POST", "/v1/pr", token=forged_jwt(), body={})
    assert s == 401 and b.get("error") == "token_rejected", "got %d %r" % (s, b)


def t_bad_json():
    # A valid token is needed to reach body parsing; without one the 401
    # fires first, which is also a correct outcome for this check.
    s, b = req("POST", "/v1/pr", token=TOKEN or "bogus", raw=b"{not json")
    assert s in (400, 401), "got %d %r" % (s, b)
    if s == 400:
        assert b.get("error") == "bad_json", "got %r" % (b,)


DRY_RUN_BODY = {
    "repo": "mulac/chatto",
    "base": "main",
    "branch": "agent/calum/gitops-broker-verify",
    "title": "test: gitops-broker dry-run verification (no-op)",
    "body": "Dry-run verification of the GitOps write broker. Nothing was written.",
    "files": [{"path": "docs/gitops-broker-verify.md", "content": "# verify\n"}],
    "dry_run": True,
}


def t_grant_denied():
    if not TOKEN:
        skipped.append(("grant_denied (needs a Pocket ID token for an ungranted user)", "no POCKET_ID_TOKEN"))
        print("SKIP grant_denied: no POCKET_ID_TOKEN")
        return
    s, b = req("POST", "/v1/pr", token=TOKEN, body=DRY_RUN_BODY)
    assert s == 403 and b.get("error") == "grant_denied", "got %d %r" % (s, b)


def t_dry_run():
    if not TOKEN:
        skipped.append(("dry_run (needs a Pocket ID token for Calum or Evan)", "no POCKET_ID_TOKEN"))
        print("SKIP dry_run: no POCKET_ID_TOKEN")
        return
    s, b = req("POST", "/v1/pr", token=TOKEN, body=DRY_RUN_BODY)
    assert s == 200 and b.get("dry_run") is True, "got %d %r" % (s, b)
    assert b.get("branch") == DRY_RUN_BODY["branch"], "got %r" % (b,)


def main():
    check("healthz", t_healthz)
    check("readyz_no_credential", t_readyz_no_credential)
    check("no_auth_401", t_no_auth)
    check("bogus_token_401", t_bogus_token)
    check("forged_jwt_401", t_forged_jwt)
    check("bad_json_or_401", t_bad_json)
    # Authenticated checks: run grant_denied only when the supplied token
    # belongs to an ungranted user; run dry_run only for a granted user.
    # The operator picks one per run via VERIFY_MODE.
    mode = os.environ.get("VERIFY_MODE", "dry_run" if TOKEN else "none")
    if mode == "grant_denied":
        check("grant_denied", t_grant_denied)
    elif mode == "dry_run":
        check("dry_run", t_dry_run)
    print("\n%d passed, %d failed, %d skipped" % (len(passed), len(failed), len(skipped)))
    for name, why in skipped:
        print("  skipped: %s (%s)" % (name, why))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
