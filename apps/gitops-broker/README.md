# GitOps write broker

Step 4 of the agent platform (design doc sections 4, 7, 10 step 4): a
small broker service that lets a trusted agent write code and open PRs
against `mulac/chatto` and `mulac/homelab`, with Flux applying after
merge as the safe way to change cluster state.

## How it works

- The agent never holds a GitHub token. The broker holds it server-side
  (out-of-band Secret, see below) and the agent only ever calls
  `POST /v1/pr` with a Pocket ID access token issued **for this
  broker** (see "Pocket ID setup" below).
- The broker validates that token locally as a JWT against Pocket ID's
  JWKS (RS256 signature, issuer, expiry — same shape as the admin
  broker) and requires this service as audience: the token's `aud`
  must contain `https://gitops-broker.tail1bf2c0.ts.net`. A live Pocket
  ID token issued for any other service — an Open WebUI token, for
  example — is rejected, even though Pocket ID itself issued it.
  There is no userinfo fallback: userinfo proves a token is live, not
  what it was issued for. Pocket ID access tokens are short-lived (60
  minutes by default), so a leaked token is only useful briefly and
  only for this service.
- The broker then checks `gitops-grants.json`, keyed by the stable
  Pocket ID subject (`sub`), never by username or email. Each grant
  entry carries a short username handle, the tools, the rate limit,
  and the repos + path prefixes that subject may propose changes in.
  Only users whose tools include `gitops-write` may write. Anyone else
  gets 403. Current scope (edit the grants file to change it, no code
  change needed):
  - Calum: both repos, all paths.
  - Evan: `mulac/chatto` under `docs/` only; no access to
    `mulac/homelab` (he has no owned area in the Ansible repo).
- Every request is validated: repo must be in the caller's grant (and
  in the broker-wide allowlist `mulac/chatto` / `mulac/homelab`);
  base must be `main`; the new branch must be
  `agent/<your-username>/<slug>` and must not already exist; **every
  file** must fall under a granted path prefix for that repo, so one
  out-of-scope file refuses the whole PR; files are capped (20 files,
  128 KiB each, 512 KiB total), must be UTF-8 text, and secret-looking
  paths (`.env`, `*.pem`, `*.key`, `*secret*`, `credentials*`,
  `id_rsa*`, `.github/workflows/**`) are refused.
- There is no code path that writes to `main`. The broker creates a
  branch from `main` and opens a PR targeting `main`, via the GitHub
  git-data API (blobs → tree → commit → branch ref → pull request).
  Direct push to `main` is impossible by construction.
- Before creating anything, the broker verifies on GitHub that `main`
  actually requires human review (see "Branch protection" below) and
  refuses with 503 `main_not_protected` if it does not. The broker
  will not open a PR that could merge without a human looking at it.
- Every decision is audit-logged (stdout + `/data/audit.log` on the
  PVC): who (grant username + Pocket ID sub), repo, branch, file paths
  + byte sizes, result, PR number/URL. Never file contents, never tokens.
- `dry_run: true` runs auth + grant + validation and returns the
  would-be branch and file list without calling GitHub. That is the
  proof path while no GitHub credential exists yet. (The branch
  protection check runs in dry-run too when the credential exists,
  and is reported as `main_protection`; without the credential it is
  reported as `unchecked_no_credential`.)

## Pocket ID setup — needs Calum (one-time)

The broker accepts only tokens issued for it. Until this exists, every
write is 401 `token_rejected` — fail closed, by design.

1. In Pocket ID (as admin): **APIs → New API**. Resource identifier:
   `https://gitops-broker.tail1bf2c0.ts.net` (must match
   `POCKET_ID_EXPECTED_AUD` in `gitops-broker.yaml`). This is the
   audience the broker checks; it is an identifier, not a URL anyone
   visits.
2. Give the calling client access to that API: the trusted caller is
   the agent gateway / Chatto — its Pocket ID client needs the API in
   its allowed list, so the tokens it obtains for a user carry this
   audience. (The gateway obtaining a broker-audience token is a
   gateway follow-up; until then no caller can present a valid token
   and the broker refuses everything. That is the safe state, not a
   bug — the old behaviour of accepting any live Pocket ID token is
   gone on purpose.)
3. Access-token lifetime is 60 minutes by default and configurable per
   client in Pocket ID; shorter is better for this broker's client.

## Branch protection — needs Calum (one-time, both repos)

Broker PRs must require human review before merging into `main`. In
each of `mulac/chatto` and `mulac/homelab`: Settings → Branches →
Add branch protection rule for `main`:

- **Require a pull request before merging**: on.
- **Required approvals**: 1.
- **Require review from Code Owners**: off (no CODEOWNERS file).
- **Allow force pushes / Allow deletions**: off (defaults).

The broker checks this itself on every write (live, via the GitHub
API) and refuses with 503 `main_not_protected` if the rule is missing
or requires zero approvals. Note the token owner cannot approve their
own PR: broker PRs are opened with Calum's token, so they need an
approval from another collaborator with write access (Evan,
`ej20002015`, has write on `mulac/chatto`); for `mulac/homelab` make
sure at least one other reviewer exists before relying on broker PRs
there.

## The GitHub credential — needs Calum (one-time, ~5 minutes)

The broker cannot create a real PR until this exists. Nothing else is
blocked on it: the broker deploys, serves health/readiness, and proves
its grant + validation + audit behaviour without it (see Verification).

**Recommended: a fine-grained personal access token.** A GitHub App
would also work and is the nicer long-term shape (per-installation
token, no personal token to rotate), but it needs an App + install +
private key, so the token is the v1 path.

1. In GitHub, signed in as `mulac`: Settings → Developer settings →
   Personal access tokens → Fine-grained tokens → Generate new token.
2. Token name: `gitops-broker` (so it is recognisable in the token
   list). Expiration: 90 days (set a reminder to rotate; the broker
   fails closed with 503s when it expires, it never writes without it).
3. Resource owner: `mulac`. Repository access: **Only select
   repositories** → `mulac/chatto` and `mulac/homelab`.
4. Permissions (Repository permissions):
   - **Contents: Read and write** (create branches, blobs, trees,
     commits — the broker never pushes to `main`, but Contents:write is
     what the git-data API needs for branch creation).
   - **Pull requests: Read and write** (open the PR).
   - **Administration: Read-only** (the broker checks on every write
     that `main` requires an approving review; without this the check
     404s and every write is refused with 503 `main_not_protected`).
   - **Metadata: Read-only** (set automatically).
   - Nothing else. No Actions, no Secrets, no Deployments, no account
     permissions.
5. Generate the token and copy it once. **Do not paste it into chat,
   into Git, or into any file in this repo.**
6. On thor, create the Secret (the token is only ever typed into this
   one kubectl command and lives only in the cluster after that):

   ```sh
   kubectl -n gitops-broker create secret generic gitops-broker-github \
     --from-literal=token='<paste the token here>'
   ```

   Then check readiness: `kubectl -n gitops-broker exec deploy/gitops-broker --
   python3 -c "import json,urllib.request;print(urllib.request.urlopen('http://localhost:8080/readyz').read().decode())"`
   should print `{"ok": true}`. (There is no wget or curl in the
   `python:3.12-slim` image, so the check is a python one-liner.)
   (The pod is Ready before the Secret exists — readiness means "able
   to answer", and `/readyz` is the signal for "credential present".)
   No restart is needed: the broker re-reads the token file on every
   write request, so creating the Secret takes effect immediately.

7. Rotation: repeat steps 1–6 with a new token, then delete the old
   token in GitHub. To revoke instantly, delete the Secret
   (`kubectl -n gitops-broker delete secret gitops-broker-github`) —
   the broker fails closed immediately.

## Calling it

From an agent pod (only the `family-agent` and `agent-gateway` pods
are admitted by NetworkPolicy), with a Pocket ID access token issued
for this broker (aud `https://gitops-broker.tail1bf2c0.ts.net` — see
"Pocket ID setup" above; a token issued for any other service gets
401):

```sh
curl -s -X POST http://gitops-broker.gitops-broker.svc.cluster.local:8080/v1/pr \
  -H "Authorization: Bearer $BROKER_AUDIENCE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "repo": "mulac/chatto",
    "base": "main",
    "branch": "agent/calum/docs-typo-fix",
    "title": "docs: fix typo in README",
    "body": "Opened by Chatto via the GitOps write broker.",
    "files": [{"path": "docs/notes.md", "content": "...new contents...\n"}],
    "dry_run": false
  }'
```

Success is HTTP 201 with `pr_number`, `pr_url`, `branch`,
`commit_sha`. Refusals are 400 (validation), 401 (bad token — including
a live Pocket ID token issued for another service), 403 (no
`gitops-write` grant, repo outside your grant, or file outside your
granted path prefixes), 409 (branch exists), 429 (rate limit),
502 (GitHub error), 503 (`credential_not_configured` until the token
above exists, or `main_not_protected` if `main` does not require an
approving review).

## Verification

`verify-gitops-broker.py` runs from a throwaway pod in namespace
`family-agent` (admitted by the broker's NetworkPolicy) and checks,
without needing any credential: `/healthz`, `/readyz` (503 while the
GitHub Secret is absent), missing-auth 401, opaque-token 401, forged
JWT 401 (a well-formed JWT the broker's JWKS does not trust — proves
signature + audience are really verified, not just the header shape),
malformed JSON 400. The authenticated checks (grant-denied for an
ungranted user, `dry_run` success, a real PR) need a Pocket ID access
token issued for this broker for the user under test — mint one by
signing in to Pocket ID as that user via a client allowed the broker
API (see "Pocket ID setup"); they cannot be run by an agent alone.
See the script header.

The full GitHub call path (protection check → blobs → tree → commit →
branch → PR) is also covered by `test-broker.py` (kept with the PR
author's working notes, not shipped in the repo): it runs `broker.py`
locally against a fake Pocket ID JWKS server (the test generates its
own RSA keypair and mints tokens with chosen audiences) and a fake
GitHub API server that records every call, and asserts the exact
request sequence plus every refusal case, including wrong-audience
tokens, out-of-scope repos/paths, and unprotected `main`.
