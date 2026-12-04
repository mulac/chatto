# GitOps write broker

Step 4 of the agent platform (design doc sections 4, 7, 10 step 4): a
small broker service that lets a trusted agent write code and open PRs
against `mulac/chatto` and `mulac/homelab`, with Flux applying after
merge as the safe way to change cluster state.

## How it works

- The agent never holds a GitHub token. The broker holds it server-side
  (out-of-band Secret, see below) and the agent only ever calls
  `POST /v1/pr` with its Pocket ID access token.
- The broker verifies that token against Pocket ID itself, then checks
  `gitops-grants.json`: only users whose tools include `gitops-write`
  (Calum, and Evan scoped) may write. Anyone else gets 403.
- Every request is validated: repo must be `mulac/chatto` or
  `mulac/homelab`; base must be `main`; the new branch must be
  `agent/<your-username>/<slug>` and must not already exist; files are
  capped (20 files, 128 KiB each, 512 KiB total), must be UTF-8 text,
  and secret-looking paths (`.env`, `*.pem`, `*.key`, `*secret*`,
  `credentials*`, `id_rsa*`, `.github/workflows/**`) are refused.
- There is no code path that writes to `main`. The broker creates a
  branch from `main` and opens a PR targeting `main`, via the GitHub
  git-data API (blobs → tree → commit → branch ref → pull request).
  Direct push to `main` is impossible by construction.
- Every decision is audit-logged (stdout + `/data/audit.log` on the
  PVC): who (username only), repo, branch, file paths + byte sizes,
  result, PR number/URL. Never file contents, never tokens.
- `dry_run: true` runs auth + grant + validation and returns the
  would-be branch and file list without calling GitHub. That is the
  proof path while no GitHub credential exists yet.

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
   - **Metadata: Read-only** (set automatically).
   - Nothing else. No Administration, no Actions, no Secrets, no
     Deployments, no account permissions.
5. Generate the token and copy it once. **Do not paste it into chat,
   into Git, or into any file in this repo.**
6. On thor, create the Secret (the token is only ever typed into this
   one kubectl command and lives only in the cluster after that):

   ```sh
   kubectl -n gitops-broker create secret generic gitops-broker-github \
     --from-literal=token='<paste the token here>'
   ```

   Then check readiness: `kubectl -n gitops-broker exec deploy/gitops-broker --
   wget -qO- http://localhost:8080/readyz` should print `{"ok": true}`.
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
are admitted by NetworkPolicy):

```sh
curl -s -X POST http://gitops-broker.gitops-broker.svc.cluster.local:8080/v1/pr \
  -H "Authorization: Bearer $POCKET_ID_ACCESS_TOKEN" \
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
`commit_sha`. Refusals are 400 (validation), 401 (bad token), 403
(no `gitops-write` grant), 409 (branch exists), 429 (rate limit),
502 (GitHub error), 503 (`credential_not_configured` until the token
above exists).

## Verification

`verify-gitops-broker.py` runs from a throwaway pod in namespace
`family-agent` (admitted by the broker's NetworkPolicy) and checks,
without needing any credential: `/healthz`, `/readyz` (503 while the
GitHub Secret is absent), missing-auth 401, bad-token 401, malformed
JSON 400. The authenticated checks (grant-denied for an ungranted
user, `dry_run` success, a real PR) need a Pocket ID access token for
the user under test — mint one by signing in to Pocket ID as that
user; they cannot be run by an agent alone. See the script header.

The full GitHub call path (blobs → tree → commit → branch → PR) is
also covered by `test-broker.py` (kept with the PR author's working
notes, not shipped in the repo): it runs `broker.py` locally against a
fake Pocket ID server and a fake GitHub API server that records every
call, and asserts the exact request sequence plus every refusal case.
