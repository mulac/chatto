# First member-aware backup release

These offline tools sit outside Flux and the service image. They never deploy.
Chatto #164 pins 1.0.219. Neither that image nor 1.0.201 supports the nightly
subcommand. The reviewed source now includes the Frosted and B12 changes.
The earlier 1.0.232 source and image index are excluded even though they
support member backups. Keep the existing backup until the candidate passes.
Never roll a household writer back onto upgraded or assigned state.

## Gates in order

1. Verify the original encrypted pre-upgrade recovery receipt, actual Flux revision,
   three workload pins, serving snapshot and 1.0.219 writer guard. Close ingress
   for maintenance and drain writers and scheduled jobs under the approved
   change procedure. Take a fresh independent encrypted backup and decrypt and
   restore it privately with the matching CLI. Compare the frozen inventory,
   revisions and decision replay. Use a **closed restored copy** for the following
   check, never a live mount. The check rejects sidecars, prior member or assignment
   state and missing format-2 protection. Do not delete evidence to pass it.

       HESTIA_AUTH=off python services/onboarding/promotion/preflight.py "$RESTORED"

2. Require a reviewed main release, all CI gates, verified provenance and a
   new amd64/arm64 index. Independently verify its exact full SHA and digest
   against the pulled Flux artifact and candidate runtime. Run the release
   predeploy job in isolation on a protected clone with auth off. Confirm the
   intended release ID, data scope, revisions and readiness. Do not let the
   predeploy job or a second API write to the production PVC.

3. From a clean post-164 Chatto main checkout use Python 3.12 with PyYAML 6
   and trusted local inputs. Point the script path at this reviewed draft if
   it has not landed. The script checks consistency, **not** provenance or
   registry contents. It accepts the reviewed Hestia source tree except the
   separately reviewed ci.yml, checks all four artifact pins, the backup
   container and the predeploy command, and requires the original property file
   hash. Any drift requires renewed review. Never substitute test digests.

       set -eu
       patch=$(mktemp)
       python services/onboarding/promotion/prepare.py "$VERIFIED_ARTIFACT" \
         "$HESTIA_CHECKOUT" "$VERIFIED_MAIN_SHA" "$VERIFIED_INDEX_DIGEST" >"$patch"
       git apply --check "$patch"
       git apply --stat "$patch"

   On a **separate promotion branch**, apply that reviewed patch and inspect the
   rendered resources. Only the three image references and the backup command
   (including removal of the old inline args) may change. Verify the pinned
   runtime against isolated household and two-member fixtures, including the
   actual CronJob resource limits, storage capacity and schedule. Require review
   and GitOps validation. Keep every writer drained through rollout since Flux
   does not switch all three resources atomically. No OIDC, onboarding, routing,
   provider, Secret, RBAC, PVC or schedule change belongs in this promotion.

4. Before allowing users back verify the API and both CronJob digests, run the
   new backup once under supervision, then trial-restore its state archive into
   an unused encrypted directory. Verify each member and decision. Require a
   separate full off-host drill covering the matching snapshot and overlay.
   Nightly keeps fourteen state archives and does not prune old household
   SQLite files. Plan space for both. Stop on any failure.

5. Owner assignment and authentication require a later approved offline
   cutover. Recheck the frozen restore, explicit issuer/client/subject mapping
   and separate device opt-in. Never open auth-off traffic after assignment.
   At that cutover also set HESTIA_AUTH=oidc on the backup process to reject
   a totally absent member inventory. It needs no client secret. Verify
   restore with --minimum-members set to an independent count. Reconcile any
   incomplete assignment before restarting writes. Keep the service private.

## Reproduce without a cluster

Use a clean disposable Hestia checkout with the reviewed source, full history
and development dependencies. Use its Python environment with PyYAML 6 and
the pinned Kustomize on PATH. From Chatto main including #164, point the
following path to the draft if needed. This explicit paired test needs the
private sibling repository and does not run in public CI.

    export HESTIA_CHECKOUT=/path/to/reviewed/hestia
    python -m pytest -q services/onboarding/promotion/check_promotion.py

The fixture uses a dummy digest, applies the patch in a temporary directory,
compares every rendered object and executes the resulting command against
synthetic local state. It tests WAL capture, missing-member refusal, household
mode and recovery. It does not run a container or attest a release.
