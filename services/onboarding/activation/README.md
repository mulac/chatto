# Hestia activation review

Offline only. Nothing in Flux references these files. Keep the performance release and
member-aware nightly rollout auth-off. No changes to the property ingress, listing sweep,
tenant permissions or provider defaults. No activation until the gates below pass.

## Operator checks

The owner must privately confirm sole ownership of all legacy household records.
Device import is a separate opt-in on the owner's browser. Keep the mapping local. Never
send a passkey, subject, client secret, invite URL or database in a message or CI log.
If ownership cannot be verified, leave the volume untouched.

The lab operator should return UTC time, release identifiers, counts and pass/fail for each item.
Use existing authorized access only. Report missing resources without provisioning them.

1. Confirm Flux applied revision, actual workload pins and serving image ID, readiness,
   retained sealed snapshot and continued availability of the already verified R5 backup.
   Do not repeat R5. Confirm the approved lab browser can reach both exact origins on
   the tailnet and the API pod can reach issuer HTTPS. Property stays tailnet-only.
2. Verify stock Pocket ID v2.19.3, confidential Hestia client, exact redirect
   `https://property.tail1bf2c0.ts.net/auth/callback`, issuer `https://id.tail1bf2c0.ts.net`,
   code + S256 PKCE, client_secret_basic, RS256, scopes `openid groups`, strict group
   restriction and requiresReauthentication=true. No wildcard redirects, open signup
   or global config changes. Verify non-admin Hestia-users UUID and ownership of every
   group mutation by one writer. Verify the owner's stable subject against the issuer
   and this client with independent admin and owner confirmation. Never infer by name,
   email, first login or administrator status. Keep the client ID stable across rotations.
3. Confirm these proposed namespace-local Secret references exist and are readable only
   by their intended workloads. Check key presence locally without printing values.

| Namespace | Reference | Keys and consumer |
|---|---|---|
| property | hestia-oidc | client-id, client-secret for API only |
| property | hestia-invite-admins | subjects, explicit comma-separated verified administrator UUIDs |
| property | hestia-invite-client | ca.crt, tls.crt, tls.key for the API's dedicated mTLS identity |
| auth | hestia-join-policy | GROUP_ID, LEDGER_ID, SHARED_LOCAL_LEDGER, EXCLUSIVE_GROUP_WRITER, ENABLED, FIRST_NAME_ONLY |
| auth | hestia-signup | api-key with users:write only, public join worker only |
| auth | hestia-operator | bearer shared only by private gateway and admin worker |

Confirm a separately reviewed digest of the onboarding service built from this directory's
parent, one process per role on port 9000, no service account token, no direct traffic
except from the corresponding gateway. Mount one encrypted local RWO ledger directory
at /state for both roles on one node. Verify same inode, locking, pinned ledger UUID,
encrypted backup, fencing and pending-claim reconciliation per [ledger instructions](../README.md).
Keep ENABLED=0 until approved. The two ledger/writer flags require verified facts before
setting to 1. FIRST_NAME_ONLY=1 requires optional email and no mandatory verification.
No group API grant key in this plan. Existing nonmembers require separate approval.
Use read-only /brands from the exact private release's onboarding directory, selecting
only hestia/ and the shared fonts and licences. Verify from that directory with
`sha256sum -c "$CHATTO/services/onboarding/activation/b12.sha256"`.

Verify private gateway DNS and server certificate for hestia-invite.auth.svc.cluster.local:443,
client identity allowlist, denial without mTLS, strict /invitations routes and bearer
injection as described in the parent README. Strip incoming credentials. The issuer's
current Tailscale default backend goes straight to Pocket ID. It cannot serve the join
page on its own. Require a separately reviewed exact /join/hestia/ path gateway on the
same origin, preserving Host, Origin and protected session cookies, with request
redaction, rate limits and restrictive network policies. Retain stock /api/, /authorize
and all other issuer traffic. No additional Funnel route or exposure here. If the path
cannot be safely provided under existing authorization, stop. Even returning login
needs this route. No ingress, gateway, worker image or Secret is provisioned here.

## Release and recovery

Prefer trusted CI receipts tied to the exact source and index. Verify both platform
manifests, attestation subject, source revision and builder, matching Flux artifact by
digest and its predeploy/app payload. Require the reviewed current combined release
after 1.0.238. The historical promotion fingerprint does not authorize a new release.
The auth-off promotion must update all three pins AND replace inline backup code with
`python -m app.recovery nightly` in one change. A digest bump alone is insufficient.

Run isolated predeploy, full export and encrypted off-host restore on a protected copy
with the exact candidate image and production limits. Use Hestia docs/recovery.md.
Test two distinct synthetic members with committed WAL and decision history. Run
nightly on that disposable /data with HESTIA_AUTH=oidc, then in that same image run

    python -m app.recovery restore "$STATE_ARCHIVE" "$NEW_EMPTY_PATH" --state-only --minimum-members 2

Require a nonexistent destination, matching member inventory, revisions, decisions,
independent authenticated reads and failure on missing indexed state. Verify full
restore separately including the sealed snapshot. The state-only archive is local,
unenciphered and insufficient for disaster recovery. Never upload it as evidence.

A predeploy Job must be Completed for the applied revision and full target digest.
A digest-only name may reuse a completed Job on an auth-only change. Require a fresh
cutover backup tied to the frozen inventory. Check controller same-source revision
behavior and wait for both Flux Ready conditions. Never accept a legacy-only receipt
after assignment. See the independent review in the draft PR.

## Review output and later cutover

From Chatto root, Python 3.12 and PyYAML 6, use trusted CI outputs and the auth-off
render after the separate rollout. IMAGE is the full immutable sha-tag plus digest.
VERSION is the actual release version. The following only produces local review data.

    kustomize build apps/property > "$WORK/property.yaml"
    python services/onboarding/activation/plan.py "$WORK/property.yaml" \
      "$VERIFIED_ARTIFACT" "$IMAGE" "$VERSION" > "$WORK/plan.json"

The plan checks consistency only. Review joinEnv as container env arrays on the two
isolated worker templates. Review propertyPatches as Kustomize strategic merge patches
for the existing API and nightly CronJob. Only the API gets identity credentials.
The backup receives HESTIA_AUTH=oidc to reject an empty member inventory. No image
changes. Confirm one Recreate API worker. For a reproducible local render using dummy
metadata run `python services/onboarding/activation/check_render.py "$HESTIA_CHECKOUT"`
with kustomize and kubeconform available. Never promote its synthetic inputs.

After independent GO and separate authorization, close access, stop all writers and
schedules, verify a fresh frozen encrypted restore, and run the approved one-time
assignment offline with HESTIA_AUTH=off, HESTIA_DATA_DIR=/data, HESTIA_ISSUER and
HESTIA_CLIENT_ID set for this client. Follow Hestia docs/pocket-id.md exactly.

    python -m app.assign_legacy < "$PROTECTED_MAPPING"

Mapping keys are issuer, client, subject (verified UUID), soleOwnerApproved=true and
allowBrowserImport=false unless separately approved. Verify the member binding,
inventory and revisions, then back up assigned state. Do not restart auth-off after
assignment. On failure keep access closed, reconcile markers and restore to a fresh
volume under the recovery procedure. Never delete a marker or downgrade the writer.

Only after approval and cutover, use a lab-controlled admin to create one disposable
invitation via /auth/invitations. Use a fresh isolated tailnet browser, never the owner
session. Preview the original link, cancel and resume enrollment, confirm denial before
enrollment, complete stock reauthentication with the test passkey, verify exact callback
and empty isolated workspace. Test /, returning login, logout, wrong group, replay,
ordinary-user admin denial and no owner records. A stock cancellation may land in
settings. Reopen the original link in the same system browser. Revoke unused invites
and retire test access under the agreed procedure. Return only redacted outcomes and
prompt counts. The owner verifies their own records privately. Off-tailnet use remains out of scope.

## Regression for the predeploy gate

On a disposable fixture only, create distinct household and two member decisions using
Hestia's recovery tests. Hold connections open after commits in WAL mode. Run the real
stage, encrypted readback and restore with an isolated repository. Compare the exact
owner set against member-index, both revisions and each replay after sign-in. Then
remove one member database while retaining its index marker and require a failed Job.
Repeat with a missing snapshot and mismatched release. Include a stalled old Job,
a failed current Job and a same-image auth cutover in the Flux test. None may authorize
a rollout from an older backup. Until scoped restore is supported, reject any members,
member-index, owner_assignment or before-assignment archive in the legacy path.
