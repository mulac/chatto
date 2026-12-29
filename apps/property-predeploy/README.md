# Hestia predeploy recovery

This gate is separate from activation. Keep auth off for the first release.
Do not change the existing ingress. Never write to the source PVC from a recovery Job.

## Before a promotion

* Require the previous encrypted recovery receipt and retained serving snapshot. Do not
  recreate the historical seal. The legacy exception is restricted to the original
  1.0.219 image, auth off, a readable manifest and no member, assignment or index state.
  It copies household, scraper, live and decision databases where present. This is a
  state backup only. It cannot recover a lost snapshot. A missing manifest fails.
* For the retained unsealed **auth-off only** dataset uk-enriched-20261226v7,
  use the independent 2026-12-28 20:06:48 read-only receipt in policy.json.

      {"v7":{"manifest":"b3187c68660b52d5f15bbc1e8fe48041a8cd12537b6e4fff049e42265eae952b"}}

  The receipt confirmed all nine hashes against the SHA-256 map. Verify the
  pinned raw manifest bytes before parsing. Require exactly the approved nine
  regular files, positive sizes, matching hash and size maps and a valid UK
  grid pair. Reject duplicate keys. Other unsealed datasets still require
  independent explicit manifest and nine-file pins in v7.manifest and v7.files.
  Never derive policy from the PVC under test. Regenerate the Job after edits.
  At cutover compare the disk, serving process and X-Hestia-Release versions
  with 76c61656cecc41f2f89e601e21c2f5d91e61e6676a676afe7016136c3f67f403.
  This metadata-derived identifier is separate from the content anchor.
  Recheck readiness, grid coverage and overlay consistency before reopening.
  Confirm the actual catalogue layout before use. Missing, extra or changed files,
  a published snap-* path requiring a seal at startup, or candidate validation
  failure block this path. Restore the retained dataset plus the encrypted
  state-only recovery.tar with --state-only and the auxiliary SQLite copies at
  their original paths in empty scratch. Recheck the full catalogue and boot
  the candidate before reopening. No synthetic seal or full replay claim.
* Otherwise require a genuinely sealed compatible dataset for modern full
  recovery, including every OIDC run. Leave policy.json as {} for sealed auth-off.
* Verify encrypted node storage and capacity on flint for the source, scratch and
  Restic cache. Scratch is capped at 24 GiB for staging, readback and restore of the
  current 5 GiB PVC. Confirm the resource limits and SFTP connectivity in isolation.
  The GHCR package reader must see both Hestia and its deployment artifact. Do not
  grant write access or add credentials to workflows.

## Existing private Restic transport

1. **Create a dedicated restic repo and restricted SSH key on `slate`:**
   - Dedicated path: `/srv/restic/hestia` (separate from `thor`'s `/srv/restic/lab` host backup repo).
   - Generate a dedicated `ed25519` keypair for `property-predeploy` and add its public key to the backup user's `authorized_keys` on `slate` with:
     `restrict,command="internal-sftp -d /srv/restic/hestia" ssh-ed25519 ...`
   - Initialize the repo once with a fresh restic password (stored in Vaultwarden, never in Git).
2. **Create `Secret/property-restic` in namespace `property`:**
   Required keys:
   - `restic-password` — restic repository password
   - `restic-repository` — `sftp:slate-hestia:/srv/restic/hestia`
   - `id_ed25519` — dedicated private SSH key for `slate`
   - `ssh_config` — OpenSSH config for `Host slate-hestia` with `StrictHostKeyChecking yes`, `UserKnownHostsFile /secrets/known_hosts`, `IdentityFile /tmp/ssh/id_ed25519`
   - `known_hosts` — pinned `slate` SSH host key

## Temporary sweep and frontend during bootstrap

Only the exact #180 manifest at 8dfe334 may use mixed images. The API,
web init and backup stay at 1.0.219. Only property-listing-sweep uses the
36b5b86 image. Verify both indexes in registry CI. The sweep image has
its own pinned platform, provenance and build checks. Hestia run 52445381381
published the image but failed to publish the Flux artifact. Never use that
commit or digest for a full release. The next successful combined release must
replace all three workloads together. Keep the sweep fenced during backup.


The first gate rollout keeps the exact #179 API Deployment, including the fourth
image reference in the web-assets init container. Retain the private immutable
ConfigMap hestia-web-27e768c-53d7bcb37c54 through the rollback window. The gate
does not create, read or delete it. Verify its presence and the serving frontend
separately. The first full image bump removes the init, distribution mount and
both web volumes together with the three workload pin changes, nightly command,
Job and release lock. It expects the exact 8dfe334 property.yaml and checks the
stripped bytes against the previous file. Review any baseline drift explicitly.
Do not merge a standalone removal or deploy the older bundled frontend.

## Prepare a release PR

Use a trusted checkout, Python 3.12, PyYAML, gh and kustomize or kubectl. In the
authorized lab session run the following from Chatto root with the successful
Hestia main run number from the **URL** (run ID).

    python3 scripts/bump_hestia.py "$RUN_ID"
    python3 scripts/verify_hestia_pins.py
    git diff --stat

Review and stage apps/property/property.yaml, apps/property-predeploy/job.yaml and
the generated scripts/hestia-release.json together. The helper requires merged
Hestia #76 and #77 ancestry, current main, five successful jobs and exact index and Flux
digests from the publish log. Keep private logs out of Git. Independent review
must match the generated lock to that trusted run. Chatto CI has package read
access, not cross-repository access to the private workflow. BuildKit provenance
alone is not signed proof of workflow identity.

The normal verifier re-fetches the trusted private run using the lab gh session.
The --offline mode validates local structure only. Public CI uses --registry-only
and cannot authorize a release. Require both checks on the same lock. Reject
attestations lacking positive repository and revision evidence, even if the
builder matches. If an actual minimal build omits them, hold the promotion
for reviewed publisher changes. Never relax this to builder-only trust.

CI checks the lock against both image architectures, config labels in Env,
attestation subjects, builder and the exact Flux artifact under both tags.
It validates the four-file payload, predeploy command, release ID and nightly
container. No registry evidence is inferred from local test data. A denied read
or omitted field blocks the candidate. Bootstrap CI verifies both historical image pins.

## Order and operator evidence

1. Before the approved cutover, fence access, drain **all** writers and suspend
   schedules under the lab procedure. Keep them closed through verification.
   The script takes a nonblocking state lock, copies frozen database files and
   committed WAL into writable scratch, checks the source hashes and compares
   the logical SQLite inventory
   before and after export, after encrypted readback and against restored state.
   Comparison cannot prevent new writes after Job completion.
2. For approved household activation, verify the pre-assignment restore and
   use --inventory on that separate verified restore to supply the private
   sourceSha256 for the explicit household assignment in Hestia docs/pocket-id.md while
   fenced. Do not attribute the household to any individual. Before assignment,
   independently freeze the expected store inventory from the approved plan.
   For later releases reconcile a separately retained known-good inventory with
   subsequent provisioning records, including revoked users with retained data.
   Never infer provisioned stores from current group membership or target files.
   Stop if the expected set is unknown. On a private machine with the candidate
   checkout and dependencies, feed a protected JSON file with keys issuer, client
   and subjects (array of subjects with personal stores, initially empty for a
   household-only assignment). The helper adds the household automatically.

       PYTHONPATH="$HESTIA_CHECKOUT" python3 scripts/hestia_inventory.py < "$PRIVATE_ROSTER" > apps/property-predeploy/policy.json

   Review only the aggregate hash in Git. Add HESTIA_WORKSPACE=household to
   the #176 API patch and reference both API and nightly HESTIA_AUTH=oidc
   patches via patches[].path. Rerun the bump helper even on the same image.
   Require the fresh oidc Job and successful replay of every stored evaluation. An incorrect
   assignment, missing store or marker, or stale roster stops the gate.
   Never start a legacy writer after assignment. No activation is enabled here.
3. Flux uses the same GitRepository and native dependsOn revision checks. Do not
   substitute a readiness-only expression. Both Kustomizations wait for health.
   Require the deployed controller to enforce the same-source revision check.
   Confirm the new digest/mode/nonce Job completed for the desired revision, both
   Kustomizations are Ready with matching lastAppliedRevision and observed generation,
   and the serving image ID and readiness agree. A prior completed Job, including
   the Restic readback line alone, is insufficient. Return only timestamps, counts,
   digests and success status. Every modern Job name binds a fresh nonce,
   exact release lock, desired patches, policy, recovery code and transport.
   Run the following read-only check in a clean checkout of the applied Chatto
   main commit, using the actual UTC fence start (ISO timestamp ending in Z)
   from the private operator record, never a guessed earlier time.

       python3 scripts/check_hestia_cutover.py "$CHATTO_COMMIT" "$FENCED_SINCE"

   This checks trusted private publication again, the exact named Job, UID,
   completion and start after fencing and both Flux status revisions. It does
   not establish that writers stayed closed or grant permission to reopen.
   Retain the receipt and independently verify the fence, Restic snapshot,
   serving digest and application readiness. Fail closed on missing evidence.
4. On failure keep writers stopped. Preserve the original volume and reconcile
   evidence privately. Never copy a single database over a member volume or revert
   the image on assigned state. Recover the exact encrypted snapshot into empty
   private scratch, check SHA256SUMS and the frozen inventory, then use the matching
   candidate's python -m app.recovery restore recovery.tar NEW_PATH --minimum-members N.
   Follow Hestia docs/recovery.md and rehearse authenticated reads before reopening.
   Legacy state needs its separately retained dataset and original recovery procedure.

## Empty evaluation history

OIDC recovery independently inventories the frozen original and each assigned
store, including the household. The private encrypted manifest records logical
database hashes and per-store profile revision, evaluation and calibration
history counts. Compare the separately approved roster, each count and all
hashes against the source again and the actual restored databases. Never
derive the approved roster from the volume or publish the private inventory.

Profile history must be nonempty. The candidate verifies every fingerprint and
predecessor, including the archived original. It replays all recorded calibration
proposals and evaluations. Zero evaluation or calibration rows are valid only
in intact tables matching the candidate schema and frozen counts. Export and
restore must report exactly the independently counted number of evaluations.
An empty evaluation table proves zero replays, even when many profile revisions
were verified. Never create a test evaluation in production. During manual
recovery use --allow-empty-history only if the approved frozen evaluation total
is zero, and still compare all counts, bindings and logical hashes privately.

## Disposable regression

Run python3 -m unittest discover -s scripts from the repo root. With a clean private
candidate checkout, its test dependencies and Restic on PATH, use

    export HESTIA_CHECKOUT
    PYTHONPATH="$HESTIA_CHECKOUT" python -m pytest -q scripts/check_hestia_recovery.py

This builds synthetic state and an encrypted temporary local repository. It does
not contact Slate, verify live permissions, test Flux controllers or enable login.
