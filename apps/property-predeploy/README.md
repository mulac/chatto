# Hestia predeploy recovery

This gate is separate from activation. Keep auth off for the first release.
Do not change the existing ingress. Never write to the source PVC from a recovery Job.

## Before a promotion

* Require the previous encrypted recovery receipt and retained serving snapshot. Do not
  recreate the historical seal. The legacy exception is restricted to the original
  1.0.219 image, auth off, a readable manifest and no member, assignment or index state.
  It copies household, scraper, live and decision databases where present. This is a
  state backup only. It cannot recover a lost snapshot. A missing manifest fails.
* New candidates require a genuine sealed serving snapshot for full export. Missing
  seals block that path. Publish a separately reviewed, compatible dataset first if
  necessary. Do not synthesize a receipt for an unsealed snapshot.
* Verify encrypted node storage and capacity on flint for the source, scratch and
  Restic cache. Scratch is capped at 18 GiB for staging, readback and restore of the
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

## Prepare a release PR

Use a trusted checkout, Python 3.12, PyYAML, gh and kustomize or kubectl. In the
authorized lab session run the following from Chatto root with the successful
Hestia main run number from the **URL** (run ID).

    python3 scripts/bump_hestia.py "$RUN_ID"
    python3 scripts/verify_hestia_pins.py --offline
    git diff --stat

Review and stage apps/property/property.yaml, apps/property-predeploy/job.yaml and
the generated scripts/hestia-release.json together. The helper requires merged
Hestia #76 ancestry, current main, five successful jobs and exact index and Flux
digests from the publish log. Keep private logs out of Git. Independent review
must match the generated lock to that trusted run. Chatto CI has package read
access, not cross-repository access to the private workflow. BuildKit provenance
alone is not signed proof of workflow identity.

CI checks the lock against both image architectures, config labels in Env,
attestation subjects, builder and the exact Flux artifact under both tags.
It validates the four-file payload, predeploy command, release ID and nightly
container. No registry evidence is inferred from local test data. A denied read
or omitted field blocks the candidate. The legacy CI path only verifies the
existing baseline as in #174.

## Order and operator evidence

1. Before the approved cutover, fence access, drain **all** writers and suspend
   schedules under the lab procedure. Keep them closed through verification.
   The script compares an independent logical SQLite inventory including WAL
   before and after export, after encrypted readback and against restored state.
   Comparison cannot prevent new writes after Job completion.
2. Under **separate** authorization, assignment requires verified sole ownership,
   issuer, client, subject and a fresh frozen pre-assignment restore. For same-image
   cutover reference the two reviewed #176 patches together using patches[].path,
   rerun the bump helper and require a new oidc Job name. An incorrect assignment,
   empty member set, inventory mismatch or missing replay blocks the Job. The gate
   checks database binding, not the identity of the human. Never start a legacy
   writer after assignment. No activation patch is enabled by this change.
3. Flux uses the same GitRepository and native dependsOn revision checks. Do not
   substitute a readiness-only expression. Both Kustomizations wait for health.
   Require the deployed controller to enforce the same-source revision check.
   Confirm the new digest/mode/nonce Job completed for the desired revision, both
   Kustomizations are Ready with matching lastAppliedRevision and observed generation,
   and the serving image ID and readiness agree. A prior completed Job, including
   the Restic readback line alone, is insufficient. Return only timestamps, counts,
   digests and success status.
4. On failure keep writers stopped. Preserve the original volume and reconcile
   evidence privately. Never copy a single database over a member volume or revert
   the image on assigned state. Recover the exact encrypted snapshot into empty
   private scratch, check SHA256SUMS and the frozen inventory, then use the matching
   candidate's python -m app.recovery restore recovery.tar NEW_PATH --minimum-members N.
   Follow Hestia docs/recovery.md and rehearse authenticated reads before reopening.
   Legacy state needs its separately retained dataset and original recovery procedure.

## Disposable regression

Run python3 -m unittest discover -s scripts from the repo root. With a clean private
candidate checkout, its test dependencies and Restic on PATH, use

    PYTHONPATH="$HESTIA_CHECKOUT" python -m pytest -q scripts/check_hestia_recovery.py

This builds synthetic state and an encrypted temporary local repository. It does
not contact Slate, verify live permissions, test Flux controllers or enable login.
