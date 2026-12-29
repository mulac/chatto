# Hestia GitOps Pre-Deploy Backup Gate

Every Hestia upgrade in `mulac/chatto` is gated by two automated checks:

1. **CI (`hestia-pins` in `.github/workflows/validate.yaml`):**
   - Verifies all three Hestia image pins in `apps/property/property.yaml` (`property-api`, `property-state-backup`, `property-listing-sweep`) match each other and match `apps/property-predeploy/job.yaml`.
   - The only exception is the exact layout live when the gate was installed: API, backup and the temporary `web-assets` init on `ad1a2fc`, sweep on `36b5b86`. Both images are checked in GHCR.
   - Verifies the pinned tag and digest exist in `ghcr.io/mulac/hestia`, both `linux/amd64` and `linux/arm64` platform manifests exist, and both carry SLSA provenance attestations matching the tag and platform digest.
2. **Flux (`Kustomization/property-predeploy` -> `Kustomization/property`):**
   - `property-predeploy` runs a one-shot Job named `property-predeploy-<digest12>` on `flint` with `wait: true`.
   - InitContainer `stage-state` mounts `property-data` **read-only** and uses SQLite's online backup API to copy `user_state.sqlite` (plus `live_listings.sqlite` and `scraper/comps.sqlite` if present), runs `PRAGMA integrity_check`, and writes `manifest.json` + `SHA256SUMS`.
   - Main container `backup-and-verify` backs up `/scratch/stage` to the encrypted restic repo on `slate`, **reads back** that exact snapshot ID into `/scratch/verify`, and verifies `sha256sum -c SHA256SUMS` and `manifest.json`.
   - Only after `property-predeploy` is `Ready=True` does Flux reconcile `property` and roll out the new image pins. If the Job fails, the old `property-api` keeps running untouched.

## One-time setup (Calum, out of band)

1. **Grant `mulac/chatto` GHCR read access:**
   Open `https://github.com/users/mulac/packages/container/hestia/settings` -> **Manage Actions access** -> Add repository `mulac/chatto` with role **Read**.
2. **Create a dedicated restic repo and restricted SSH key on `slate`:**
   - Dedicated path: `/srv/restic/hestia` (separate from `thor`'s `/srv/restic/lab` host backup repo).
   - Dedicated SFTP-only, chrooted user `restic-hestia` on `slate`, defined in `mulac/homelab`. Connect over the LAN address; Tailscale SSH answers on port 22 over the tailnet.
   - Initialize the repo once with a fresh restic password (stored in Vaultwarden, never in Git).
3. **Create `Secret/property-restic` in namespace `property`:**
   Required keys:
   - `restic-password` — restic repository password
   - `restic-repository` — `sftp:slate-hestia:/srv/restic/hestia`
   - `id_ed25519` — dedicated private SSH key for `slate`
   - `ssh_config` — OpenSSH config for `Host slate-hestia` with `StrictHostKeyChecking yes`, `UserKnownHostsFile /secrets/known_hosts`, `IdentityFile /tmp/ssh/id_ed25519`
   - `known_hosts` — pinned `slate` SSH host key

## How to upgrade Hestia

1. Run:
   ```sh
   python3 scripts/bump_hestia.py sha-<40-char-commit> sha256:<64-char-index-digest>
   ```
   This moves all three pins together. From the bootstrap layout it also removes the temporary `web-assets` override, so the new image serves its own frontend.
2. Open a PR in `mulac/chatto`. Wait for both `check` and `hestia-pins` CI jobs to pass.
3. Merge the PR.
4. Watch Flux:
   ```sh
   kubectl -n flux-system get kustomizations property-predeploy property
   kubectl -n property logs -l app=property-predeploy --all-containers
   ```
   Confirm the receipt line `Hestia pre-deploy backup verified. snapshot=...` and then confirm `property-api` is `1/1 Running` on the new digest and `/readyz` returns `200`.

## If `property-predeploy` fails

- `Kustomization/property` is held; the old `property-api` stays live.
- Inspect `kubectl -n property describe job -l app=property-predeploy` and pod logs.
- Common causes: missing `Secret/property-restic`, `slate` unreachable, or SQLite integrity failure. Fix the cause and reconcile `flux reconcile kustomization property-predeploy`.

## How to restore

**Hard rule: never roll an older Hestia image back onto migrated SQLite data.** Always restore the pre-deploy backup first.

1. Suspend Flux reconciliation of `property` and scale `property-api` to `0`:
   ```sh
   flux suspend kustomization property
   kubectl -n property scale deploy/property-api --replicas=0
   ```
2. Identify the pre-deploy snapshot ID (tagged `hestia-predeploy` and `target-<digest12>`) on `slate` or via `restic snapshots --tag hestia-predeploy`.
3. Restore that snapshot into a temporary directory, verify `sha256sum -c SHA256SUMS`, and copy the verified `user_state.sqlite` (removing any stale `-wal`/`-shm` sidecars) back into `/data/state/` on `property-data`.
4. Revert the `mulac/chatto` PR to the previous Hestia image pin, resume Flux (`flux resume kustomization property`), and verify `/readyz` returns `200`.
