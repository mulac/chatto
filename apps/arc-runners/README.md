# ARC private CI

ARC 0.15.1 watches only `arc-runners`. The active `lab-hestia` scale set runs frontend and manifest checks in ephemeral gVisor pods. Hestia's backend tests, image checks and publication use the separate `lab-hestia-build` VM worker. Keep public repositories on GitHub-hosted runners.

## Activation gate (operator, after review and merge)

1. Confirm `gvisor` works on an eligible amd64 worker, Slate has safe headroom, and neither storage recovery nor a production rollout is underway. Confirm the controller HelmRelease is Ready and only its two ARC namespaces have ARC controller RBAC. Review the runner network policy with live kube-router/CNI, including node-local services, DNAT, Tailscale, IPv6 if enabled, and the DNS label. NetworkPolicy is not a substitute for host firewall isolation; if a host or private destination remains reachable, stop and fix it before running repository code.
2. Install a private GitHub App on the personal account using **All repositories**. This grants the App access to current and future repositories, including public ones. Keep workflow routing limited to approved private repositories. Grant repository Administration read/write and Metadata read-only for repository runner registration. Keep a separate scale set and repository URL per repository. The App key can affect every repository on the account. See [GitHub ARC authentication](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/authenticate-to-the-api).
3. Create the shared Secret once on an authorized lab terminal. Keep the PEM out of Git, logs and chat. Verify the context and use the installation ID for this account.

   ```bash
   kubectl -n arc-runners create secret generic mulac-arc-github-auth \
     --from-literal=github_app_id="${APP_ID:?}" \
     --from-literal=github_app_installation_id="${INSTALLATION_ID:?}" \
     --from-file=github_app_private_key="${PEM_PATH:?}"
   ```

   Coordinate key rotation across all releases referencing this Secret. Never mount it in a workflow pod.
4. Use SubjectAccessReview if a proxy overrides impersonation. Otherwise verify `kubectl auth can-i --as=system:serviceaccount:arc-runners:ci-runner get secrets -n arc-runners` and the same check against production namespaces and pods/exec are denied; use a disposable test pod with the runner template's policies to check the actual network. No service-account token may be mounted; no privileged containers, host mounts, host network, Docker socket or access to the API/private network. Validate outbound GitHub HTTPS and DNS. Only then change `suspend: true` to `false` in GitOps, verify Flux and ARC listener health, and verify GitHub shows the scale set `lab-hestia` registered **only** for Hestia.
5. Run a minimal **manual** Hestia workflow on `runs-on: lab-hestia` with `permissions: {contents: read}`, no unrelated credentials, no checkout of unreviewed forks, no cluster writes. Verify a runner pod is created, its UID / runtime / resource quotas / token mount / network policy and identity are correct, and it is removed after the job (scale back to zero). Check that github token cannot authenticate to Kubernetes and no production services are reachable. Cancel immediately if any isolation check fails.
6. Before migrating jobs, check the tools available in the runner image, timeouts and test coverage. Keep workflow permissions minimal and disable checkout credential persistence where possible. Keep public Chatto off this runner.

## Build and release jobs

The [two-node compatibility test](https://github.com/mulac/chatto/pull/169) used disposable gVisor pods with the runner isolation gate and no repository credentials. Both nodes passed the gate. Headless Chromium rendered the expected WebGL pixel with software rendering and Chromium's own sandbox disabled inside gVisor. The full backend suite still needs verification on ARC.

Rootless Docker stopped during nftables detection. Rootless BuildKit failed to launch a RootlessKit child with `operation not permitted`. Neither pod had writable binfmt registration. Keep the restricted pod policy, default seccomp profile and gVisor settings. Never attach the host Docker socket or run privileged Docker here.

Retire the VM worker only after ARC passes the full suite, live container tests, multi-architecture build, digest verification and release checks with isolation intact.

## Rollback

Stop routing jobs to `lab-hestia` before de-registering it; cancel pending jobs, ensure idle, and suspend/remove its HelmRelease in GitOps. Verify deletion of the runner registration/listener and remove the retired scale set from GitOps. With account-wide access, removing a scale set does not revoke the App’s repository permissions. Keep the App and Secret while other scale sets depend on them. Do not remove any existing production configuration. If the controller is later removed, first remove its scale sets; CRDs are cluster-scoped though controller RBAC is namespace-scoped.

## Homelab NixOS runner

`lab-homelab` is a separate repository-scoped scale set for the private
`mulac/homelab` repository. It uses the same ARC chart, digest-pinned runner
image, gVisor runtime, isolation checks and restricted network policy as
`lab-hestia`. It scales from zero to one runner and runs on `slate`.

It reuses `arc-runners/mulac-arc-github-auth`, the existing GitHub App
credential, which must include `mulac/homelab`. For separate credentials,
Calum can install a dedicated GitHub App on that repository only with
Administration read/write and Metadata read-only, create the Secret himself,
and change `githubConfigSecret` in `lab-homelab.yaml`. Never mount the
credential in a workflow pod.

The dedicated 30 GiB PVC `lab-homelab-nix-cache` is mounted at `/nix` only in
the homelab runner. It stores Nix itself, the Nix store and fetched flake
inputs between jobs. Hestia runners do not mount it. Flux retains this PVC if
it is removed from Git; delete it manually only after removing the runner.

Merge and deploy this change first. Check that the `lab-homelab` HelmRelease
is Ready, then merge the companion `mulac/homelab` workflow change. Run the
homelab NixOS workflow twice to verify the initial download and subsequent
cache reuse.
