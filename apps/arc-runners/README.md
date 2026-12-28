# ARC private CI pilot

This is an intentionally staged GitOps deployment of official ARC 0.15.1. The controller watches only `arc-runners`; the Hestia scale set is **suspended**. No GitHub credential or workflow is provisioned by this change. Public repositories keep their free GitHub-hosted runners. This is not a cluster administration runner.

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
6. Migrate Hestia's regular non-Docker `test`, `frontend`, and `manifests` jobs after the canary. The official runner image is not `ubuntu-latest`: explicitly set up Node.js 22 in every job that calls npm; verify Python, pinned tools, build/test timeouts and no loss of checks. Use `actions/checkout` with `persist-credentials: false` where possible, and retain least-privilege workflow permissions. Test exact reviewed draft head before switching main. Do not attach a runner to public Chatto.

## Build and release jobs

The existing Hestia `image` and `publish` jobs require Docker Buildx, container end-to-end tests, and multi-architecture QEMU. They are **not** compatible with this unprivileged gVisor pilot as-is. Keep those on hosted runners unless/until an isolated build service or dedicated build-only environment has passed multiarch build, live container test, digest integrity and no-production-access verification. Never mount a host Docker socket or switch this shared production cluster pilot to privileged DinD. This pilot reduces hosted usage but does not eliminate it until the release/build path is migrated.

## Rollback

Stop routing jobs to `lab-hestia` before de-registering it; cancel pending jobs, ensure idle, and suspend/remove its HelmRelease in GitOps. Verify deletion of the runner registration/listener and remove the retired scale set from GitOps. With account-wide access, removing a scale set does not revoke the App’s repository permissions. Keep the App and Secret while other scale sets depend on them. Do not remove any existing production configuration. If the controller is later removed, first remove its scale sets; CRDs are cluster-scoped though controller RBAC is namespace-scoped.
