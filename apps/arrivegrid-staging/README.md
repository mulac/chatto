# ArriveGrid staging on Flint

Flux reconciles this directory from main. The single StatefulSet replica keeps
the name `inbox-0` across restarts. It needs Flint's gVisor label, runsc and
a writable local-path claim. There is no Service, host mount or dataset mount.
NetworkPolicy requests isolation in both directions. Confirm enforcement on
the cluster. The 4 GiB storage request is **not a filesystem quota**.

Access requires the private Tailscale Kubernetes proxy to supply group `tag:codex`.
Every caller in that group can run arbitrary commands as UID 10001 in this
one container and read, change or remove anything in the staging volume.
Keep unrelated data and credentials out. Never reuse the pod name for another
workload. GET and POST exec transports use get and create respectively.
No change to Flint's SSH, tags or existing admin bindings is required.

## Test on a disposable Kubernetes API

From the repository root, use a fresh test context with RBAC enabled and
impersonation permission. Never run this setup against the lab.

```sh
kubectl kustomize . | grep arrivegrid-staging
kubectl apply -k apps/gvisor
kubectl apply -k apps/arrivegrid-staging
bash apps/arrivegrid-staging/test-access.sh
```

## After review and reconciliation

Use the private proxy as the tagged caller, without impersonation. Confirm
the identity and repeat the named get and exec checks for inbox-0 (yes) and
inbox-1 (no). Stop on any mismatch. With that context, check the actual pod
and streaming path before sending data.

```sh
kubectl -n arrivegrid-staging get pod inbox-0 -o wide
kubectl -n arrivegrid-staging exec inbox-0 -- sh -ec 'id; test -w /staging; df -k /staging'
printf 'probe' | kubectl -n arrivegrid-staging exec -i inbox-0 -- sha256sum
printf 'probe' | sha256sum
```

Require a Ready pod on flint, a non-root UID, matching probe hashes and
sufficient free space. Use a fresh directory from `mktemp -d /staging/uk.XXXXXXXX`.
Stream each of the four ZIPs separately with stdin and shell noclobber.
Compare byte counts and SHA-256 inside the pod against the source files.
Leave partial attempts separate. Do not unpack or activate the archives.

## Revoke and roll back

Remove access.yaml from the app's Kustomize resources and set replicas to
zero in Git. Reconcile and verify the binding is gone, the pod has terminated
(closing existing exec sessions), and the tagged caller is denied. Then
remove the platform entry and app in a follow-up revert. Verify the Flux
Kustomization is deleted. Flux prune protection on the namespace and PVC
preserves the archives. Deleting either manually can destroy the files.
