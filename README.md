# Chatto

GitOps-managed kubernetes cluster for with app kustomizations.

## Repository Structure

- `apps/` - Core application manifests
  - `kafka/` - Kafka cluster configuration
  - `kafka-operator/` - Kafka Operator via Strimzi
  - `clickhouse/` - ClickHouse deployment via HyperDX
- `cluster/` - The definition of the chatto cluster
  - `environments/` - Namespace managed environments (dev, prod)
  - `platform/` - Core platform components shared across environments
- `sources/` - External resource definitions (external Helm & Git repos)
- `ansible/` - Playbooks to rebuild the thor and slate hosts. Site-specific values live in a private repo; see [ansible/README.md](ansible/README.md).

## Getting Started

Cluster access goes through the Tailscale operator's identity-aware API server proxy. The operator's tailnet hostname is `k8s-operator`. kubectl uses your tailnet login; the proxy impersonates that login as the Kubernetes user. These scripts do not download a kubeconfig.

```bash
# Linux/macOS
curl -fsSL mulac.github.io/chatto/join.sh | sh

# Windows
iwr mulac.github.io/chatto/join.ps1 | iex
```

This automatically:
1. Installs Tailscale and brings it up (you must use the chatto tailnet)
2. Installs kubectl if it is not already present
3. Configures kubeconfig with `tailscale configure kubeconfig k8s-operator`
4. Checks access with `kubectl get nodes`

## Telepresence

The traffic manager is installed in the `ambassador` namespace, which is the Telepresence client default. Install client version 2.34.0 so it matches the chart, then connect:

```bash
telepresence connect
```

## Pocket ID (family sign-in)

Pocket ID (passkey-only OIDC) runs in namespace `auth` on thor at `https://id.tail1bf2c0.ts.net`.
`auth-test` is a small test: whoami behind oauth2-proxy at `https://whoami-test.tail1bf2c0.ts.net`.
Both ingresses use the tailnet tag `tag:k8s-funnel`, which must be in the tailnet policy.
Secrets are created out-of-band, never in Git (see the header of each manifest).
The Pocket ID ingress stays tailnet-only until the first admin passkey exists; then add `tailscale.com/funnel: "true"`.

## Deployment Model

All changes follow GitOps workflow:
1. Commit changes to this repo
2. Flux automatically reconciles cluster state
3. Monitor updates with `kubectl get kustomizations -A`

## Extending

To add applications:
1. Create manifests in `apps/[app-name]/`
2. Link to appropriate environment in `cluster/environments/[env]/`
3. Push changes to trigger Flux reconciliation