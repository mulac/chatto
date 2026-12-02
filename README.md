# Chatto

Chatto is the Flux GitOps repository for a K3s home lab. It defines cluster services, family apps, and local AI workloads.

## Cluster access

The setup scripts install missing tools, configure kubectl, and check cluster access. Sign in to the Chatto tailnet when prompted. Kubernetes RBAC determines what your account can do.

```bash
# Linux x86-64 or macOS
curl -fsSL https://mulac.github.io/chatto/join.sh | bash
```

```powershell
# Windows x64
(Invoke-WebRequest -UseBasicParsing -Uri 'https://mulac.github.io/chatto/join.ps1').Content | Invoke-Expression
```

The scripts are checked in as [join.sh](join.sh) and [join.ps1](join.ps1). For Telepresence, match the client to the version in the [Helm release](apps/telepresence/telepresence.yaml), then run `telepresence connect`.

## Services

The manifests describe where each service is reachable and how to sign in.

| Area | Services |
| --- | --- |
| Family apps | [Pocket ID](apps/pocket-id), [Health Log](apps/health), [Vaultwarden](apps/vaultwarden) |
| Local AI | [Open WebUI](apps/openwebui), [vLLM](apps/llm), [SearXNG](apps/searxng), [family assistant pilot](apps/family-agent) |
| Observability | [VictoriaMetrics](apps/monitoring), [Uptime Kuma](apps/uptime-kuma), [AutoKuma](apps/autokuma) |
| Operations | [Flux Web UI](apps/flux-web), [Backrest](apps/backrest) |

Open WebUI uses Pocket ID for sign-in and first-time account creation. The [VictoriaMetrics UI](apps/monitoring/scrapes/vmui.yaml) serves read-only metrics through VMAuth. VMSingle stays internal.

## Deploying changes

| Path | Purpose |
| --- | --- |
| [apps/](apps) | Application manifests and Helm releases |
| [cluster/platform/](cluster/platform) | Flux wiring for shared services |
| [cluster/environments/dev/](cluster/environments/dev) | Flux wiring for `dev` workloads |
| [sources/](sources) | External Helm and Git sources |

Add app manifests under `apps/<name>/`. Follow an existing Flux Kustomization under `cluster/platform/` for a shared service or `cluster/environments/dev/` for a `dev` workload. Register it in that directory’s `kustomization.yaml` and provision the required Secrets outside Git.

Flux reconciles changes after they merge to `main`. Check the rollout with `kubectl get kustomizations -A`.

## Validation

Run the same check as CI with Dagger.

```bash
dagger call -m ci check --source=.
```

See [CI setup](ci/README.md) and the [policy checks](policies/README.md) for prerequisites and how to acknowledge an intentional warning.
