# Chatto

GitOps-managed kubernetes cluster for with app kustomizations.

## Repository Structure

- `apps/` - Core application manifests
  - `kafka/` - Kafka cluster configuration
  - `kafka-operator/` - Kafka Operator via Strimzi
  - `clickhouse/` - ClickHouse deployment via HyperDX
  - `llm/` - Qwen3.8-Flash-Next (vLLM) on thor, tailnet-only, plus an in-cluster inference proxy on slate
  - `family-agent/` - OpenClaw family assistant on slate, in-cluster only, not paired
  - `openwebui/` - Open WebUI chat for the local LLM, Funnel, Pocket ID sign-in
  - `searxng/` - SearXNG web search for Open WebUI, in-cluster only
  - `k8s-mcp/` - read-only Kubernetes MCP tool server for Open WebUI admins, in-cluster only
  - `vaultwarden/` - Vaultwarden (Bitwarden-compatible), tailnet-only
  - `uptime-kuma/` - Uptime Kuma status dashboard, tailnet-only
  - `autokuma/` - AutoKuma, declarative Uptime Kuma monitors from this repo
  - `coredns-custom/` - CoreDNS stub so pods can resolve MagicDNS (`*.ts.net`)
  - `backrest/` - Backrest (restic web UI), tailnet-only
  - `monitoring/` - VictoriaMetrics and node-exporter on slate, in-cluster only
  - `flux-web/` - Flux Operator Web UI, Funnel, Pocket ID sign-in, read-only
- `cluster/` - The definition of the chatto cluster
  - `environments/` - Namespace managed environments (dev, prod)
  - `platform/` - Core platform components shared across environments
- `sources/` - External resource definitions (external Helm & Git repos)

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
The ingress uses the tailnet tag `tag:k8s-funnel`, which must be in the tailnet policy.
Secrets are created out-of-band, never in Git (see the header of each manifest).
The Pocket ID ingress was tailnet-only until the first admin passkey existed; it is now on Funnel.

## Karen 60 itinerary (private page)

`apps/karen60`: the Karen's 60th family itinerary, a static page on the tailnet only at `https://karen60.tail1bf2c0.ts.net` (Tailscale Ingress, no Funnel), pinned to flint.
oauth2-proxy signs people in with Pocket ID (client "Karen 60", group `family` only) and fronts nginx, which listens on loopback only.
The content is not in this public repo. It sits on a 128Mi local-path volume and is pushed with `apps/karen60/publish.sh <site-folder>` (one command, no restart).
Secret `karen60/karen60-oauth2-proxy` (client-id, client-secret, cookie-secret) is created out-of-band, never in Git. The Pocket ID callback is `https://karen60.tail1bf2c0.ts.net/oauth2/callback`.
Remove it after the trip by deleting `cluster/platform/karen60.yaml` and the `karen60` namespace.

## Flux Web UI

The Flux Operator Web UI runs in namespace `flux-system` at `https://flux.tail1bf2c0.ts.net` (Funnel, public; HTTPS 443 only).
Sign-in is Pocket ID only (client "Flux", group `homelab-admins`). The view is read-only: no Secrets, ConfigMaps, or reconcile/suspend/restart.
The Pocket ID callback remains `https://flux.tail1bf2c0.ts.net/oauth2/callback`.
Secret `flux-system/flux-web-client` (client-id, client-secret) is created out-of-band, never in Git.

## Local LLM (Qwen3.8-Flash-Next)

vLLM serves `nvidia/Qwen3.8-Flash-Next-NVFP4` in namespace `llm` on thor, pinned to the GPU.
The OpenAI-compatible API is tailnet-only at `https://llm.tail1bf2c0.ts.net` (no Funnel).
Authenticate with the bearer token in Secret `llm-api-key` (created out-of-band, never in Git).
The host power mode stays at nvpmodel 120W; this app does not change it.
An inference proxy (`apps/llm/inference-proxy.yaml`) runs on slate in the same namespace. It is the only in-cluster path added for the family assistant: one streaming `POST /v1/chat/completions` for `qwen3.8-flash-next`, one request at a time. Secret `llm/family-agent-proxy-key` (key `api-key`) is the bot's credential and is created out-of-band. It must differ from `llm-api-key`. The proxy reads `llm-api-key` only to call vLLM.
Context is capped at 32K tokens. The KV pool is fixed at 6Gi by `--kv-cache-memory-bytes` (`--gpu-memory-utilization 0.75` is ignored while that flag is set). 6Gi is about 2.5 concurrent 32K sequences; 5Gi is the fallback minimum for two. Pod request 90Gi, limit 102Gi, so Kafka and ClickHouse keep at least 20Gi on the node. The service is text-only for now (`--language-model-only`).

Chat with it at `https://chat.tail1bf2c0.ts.net` (Open WebUI, `apps/openwebui`, Funnel, public; HTTPS 443 only). Sign-in is Pocket ID only (client "Open WebUI"; Pocket ID groups `chat` and `homelab-admins` may sign in, and `homelab-admins` are Open WebUI admins): the password form and sign-up are off, and API keys are disabled. The vLLM ingress stays tailnet-only. The Pocket ID callback remains `https://chat.tail1bf2c0.ts.net/oauth/oidc/callback`.
`ENABLE_OAUTH_TOKEN_EXCHANGE` is on for Conduit browser sign-in via token exchange. `OAUTH_TOKEN_EXCHANGE_TRUSTED_CLIENT_IDS` is intentionally unset: Pocket ID (v2.19.3, issue #1808) only lets a client introspect its own tokens and answers cross-client introspection with `{"active":false}`, so Open WebUI cannot verify the issuing client. Exchange still needs a live Pocket ID token and an existing Open WebUI user (role groups `homelab-admins`/`chat`). Accepted risk approved by Calum 1 Dec 2026.
Secrets `openwebui/openwebui-oidc` (client-id, client-secret, webui-secret-key) and `openwebui/openwebui-llm` (api-key, a copy of `llm-api-key`) are created out-of-band, never in Git.
Long chats are auto-summarised (`ENABLE_CONTEXT_COMPACTION`, threshold and cap 20000, retention 40%) before they hit vLLM's 32768-token window (PR #41). 20000 is ~61%, leaving room for the reply, tool results and the summary call.

Web search: Open WebUI uses SearXNG (`apps/searxng`, `http://searxng.searxng.svc.cluster.local:8080`, no Ingress or Funnel, only the Open WebUI pod can reach it). Results go into the prompt as snippets (no page loading, no embedding model). New chats start with the web-search toggle on via `DEFAULT_MODEL_METADATA` (`defaultFeatureIds` includes `web_search`); a user can still turn it off for that chat. `OFFLINE_MODE` does not block it. SearXNG's `secret_key` is generated at every container start and never stored; see the header of `apps/searxng/searxng.yaml`.

Kubernetes tool: `apps/k8s-mcp` runs containers/kubernetes-mcp-server read-only with its own ServiceAccount (get/list/watch on a fixed list of kinds; no Secrets or ConfigMaps; pod logs only in allow-listed namespaces) and is declared as an Open WebUI tool server in `TOOL_SERVER_CONNECTIONS`. The connection has no `access_grants`, which makes it admin-only; the friends in group `chat` can neither list nor call it. Never add grants to it. After any change to the connection, run `kubectl -n openwebui exec -i deploy/openwebui -- python3 - < apps/openwebui/verify-tools-access.py`; it must print `RESULT: non-admins cannot list or open the Kubernetes tool`. Results are capped (`max_result_bytes` in `apps/k8s-mcp/config.toml`, `TOOL_OUTPUT_MAX_CHARS` 12000 in Open WebUI) and four tool descriptions steer the model to filtered calls, so one status check stays well inside vLLM's 32768-token window.
Settings come from the manifest env on every start (`ENABLE_PERSISTENT_CONFIG=false`). A nightly CronJob snapshots `webui.db` into `backups/` on the same volume (newest 14).

## Family assistant (pilot, not paired)

OpenClaw runs one gateway in namespace `family-agent` on slate (`apps/family-agent`). The listener is loopback inside the pod. There is no Service, Ingress, or Funnel. WhatsApp is not paired and no phone number is configured. The pinned `@openclaw/whatsapp@2026.12.1` plugin is not installed, and `plugins.allow` is empty, so the process does not open a WhatsApp session.

The model is declared as `openai-completions` to `http://inference-proxy.llm.svc.cluster.local:8080/v1`, model id `qwen3.8-flash-next`. Shell, browser, scheduled tasks, DMs, generic outbound messaging, arbitrary tools, model fallback, cross-agent sessions, and cloud model credentials are off. `OPENCLAW_CONFIG_READONLY` is not set yet.

Secrets are created out-of-band, never in Git:

- `family-agent/openclaw-gateway` (key `token`), gateway auth token
- `family-agent/family-agent-proxy-key` (key `api-key`), the bot's proxy credential
- `llm/family-agent-proxy-key` (key `api-key`), the same proxy credential, read by the proxy
- `llm/llm-api-key` (key `api-key`), existing vLLM bearer, read by the proxy, not mounted into the bot

The 5Gi local-path PVC is for pairing and session state. It is not in the backup allowlist. Re-pairing is the recovery path if slate is lost. Flux Kustomization `family-agent` has `prune: false` and depends on `tailscale-operator` and `llm`.

## Vaultwarden

Vaultwarden runs in namespace `vaultwarden` on thor at `https://vault.tail1bf2c0.ts.net` (tailnet-only, no Funnel).
Sign-in is Pocket ID (client "Vaultwarden", group `family`, PKCE) with email/password still available as a fallback.
A Vaultwarden master password is still required after SSO. Existing accounts link on first SSO login if the email matches.
Secret `vaultwarden/vaultwarden-oidc` (keys client-id, client-secret) is created out-of-band, never in Git.
Self-signup is off (`SIGNUPS_ALLOWED` and `SSO_SIGNUPS_ALLOWED` are false). Existing accounts keep working; a new person needs an organisation invite.
The `/admin` panel is disabled (no `ADMIN_TOKEN`). No SMTP. No passwords or tokens belong in this repo.

## Uptime Kuma

Uptime Kuma runs in namespace `uptime` on thor at `https://status.tail1bf2c0.ts.net` (tailnet-only, no Funnel).
The first visit is the admin setup page; create the admin account there. No password or API token belongs in this repo.

Monitors are declared in `apps/autokuma/monitors/` and applied by AutoKuma (same namespace, no ingress).
Secret `uptime/autokuma` (keys `username`, `password`) is created out-of-band by `/usr/local/sbin/lab-autokuma-apply`, never in Git.
HTTP checks use the tailnet HTTPS URLs and need the `coredns-custom` stub (`ts.net` → `100.100.100.100`). Host checks use LAN IPs (TCP).
AutoKuma does not adopt monitors already created in the UI; delete any hand-added duplicates before the Secret exists so AutoKuma can start cleanly.

## Backrest

Backrest runs in namespace `backrest` on thor at `https://backups.tail1bf2c0.ts.net` (tailnet-only, no Funnel).
It is a web UI for the existing restic repos on slate and R2. It does not schedule backups, forget or prune; `lab-backup` on thor owns those.
The first visit opens Backrest's own setup dialog (Backrest has no OIDC yet, and this cluster has no oauth2-proxy). Create a user there and leave authentication enabled. Do not put a password in this repo.
Restores must go to `/restore` on Backrest's own volume. Live app paths are not mounted.
Secret `backrest/backrest` is created out-of-band, never in Git.

## Monitoring

VictoriaMetrics (`victoria-metrics-k8s-stack` 0.99.1) runs in namespace `monitoring` on slate.
Grafana is not installed. VMAuth is off. VMSingle must not be exposed: its admin API is unauthenticated, so there is no Ingress and no Funnel in front of it.
node-exporter runs on every node and is reachable only through kube-rbac-proxy (HTTPS, in-cluster bearer token).
powerlog on the nodes writes the textfile collector directory `/var/lib/node_exporter/textfile`, which node-exporter reads read-only.

## Deployment Model

All changes follow GitOps workflow:
1. Commit changes to this repo
2. Flux automatically reconciles cluster state
3. Monitor updates with `kubectl get kustomizations -A`


## Validation

Flux manifests are validated in CI with a Dagger module (`ci/`). The GitHub workflow is a thin call to the same command you can run locally:

```bash
dagger call -m ci check --source=.
```

See [`ci/README.md`](ci/README.md). Gotchas such as `imagePullPolicy: Never`, hostname or arch pins, local-path / RWO volumes, Tailscale Funnel, and missing `resources.limits` are reported as warnings. Acknowledge an intentional one with `lab.mulac/accepted: <reason>` on the object.

## Extending

To add applications:
1. Create manifests in `apps/[app-name]/`
2. Link to appropriate environment in `cluster/environments/[env]/`
3. Push changes to trigger Flux reconciliation

## Related repositories

Host provisioning (Ansible for thor, slate, and flint) lives in the private repo [mulac/homelab](https://github.com/mulac/homelab).
