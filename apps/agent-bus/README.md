# agent-bus: dedicated NATS for the agent platform (B4 / milestone M4)

This is design doc v2, section 6 (mulac/homelab#6). It is a separate server from `dev/nats`, which stays with Evan's ARQ: that server has no auth, and turning auth on would break ARQ.

| File | What it is |
|---|---|
| `agent-bus.yaml` | Namespace (restricted PSS), default-deny NetworkPolicy, client ingress (from `family-agent`, `agents` and `agent-sandbox` on 4222), and the `bus-init` CronJob |
| `helmrelease.yaml` | **Generated.** NATS chart 2.15.3: one replica on flint/slate, JetStream on a 5 GiB local-path PVC, non-root, nkey users with subject permissions |
| `bus-config.json` | **Generated.** Streams, KV buckets and durable consumers (section 6.3) |
| `nkeys.json` | Public NATS user nkeys. **Public keys only.** |
| `render-auth.py` | Renders both generated files from `nkeys.json` and `../agents/agents-registry.json` |
| `bus-init.py`, `busclient.py` | Stdlib client with nkey auth. Creates missing streams and consumers, and never deletes or rewrites existing ones |
| `test-agent-bus.py` | Renderer tests, plus a live permission test against a local `nats-server` when one is available |

## Fail-closed behaviour

- The account always contains a **deny-all sentinel user**. Its public key is derived from a fixed string, so nobody holds the private key. Without it, NATS would accept anonymous clients while `nkeys.json` is empty. Anonymous and unknown clients are refused.
- A user exists only once `nkeys.json` has its public nkey. Users with no key are not rendered.
- Permissions are server-enforced:
  - Only `gateway` and `admin` may publish to `agent.*.inbox`.
  - `agent-<id>` may publish only to `agent.<id>.out`, `job.<id>.>`, `audit.agent.<id>` and the `tool.<name>.req` subjects for its granted tools.
  - It may pull only from its own durable consumer (`AGENT_INBOX.agent-<id>`) and subscribe only to `_INBOX.agent-<id>.>`.
- Without the admin key, `bus-init` logs `skipped` and exits 0.

## Users

| User | Publish | Subscribe |
|---|---|---|
| `gateway` | `in.>`, `agent.*.inbox`, `audit.gateway`, pull/ack on `AGENT_OUT.gateway` | `agent.*.out`, `_INBOX.gateway.>` |
| `agent-<id>` (supervisor and each task agent in the registry) | as above | `_INBOX.agent-<id>.>` |
| `scheduler` | `sched.>`, `audit.scheduler` | `_INBOX.scheduler.>` |
| `audit-archiver` | pull/ack on `AUDIT.archiver` | `audit.>`, `_INBOX.audit-archiver.>` |
| `admin` | `>` | `>` |

## Keys: Calum runs these (Faber never sees a private key)

Each private key goes from `openssl` straight into a Secret through a pipe. Only the public nkey comes back out. Run from a machine with `kubectl` and this repo checked out. The commands for the admin user (needed first, so `bus-init` can create the streams):

```
openssl genpkey -algorithm ed25519 | kubectl -n agent-bus create secret generic agent-bus-nkey-admin --from-file=private.pem=/dev/stdin
kubectl -n agent-bus get secret agent-bus-nkey-admin -o jsonpath='{.data.private\.pem}' | base64 -d | openssl pkey -pubout | python3 apps/agent-bus/render-auth.py nkey-from-pem
```

For other users, use the same pattern with `agent-bus-nkey-<user>`, in the namespace where that client runs:
- `family-agent` for `gateway`;
- `agents` for `agent-<id>`;
- `agent-bus` for `admin`.

The second command prints a `U...` public nkey. Put it in `nkeys.json` under `users` (for example `"admin": "U..."`), run `python3 apps/agent-bus/render-auth.py`, and commit both generated files in a PR. Once Flux has reconciled, run `kubectl -n agent-bus create job --from=cronjob/bus-init bus-init-now` to create the streams immediately instead of waiting for the hourly run.

**Rotation:** create a new Secret, replace the nkey in `nkeys.json`, then re-render and merge. The old key stops working on the config reload (the chart's reloader applies it without a restart).

## Not wired yet

No client connects today:
- The `agents` namespace egress policy does not include agent-bus yet.
- The gateway and `task-agent.py` still use `dev/nats`.

Both move to agent-bus with the M4 consumer work. After that, `agent-events` on `dev/nats` is retired (it has no consumers).

## Verified before merge (5 Dec 2026)

- **Local:** `NATS_SERVER=<nats-server 2.15.3> python3 apps/agent-bus/test-agent-bus.py` gave 13 OK. Covered:
  - anonymous and unknown keys refused;
  - bus-init creates 11 streams and KV buckets and 4 consumers, and is idempotent;
  - gateway → agent inbox → agent pull round trip;
  - the agent is denied publishing to any inbox, another agent's out, `in.>`, `sched.>`, `audit.gateway` and `$JS.API.STREAM.DELETE`;
  - the agent is denied pulling another agent's consumer, subscribing to `agent.>`, and using another agent's inbox prefix.
- **Cluster (throwaway namespace `agent-bus-test`, deleted afterwards):**
  - the rendered chart ran 2/2 Ready on flint under restricted Pod Security;
  - `bus-init` with no admin key logged `skipped` and completed;
  - the server advertises `auth_required: true`.
