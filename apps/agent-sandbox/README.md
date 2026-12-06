# Agent platform step 3 — Jobs runner for shared-machine code

`apps/agent-sandbox/` is the Jobs half of the sandbox runner
(design section 6, 10 step 3). When an agent causes code to run
anywhere else, it runs as an ephemeral Kubernetes Job in the
dedicated `agent-sandbox` namespace. Plain Jobs + NetworkPolicy —
the primitives already exist; no new sandbox framework.

## What is here

- `agent-sandbox.yaml` (Flux-managed): the `agent-sandbox`
  namespace, a ResourceQuota, a LimitRange, the `agent-job`
  ServiceAccount (no RBAC at all, token not mounted), the
  namespace-wide `agent-sandbox-default-deny` NetworkPolicy
  (ingress deny-all; egress DNS + the PyPI-only registry proxy
  :8080 — deliberately no egress to the model endpoint, the
  cluster-read broker, or any tool service), and the
  `agent-job-images` ConfigMap: the image allowlist.
- `job-template.yaml` (template, NOT Flux-managed): the Job shape
  — backoffLimit 0, activeDeadlineSeconds 600, ttl 3600,
  restartPolicy Never, non-root, read-only root filesystem,
  CPU/memory limits.
- `run-agent-job.sh` (operator script, NOT Flux-managed): the
  operator path. It refuses any image not on the live allowlist,
  renders the template, waits, prints the job logs (stdout/stderr
  — all the agent ever sees back), and deletes the Job.

## Results over the bus (M5)

Agents do not run `run-agent-job.sh`. They publish a signed `job.<agent>.req`
and read the signed `job.<agent>.result`; `apps/job-runner` creates the Job
and returns the output. See `apps/job-runner/README.md`. The script stays as
the operator path.

## Running a job

From a machine with kubectl access (e.g. thor), from this directory:

```sh
sh run-agent-job.sh --image python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 \
  --name demo-hello --timeout 120 \
  --command 'python3 -c "print(\"hello from the sandbox\")"'
```
(The file is not executable in Git -- the snapshot push does not
carry file modes -- so run it with `sh`.)

The agent-side flow (step 6) calls this script, or its equivalent,
and returns only the logs to the agent.

## What was verified live before this PR (throwaway, 4 Dec 2026)

- A throwaway Job from the template ran a trivial command and
  returned its stdout; the Job was deleted afterwards.
- A Job with `sleep 30` and a 10s deadline was killed at the
  deadline (DeadlineExceeded) — the timeout works.
- A disallowed image was refused by `run-agent-job.sh` before
  anything was created; an allowlisted image ran.
- A job pod could NOT reach the Kubernetes API or the llm
  endpoint (no egress to them). The exact matrix is in the PR body.

## Rework verification (4 Dec 2026, after the review changes)

Pre-merge apply of the reworked branch, `run-agent-job.sh` from the
branch:

- A trivial command ran and returned stdout (rc=0).
- `pip install six` worked through the registry proxy (six 1.17.0).
- Direct public HTTPS failed inside a job (URLError, job rc=1).
- A job could NOT reach the cluster-read broker, k8s-mcp, or the
  llm endpoint (all three TCP connects denied).

## Known limits (not hidden)

- The allowlist is enforced by the wrapper script, not by
  admission control: there is no webhook, so direct `kubectl`
  use bypasses it. The sandbox contains agent code; it does not
  defend against a human with kubectl access, who can already
  create pods anywhere in the cluster. A validating webhook is a
  later hardening step if that threat model ever matters.
- The 443 registry egress is gone: jobs reach the public internet
  only through the PyPI-only registry proxy (`apps/registry-proxy`),
  and pip is pointed at it in the job template. Anything not on
  PyPI belongs in a prebuilt allowlisted image instead — jobs have
  no other network. The proxy's own broad 443 egress is confined to
  that one purpose-built pod, and its nginx config is the allowlist.
- Jobs hold no credentials and cannot reach any tool service. If
  a job needs a tool result, the agent fetches it and passes the
  data in — the job never gets the credential.
