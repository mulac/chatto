#!/usr/bin/env python3
"""Sandbox job runner (design doc v2 sections 6.2 and 7; milestone M5).

Pulls signed `job.<agent>.req` envelopes from the agent-bus (durable
consumer `job-runner` on JOBS_REQ), decides, runs the code as a Job in
the `agent-sandbox` namespace, and publishes the outcome to
`job.<agent>.result`, signed with its own key. Agents never read Job
logs and never get Kubernetes access: this service is the only holder of
the (namespace-scoped) RBAC.

A request is run only when ALL of these hold; otherwise a `denied`
result is published and nothing is created:
  1. the envelope's `agent_sig` verifies against `agent:<agent>` in
     keys.json, `from` names that agent, and the agent is the one the
     subject names (the bus only lets an agent publish on its own
     `job.<agent>.req`);
  2. the agent is a registered TASK agent whose tools include
     `exec.sandboxed` (agents-registry.json);
  3. the user token verifies (gateway signature, lifetime, audience =
     the agent or its supervisor) and its `sub` equals `requested_by`
     and the agent's owner;
  4. an `untrusted` envelope (or one with no label) carries a token with
     a fresh `confirm` claim bound to exactly this agent, image, command
     and timeout, and its jti has not been used before (trust.py; KV
     idtoken-jti). Code execution is a write-class action. The jti is
     consumed only after every other check passes; a request redelivered
     after a runner crash is then refused (the user confirms again);
  5. image is on the LIVE allowlist (ConfigMap agent-job-images), the
     command is non-empty text <= 4096 bytes, timeout is 1..600 s, and
     job_id is `[a-z0-9-]{1,31}`.
The Job is the same shape as apps/agent-sandbox/job-template.yaml
(non-root, read-only root fs, no token, no RBAC, default-deny network,
flint/slate only), built in code and checked against it by a test.

Idempotent: a redelivered request adopts the Job it already created
(matched by the request id annotation) instead of starting a second one.
The result carries at most 64 KiB of output (stdout + stderr) and says
when it was truncated. Audit lines (stdout and `audit.job-runner`) hold
ids, image name, status and sizes only, never the command or output.

Env: NATS_URL, KEY_PATH (bus nkey), SIGN_KEY_PATH, SIGN_KID,
KEYS_JSON, REGISTRY_JSON, SANDBOX_NS (agent-sandbox), MAX_OUTPUT.
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

import busclient
import idtoken
import jobproto
import trust

NATS_URL = os.environ.get("NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
KEY_PATH = os.environ.get("KEY_PATH", "/bus-key/private.pem")
SIGN_KEY_PATH = os.environ.get("SIGN_KEY_PATH", "/sign-key/private.pem")
SIGN_KID = os.environ.get("SIGN_KID", "job-runner-1")
KEYS_JSON = os.environ.get("KEYS_JSON", "/config/keys.json")
REGISTRY_JSON = os.environ.get("REGISTRY_JSON", "/config/registry.json")
SANDBOX_NS = os.environ.get("SANDBOX_NS", "agent-sandbox")
MAX_OUTPUT = int(os.environ.get("MAX_OUTPUT", str(64 * 1024)))
PULL_S = 5
PROGRESS_EVERY_S = 30
GRACE_S = 30  # past the Job deadline before the runner gives up waiting
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
PIP_PROXY = "pypi-proxy.registry-proxy.svc.cluster.local"


def log(event, **fields):
    print(json.dumps({"ts": int(time.time()), "event": event, **fields}), flush=True)


# ----------------------------------------------------------- Kubernetes

class KubeError(Exception):
    def __init__(self, status, message=""):
        super().__init__(f"kube {status}: {message}")
        self.status = status


class Kube:
    """The few API calls the runner needs, in-cluster, stdlib only. The
    ServiceAccount's Role allows exactly these in `agent-sandbox`."""

    def __init__(self, namespace=SANDBOX_NS):
        self.ns = namespace
        self.base = "https://kubernetes.default.svc"
        with open(f"{SA_DIR}/token", encoding="utf-8") as fh:
            self.token = fh.read().strip()
        self.ctx = ssl.create_default_context(cafile=f"{SA_DIR}/ca.crt")

    def _call(self, method, path, body=None, raw=False):
        req = urllib.request.Request(
            self.base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20, context=self.ctx) as resp:
                data = resp.read()
        except urllib.error.HTTPError as exc:
            raise KubeError(exc.code, exc.read()[:200].decode(errors="replace"))
        except OSError as exc:
            raise KubeError(0, str(exc)[:200])
        return data if raw else json.loads(data or b"{}")

    def allowlist(self):
        cm = self._call("GET", f"/api/v1/namespaces/{self.ns}/configmaps/agent-job-images")
        lines = (cm.get("data", {}).get("allowlist.txt") or "").splitlines()
        return {ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")}

    def create_job(self, body):
        return self._call("POST", f"/apis/batch/v1/namespaces/{self.ns}/jobs", body)

    def get_job(self, name):
        return self._call("GET", f"/apis/batch/v1/namespaces/{self.ns}/jobs/{name}")

    def delete_job(self, name):
        try:
            self._call("DELETE",
                       f"/apis/batch/v1/namespaces/{self.ns}/jobs/{name}"
                       "?propagationPolicy=Background")
        except KubeError as exc:
            if exc.status != 404:
                raise

    def job_pod(self, name):
        pods = self._call("GET", f"/api/v1/namespaces/{self.ns}/pods"
                                 f"?labelSelector=job-name%3D{name}")
        items = pods.get("items") or []
        return items[0] if items else None

    def pod_log(self, pod, limit):
        return self._call("GET", f"/api/v1/namespaces/{self.ns}/pods/{pod}/log"
                                 f"?limitBytes={limit}", raw=True)


# ------------------------------------------------------------ job shape

def job_name(agent, job_id):
    import hashlib
    return f"aj-{hashlib.sha1(f'{agent}/{job_id}'.encode()).hexdigest()[:10]}-{job_id[:30]}"


def job_manifest(name, agent, job_id, req_id, image, command, timeout, ns=SANDBOX_NS):
    """Same shape as apps/agent-sandbox/job-template.yaml."""
    ctx = {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000,
           "seccompProfile": {"type": "RuntimeDefault"}}
    return {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": ns,
                     "labels": {"app": "agent-job", "lab.mulac/job-runner": "true"},
                     "annotations": {"lab.mulac/req-id": req_id,
                                     "lab.mulac/agent": agent,
                                     "lab.mulac/job-id": job_id}},
        "spec": {
            "backoffLimit": 0, "activeDeadlineSeconds": timeout,
            "ttlSecondsAfterFinished": 3600,
            "template": {
                "metadata": {"labels": {"app": "agent-job"}},
                "spec": {
                    "restartPolicy": "Never", "automountServiceAccountToken": False,
                    # gVisor (M7): the job's syscalls hit the runsc sandbox
                    # kernel, not the host kernel.
                    "runtimeClassName": "gvisor",
                    "enableServiceLinks": False, "serviceAccountName": "agent-job",
                    "affinity": {"nodeAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": "kubernetes.io/hostname", "operator": "In",
                                 "values": ["flint", "slate"]},
                                {"key": "kubernetes.io/arch", "operator": "In",
                                 "values": ["amd64"]}]}]}}},
                    "securityContext": dict(ctx, fsGroup=1000),
                    "containers": [{
                        "name": "job", "image": image, "imagePullPolicy": "IfNotPresent",
                        "command": ["sh", "-c", command],
                        "env": [
                            {"name": "HOME", "value": "/tmp"},
                            {"name": "TMPDIR", "value": "/tmp"},
                            {"name": "PIP_INDEX_URL",
                             "value": f"http://{PIP_PROXY}:8080/simple/"},
                            {"name": "PIP_TRUSTED_HOST", "value": PIP_PROXY}],
                        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                        "securityContext": dict(ctx, allowPrivilegeEscalation=False,
                                                readOnlyRootFilesystem=True,
                                                capabilities={"drop": ["ALL"]}),
                        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"},
                                      "limits": {"cpu": "1", "memory": "512Mi"}}}],
                    "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}]}}}}


# ------------------------------------------------------------- decision

class Denied(Exception):
    pass


def decide(subject, env, registry, grants, allowlist, now=None, jti_store=None):
    """Return (agent, claims, payload) or raise Denied(reason).
    `registry` is keys.json (public keys), `grants` agents-registry.json."""
    parts = subject.split(".")
    if len(parts) != 3 or parts[0] != "job" or parts[2] != "req":
        raise Denied("unexpected subject")
    agent = parts[1]
    if not idtoken.AGENT_ID_RE.match(agent):
        raise Denied("bad agent id in subject")
    if not isinstance(env, dict):
        raise Denied("request is not an object")
    try:
        idtoken.verify_envelope(env, registry, f"agent:{agent}")
    except idtoken.IdentityError as exc:
        raise Denied(f"request not signed by agent:{agent}: {exc}")
    if env.get("from") != f"agent:{agent}" or env.get("type") != "job.req":
        raise Denied("envelope from/type do not match the subject")
    entry = (grants.get("task_agents") or {}).get(agent)
    if entry is None:
        raise Denied("not a registered task agent")
    if "exec.sandboxed" not in (entry.get("tools") or []):
        raise Denied("agent has no exec.sandboxed grant")
    supervisor = entry.get("supervisor") or grants["supervisor"]["name"]
    try:
        claims = idtoken.verify_user_token(env.get("user_token"), registry,
                                           [agent, supervisor], now=now)
    except idtoken.IdentityError as exc:
        raise Denied(f"user_token rejected: {exc}")
    if env.get("requested_by") != claims["sub"]:
        raise Denied("requested_by disagrees with the token")
    if entry.get("serves") == "household":
        # M6: any router-vouched user whose tier allows sandbox code.
        tier = claims.get("tier")
        if "exec.sandboxed" not in ((entry.get("tier_tools") or {}).get(tier) or []):
            raise Denied("user's tier may not run sandbox code")
    elif claims["sub"] != entry.get("owner"):
        raise Denied("user is not the agent's owner")
    payload = env.get("payload")
    if not isinstance(payload, dict):
        raise Denied("no payload")
    job_id, image = payload.get("job_id"), payload.get("image")
    command, timeout = payload.get("command"), payload.get("timeout")
    if not isinstance(job_id, str) or not jobproto.JOB_ID_RE.match(job_id):
        raise Denied("bad job_id")
    if not isinstance(image, str) or image not in allowlist:
        raise Denied("image is not on the allowlist")
    if (not isinstance(command, str) or not command.strip() or "\0" in command
            or len(command.encode()) > jobproto.MAX_COMMAND):
        raise Denied("bad command")
    if (not isinstance(timeout, int) or isinstance(timeout, bool)
            or not 1 <= timeout <= jobproto.MAX_TIMEOUT_S):
        raise Denied("timeout out of range")
    if not isinstance(env.get("id"), str) or not env["id"]:
        raise Denied("missing request id")
    try:
        trust.authorize("exec.sandboxed", trust.label(env), claims, agent,
                        jobproto.job_args(payload), jti_store, now=now)
    except trust.TrustError as exc:
        raise Denied(str(exc))
    return agent, claims, payload


# ------------------------------------------------------------ execution

def run_job(kube, agent, req_id, payload, progress=lambda: None, sleep=time.sleep,
            clock=time.time):
    """Create (or adopt) the Job, wait, collect output, delete the Job.
    Returns dict(status, exit_code, output, truncated, duration_s, error?)."""
    job_id, timeout = payload["job_id"], payload["timeout"]
    name = job_name(agent, job_id)
    started = clock()
    try:
        kube.create_job(job_manifest(name, agent, job_id, req_id, payload["image"],
                                     payload["command"], timeout))
    except KubeError as exc:
        if exc.status != 409:
            return {"status": "error", "exit_code": None, "output": "",
                    "truncated": False, "duration_s": 0,
                    "error": f"could not create the job ({exc.status})"}
        existing = kube.get_job(name)
        ann = (existing.get("metadata") or {}).get("annotations") or {}
        if ann.get("lab.mulac/req-id") != req_id:
            return {"status": "error", "exit_code": None, "output": "",
                    "truncated": False, "duration_s": 0,
                    "error": "a different job already uses this job_id"}
        log("adopted", job=name)
    last_progress = clock()
    state = None
    while clock() - started < timeout + GRACE_S:
        job = kube.get_job(name)
        status = job.get("status") or {}
        if status.get("succeeded"):
            state = "complete"
            break
        if status.get("failed") or any(
                c.get("type") == "Failed" and c.get("status") == "True"
                for c in status.get("conditions") or []):
            reasons = [c.get("reason") for c in status.get("conditions") or []]
            state = "timeout" if "DeadlineExceeded" in reasons else "failed"
            break
        if clock() - last_progress >= PROGRESS_EVERY_S:
            progress()
            last_progress = clock()
        sleep(2)
    if state is None:
        state = "timeout"
    pod = kube.job_pod(name)
    output, exit_code, truncated = "", None, False
    if pod:
        try:
            raw = kube.pod_log(pod["metadata"]["name"], MAX_OUTPUT + 1)
            truncated = len(raw) > MAX_OUTPUT
            output = raw[:MAX_OUTPUT].decode("utf-8", errors="replace")
        except KubeError:
            output = ""
        for cs in (pod.get("status") or {}).get("containerStatuses") or []:
            term = (cs.get("state") or {}).get("terminated")
            if term is not None:
                exit_code = term.get("exitCode")
    kube.delete_job(name)
    duration = int(clock() - started)
    if state == "complete":
        status_word = "ok"
    elif state == "timeout":
        status_word = "timeout"
    else:
        status_word = "failed"
    return {"status": status_word, "exit_code": exit_code, "output": output,
            "truncated": truncated, "duration_s": duration}


# ----------------------------------------------------------------- main

def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def handle(bus, kube, subject, raw, registry, grants, sign, ack):
    """Process one request message end to end. Publishes the signed result
    (waiting for the JetStream PubAck), the audit line, then acks."""
    agent = subject.split(".")[1] if subject.count(".") == 2 else ""
    if not idtoken.AGENT_ID_RE.match(agent):
        log("bad_subject")  # cannot be answered; do not redeliver forever
        if ack:
            bus.publish(ack)
        return
    req_id, job_id, requested_by = "", "", None
    try:
        env = json.loads(raw.decode())
    except (ValueError, UnicodeDecodeError):
        env = None
    if isinstance(env, dict):
        req_id = str(env.get("id") or "")[:100]
        pl = env.get("payload") if isinstance(env.get("payload"), dict) else {}
        job_id = str(pl.get("job_id") or "")[:31]
    try:
        agent, claims, payload = decide(subject, env, registry, grants, kube.allowlist(),
                                        jti_store=trust.KvJtiStore(bus))
        requested_by = claims["sub"]
        outcome = run_job(kube, agent, env["id"], payload,
                          progress=lambda: bus.publish(ack, b"+WPI") if ack else None)
        result = jobproto.build_result(*sign, agent, requested_by, env["id"],
                                       payload["job_id"], **outcome)
        image = payload["image"]
    except Denied as exc:
        outcome = {"status": "denied", "error": str(exc)[:200], "output": "", "exit_code": None}
        result = jobproto.build_result(*sign, agent, requested_by, req_id, job_id, **outcome)
        image = None
    except KubeError as exc:
        outcome = {"status": "error", "error": f"kubernetes unavailable ({exc.status})",
                   "output": "", "exit_code": None}
        result = jobproto.build_result(*sign, agent, requested_by, req_id, job_id, **outcome)
        image = None
    pub = json.loads(bus.request(f"job.{agent}.result", json.dumps(result), timeout=10) or b"{}")
    if pub.get("error") or pub.get("stream") != "JOBS_RESULT":
        raise busclient.NatsError(f"result not stored: {pub}")
    bus.publish("audit.job-runner", {
        "event": "job", "agent": agent, "job_id": job_id, "req_id": req_id,
        "status": outcome["status"], "image": image, "exit_code": outcome.get("exit_code"),
        "output_bytes": len(outcome.get("output", "").encode()),
        "reason": outcome.get("error")})
    if ack:
        bus.publish(ack)
    log("job_done", agent=agent, job_id=job_id, status=outcome["status"],
        exit_code=outcome.get("exit_code"))


def main():
    with open(KEY_PATH, "rb") as fh:
        bus_key = fh.read()
    with open(SIGN_KEY_PATH, "rb") as fh:
        seed = idtoken.ed25519.seed_from_pem(fh.read())
    registry = idtoken.load_registry(KEYS_JSON)
    if registry.get("job-runner", {}).get(SIGN_KID) != idtoken.ed25519.public_key(seed):
        log("fatal", error="signing key does not match keys.json job-runner kid")
        return 2
    grants = load_json(REGISTRY_JSON)
    kube = Kube()
    sign = (seed, SIGN_KID)
    prefix, inbox = "_INBOX.job-runner", "_INBOX.job-runner.pull"
    log("starting")
    while True:
        bus = busclient.Bus(NATS_URL, key_pem=bus_key, name="job-runner", inbox_prefix=prefix)
        try:
            bus.connect()
            bus.subscribe(inbox)
            log("connected")
            while True:
                msg = bus.pull(jobproto.REQ_STREAM, "job-runner", inbox, expires_s=PULL_S)
                if msg is None:
                    continue
                subject, raw, ack = msg
                handle(bus, kube, subject, raw, registry, grants, sign, ack)
                errs = bus.flush()
                if errs:
                    raise busclient.NatsError(errs[0])
        except (OSError, busclient.NatsError, ValueError) as exc:
            log("reconnecting", error=str(exc)[:160])
            time.sleep(5)
        finally:
            bus.close()


if __name__ == "__main__":
    sys.exit(main())
