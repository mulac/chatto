"""Sandbox job protocol on the agent-bus (design doc v2 sections 6.2, 7; M5).

An agent that holds the `exec.sandboxed` grant asks for code to run by
publishing a signed request on `job.<agent>.req`. The job-runner service
(apps/job-runner) runs it as a Job in `agent-sandbox` and publishes the
outcome on `job.<agent>.result`, signed with its own key. The agent never
reads Job logs and never talks to the Kubernetes API.

Request envelope (signed by `agent:<agent>`, key in keys.json):
  {v, id, ts, type "job.req", from "agent:<agent>", requested_by,
   user_token, trust, payload {job_id, image, command, timeout}, agent_sig}
Result envelope (signed by `job-runner`):
  {v, id, ts, type "job.result", from "job-runner", to "agent:<agent>",
   requested_by, req_id, trust "untrusted", provenance ["job:<agent>.<job_id>"],
   payload {job_id, status, exit_code, output, truncated, duration_s,
            error?}, agent_sig}
status: "ok" (exit 0) | "failed" (non-zero exit) | "timeout" | "denied"
        | "error". The output is untrusted content (it came from code the
        agent chose to run): the result is always labelled untrusted.

Shared by the runner and the agent (identical copies, checked by a test).
"""
import hashlib
import json
import re
import time
import uuid

import idtoken

JOB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
MAX_COMMAND = 4096
MAX_TIMEOUT_S = 600
DEFAULT_TIMEOUT_S = 60
RUNNER = "job-runner"
REQ_STREAM = "JOBS_REQ"
RESULT_STREAM = "JOBS_RESULT"


def now_rfc3339():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def job_id_for(task_id):
    """Stable job id for a task, so a redelivered task maps to the same Job."""
    return "t" + hashlib.sha1(str(task_id).encode()).hexdigest()[:20]


def job_args(payload):
    """The request arguments a write confirmation is bound to
    (trust.action_hash(agent, "exec.sandboxed", job_args(payload)))."""
    payload = payload if isinstance(payload, dict) else {}
    return {"image": payload.get("image"), "command": payload.get("command"),
            "timeout": payload.get("timeout", DEFAULT_TIMEOUT_S)}


def build_request(seed, kid, agent, user_token, requested_by, job_id, image,
                  command, timeout, trust="trusted"):
    env = {"v": 1, "id": f"req-{agent}-{job_id}", "ts": now_rfc3339(),
           "type": "job.req", "from": f"agent:{agent}",
           "requested_by": requested_by, "user_token": user_token,
           "trust": trust,
           "payload": {"job_id": job_id, "image": image, "command": command,
                       "timeout": timeout}}
    return idtoken.sign_envelope(seed, kid, env)


def build_result(seed, kid, agent, requested_by, req_id, job_id, status,
                 exit_code=None, output="", truncated=False, duration_s=0,
                 error=None):
    payload = {"job_id": job_id, "status": status, "exit_code": exit_code,
               "output": output, "truncated": truncated,
               "duration_s": duration_s}
    if error:
        payload["error"] = error
    env = {"v": 1, "id": str(uuid.uuid4()), "ts": now_rfc3339(),
           "type": "job.result", "from": RUNNER, "to": f"agent:{agent}",
           "requested_by": requested_by, "req_id": req_id,
           "trust": "untrusted", "provenance": [f"job:{agent}.{job_id}"],
           "payload": payload}
    return idtoken.sign_envelope(seed, kid, env)


def verify_result(env, registry, agent, job_id=None):
    """Agent side: accept a result only if the job-runner signed it, it is
    addressed to this agent, and (when given) it is for `job_id`.
    Returns the payload or raises idtoken.IdentityError."""
    if not isinstance(env, dict) or env.get("type") != "job.result":
        raise idtoken.IdentityError("not a job result")
    idtoken.verify_envelope(env, registry, RUNNER)
    if env.get("from") != RUNNER or env.get("to") != f"agent:{agent}":
        raise idtoken.IdentityError("result not addressed to this agent")
    payload = env.get("payload")
    if not isinstance(payload, dict):
        raise idtoken.IdentityError("result has no payload")
    if job_id is not None and payload.get("job_id") != job_id:
        raise idtoken.IdentityError("result is for another job")
    return payload


def request_job(bus, seed, kid, agent, user_token, requested_by, job_id,
                image, command, timeout, trust="trusted"):
    """Publish a signed request on job.<agent>.req. Returns the request id."""
    env = build_request(seed, kid, agent, user_token, requested_by, job_id,
                        image, command, timeout, trust)
    bus.publish(f"job.{agent}.req", json.dumps(env))
    errs = bus.flush()
    if errs:
        raise OSError(errs[0])
    return env["id"]


def wait_result(bus, registry, agent, job_id, inbox, deadline, progress=None):
    """Pull this agent's results consumer until the signed result for
    `job_id` arrives. Results for other jobs and results that fail
    verification are acknowledged and ignored (logged by the caller via
    the returned `skipped` count). Returns (payload | None, skipped)."""
    skipped = 0
    durable = f"jobres-{agent}"
    while time.time() < deadline:
        if progress:
            progress()
        msg = bus.pull(RESULT_STREAM, durable, inbox, expires_s=2)
        if msg is None:
            continue
        _subject, raw, ack = msg
        payload = None
        try:
            payload = verify_result(json.loads(raw.decode()), registry, agent, job_id)
        except (ValueError, UnicodeDecodeError, idtoken.IdentityError):
            skipped += 1
        if ack:
            bus.publish(ack)
            bus.flush()
        if payload is not None:
            return payload, skipped
    return None, skipped
