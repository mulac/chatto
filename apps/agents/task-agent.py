"""Task-agent worker: a spawned agent that takes delegated work off the
agent-bus NATS (apps/agent-bus, milestone M4) and reports results back,
with identity verified (design doc section 8; build order step 6).

Stdlib-only Python, same convention as chatto-web.py: stock
python:3.13-slim, no extra packages. Transport is busclient.py (the
agent-bus stdlib client with nkey auth, copied from apps/agent-bus).

Identity (design doc v2 section 4.2; replaces the step-6 shared HMAC key):
  Every task envelope carries `user_token`, a short-lived (<= 300 s)
  Ed25519 token issued ONLY by the gateway (idtoken.py), and
  `agent_sig`, the Ed25519 signature of the principal that sent the
  envelope over its canonical JSON (which includes the token, payload,
  type and trust label). The worker holds PUBLIC keys only
  (keys.json, from Git via the agent-code ConfigMap), so it cannot mint
  a token, and neither can any other pod that reaches NATS. The worker:
    - rejects any task with no token, a token that fails signature,
      issuer, lifetime, audience, channel or username checks, or an
      unknown/revoked kid;
    - accepts the token's audience only as (a) itself, when the
      envelope is signed by the gateway, or (b) its supervisor, when
      the envelope is signed by the supervisor agent (delegation);
    - rejects an envelope whose `requested_by` disagrees with the
      token's `sub`, and treats ONLY the verified `sub` as the acting
      user for memory;
    - refuses all tasks (fail closed) when keys.json holds no gateway
      key.
  Replay: a captured envelope cannot be altered (agent_sig covers it)
  and expires with its token. Within that window a byte-identical
  redelivery is the same task_id, which the handlers already treat as
  idempotent (JetStream redelivery needs this anyway). A redelivery
  after the token expired is answered "denied"; the supervisor re-asks
  with a fresh token.
  Results are signed with this agent's own key (`agent:<name>`) when
  the optional Secret agent-key-<name> is mounted; unsigned otherwise.

Delivery (M4, agent-bus):
  The worker authenticates to agent-bus as NATS user `agent-<name>`
  with its own nkey (Secret agent-bus-nkey-agent-<name>, key
  private.pem, mounted at BUS_KEY_PATH). The server only lets it pull
  from its own durable consumer `agent-<name>` on the AGENT_INBOX work
  queue stream (created by bus-init), publish to agent.<name>.out,
  job.<name>.>, audit.agent.<name>, and use the _INBOX.agent-<name>.>
  prefix. A task published while the worker is offline is stored and
  delivered when it returns; the worker acknowledges only after it has
  published the result, so a crash before that point redelivers the
  task (max_deliver 5, backoff 5s/30s/2m/10m). Delivery is therefore
  at-least-once: handlers are idempotent by design and a duplicate
  result carries the same task_id.

Bus contract (all JSON envelopes):
  pull     agent.<name>.inbox   gateway -> this agent (consumer agent-<name>)
  publish  agent.<name>.out     this agent -> gateway / supervisor (results)
  publish  audit.agent.<name>   lifecycle ("started"), ids only
  Only the gateway (and admin) may publish to agent.*.inbox, so no other
  agent can put work in front of this one; every task is still verified.

Task envelope (required):
  {task_id, agent, type, requested_by, delegated_by, payload,
   user_token, agent_sig}
    requested_by: Pocket ID preferred_username of the user who asked
      (same key space as chatto-web-grants.json). The work is always
      attributable to that user -- but only once verified via `auth`.
    delegated_by: supervisor agent name (normally "chatto").
    agent: this agent's name; a task naming another agent is denied.
    type: the task kind; it must be one of this agent's granted tools,
      and the spawner guarantees those tools are a subset of the
      supervisor's tools, never a superset.
    reply_subject: IGNORED. Results always go to agent.<name>.out.

Result envelope:
  {task_id, agent, delegated_by, requested_by, status, result?, error?}
    status: "ok" | "denied" | "error". A task whose type is not in this
      agent's tools, whose identity does not verify, or whose
      requested_by is not a user this agent may serve, is answered
      "denied" -- never executed, and memory is never touched.

Task types in this step (each maps to one granted tool):
  echo           return the payload text (connectivity / attribution check)
  memory.write   store a scoped note (memory.py; owner = requested_by)
  memory.read    read a scoped note (owner = requested_by; cross-user denied)
  memory.list    list scoped note keys for requested_by
  memory.forget  delete a scoped note + tombstone (owner = requested_by)
  exec.sandboxed run code in the sandbox (M5): publishes a signed request on
                 job.<name>.req and waits for the job-runner's signed result on
                 job.<name>.result (payload {image, command, timeout}); needs
                 the `exec.sandboxed` grant and this agent's signing key. The
                 output comes back labelled untrusted.

The worker never sees credentials: memory values are task notes, and
payloads on the bus reference data, they never embed secrets (design
section 5.3). Audit: one JSON line per task to stdout with ids, task
type and status only -- never payload, memory values, or usernames.

Env: AGENT_NAME, AGENT_OWNER (Pocket ID username), AGENT_TOOLS (JSON
list), AGENT_SUPERVISOR (default "chatto"), NATS_URL (default
nats://agent-bus-nats.agent-bus.svc.cluster.local:4222), BUS_KEY_PATH
(default /bus-key/private.pem; required), MEMORY_DIR (/workspace/memory),
IDENTITY_KEYS (default /config/keys.json; public keys), AGENT_KEY_PATH
(default /keys/private.pem; optional, from Secret agent-key-<name>).
"""
import json
import os
import sys
import time
import uuid

import busclient
import idtoken
import jobproto
import memory
import trust

AGENT_NAME = os.environ.get("AGENT_NAME", "demo-task")
AGENT_OWNER = os.environ.get("AGENT_OWNER", "")
AGENT_SUPERVISOR = os.environ.get("AGENT_SUPERVISOR", "chatto")
NATS_URL = os.environ.get(
    "NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
BUS_KEY_PATH = os.environ.get("BUS_KEY_PATH", "/bus-key/private.pem")
MEMORY_DIR = os.environ.get("MEMORY_DIR", "/workspace/memory")
HEARTBEAT_PATH = os.path.join(MEMORY_DIR, ".heartbeat")
IDENTITY_KEYS = os.environ.get("IDENTITY_KEYS", "/config/keys.json")
AGENT_KEY_PATH = os.environ.get("AGENT_KEY_PATH", "/keys/private.pem")

STREAM_NAME = "AGENT_INBOX"  # work queue; consumer agent-<name> (bus-init)
PULL_EXPIRES_S = 5  # one pull per 5 s when idle; also the heartbeat cadence

try:
    AGENT_TOOLS = json.loads(os.environ.get("AGENT_TOOLS", '["echo"]'))
except json.JSONDecodeError:
    AGENT_TOOLS = ["echo"]

# M6: "owner" (default) serves AGENT_OWNER only. "household" serves any
# user the router vouches for, per message, with the tools of that
# sender's tier (token `tier`, from Pocket ID groups): effective tools =
# AGENT_TOOLS & AGENT_TIER_TOOLS[tier] & trust filter. No tier = denied.
AGENT_SERVES = os.environ.get("AGENT_SERVES", "owner")
try:
    AGENT_TIER_TOOLS = json.loads(os.environ.get("AGENT_TIER_TOOLS", "{}"))
except json.JSONDecodeError:
    AGENT_TIER_TOOLS = {}


def audit(event, **fields):
    line = {"ts": int(time.time()), "agent": AGENT_NAME, "event": event}
    line.update(fields)
    print(json.dumps(line), flush=True)


# ---------------------------------------------------------------- identity

GATEWAY = "gateway"


def load_identity():
    """(registry, own (seed, kid) or None). Registry is public keys only;
    an unreadable keys.json yields {} and every task is denied."""
    registry = idtoken.load_registry(IDENTITY_KEYS)
    own = None
    try:
        with open(AGENT_KEY_PATH, "rb") as fh:
            seed = idtoken.ed25519.seed_from_pem(fh.read())
        pub = idtoken.ed25519.public_key(seed)
        for kid, known in registry.get(f"agent:{AGENT_NAME}", {}).items():
            if known == pub:
                own = (seed, kid)
    except (OSError, ValueError):
        own = None
    return registry, own


REGISTRY, OWN_KEY = load_identity()


def verify_task(task, registry, now=None):
    claims, reason = verify_task_claims(task, registry, now)
    return (claims["sub"] if claims else None), reason


def verify_task_claims(task, registry, now=None):
    """Verify a task envelope's gateway-issued identity.

    Returns (claims, None) on success; claims["sub"] is the VERIFIED
    Pocket ID username to act as. Returns
    (None, reason) on any failure; the caller must deny the task and
    touch no memory.
    """
    if not registry.get(GATEWAY):
        return None, "worker has no gateway verification key (keys.json)"
    if not isinstance(task, dict):
        return None, "task is not an object"
    token = task.get("user_token")
    if not token:
        return None, "task carries no gateway-issued user_token"
    try:
        claims = idtoken.verify_user_token(
            token, registry, [AGENT_NAME, AGENT_SUPERVISOR], now=now)
    except idtoken.IdentityError as exc:
        return None, f"user_token rejected: {exc}"
    if claims["aud"] == AGENT_NAME:
        signer = GATEWAY  # the gateway addressed this agent directly
    else:
        signer = f"agent:{AGENT_SUPERVISOR}"  # delegated by the supervisor
    try:
        idtoken.verify_envelope(task, registry, signer)
    except idtoken.IdentityError as exc:
        return None, f"envelope not signed by {signer}: {exc}"
    expected_delegator = (GATEWAY if signer == GATEWAY else AGENT_SUPERVISOR)
    if task.get("delegated_by", expected_delegator) != expected_delegator:
        return None, "delegated_by does not match the verified signer"
    if task.get("requested_by") not in (None, claims["sub"]):
        return None, "envelope requested_by disagrees with the token"
    return claims, None


def sign_result(result):
    """Sign a result with this agent's own key, when it has one."""
    if OWN_KEY is None:
        return result
    seed, kid = OWN_KEY
    return idtoken.sign_envelope(seed, kid, result)


# ---------------------------------------------------------------- bus

def out_subject():
    """The only subject this agent may publish results on (agent-bus
    permissions, apps/agent-bus/render-auth.py). An envelope cannot
    redirect the reply anywhere else: any `reply_subject` is ignored."""
    return f"agent.{AGENT_NAME}.out"


# Map task type -> granted tool name. A type with no mapping is not runnable.
TYPE_TO_TOOL = {
    "echo": "echo",
    "memory.write": "memory.write",
    "memory.read": "memory.read",
    "memory.list": "memory.list",
    "memory.forget": "memory.forget",
    "exec.sandboxed": "exec.sandboxed",
}

# Set by main() for the current connection: exec.sandboxed publishes on
# and pulls results through it. CURRENT_ACK keeps the in-flight task alive
# (in-progress acks) while a sandbox job runs.
BUS = None
CURRENT_ACK = None
RESULT_INBOX = None
JOB_WAIT_GRACE_S = 120
# Single-use store for confirmation jtis (trust.KvJtiStore on the bus;
# set by main()). None = confirmed writes on untrusted input are refused.
JTI_STORE = None


def action_args(task_type, payload):
    """The arguments a write confirmation is bound to (trust.action_hash).
    Must match what the gateway hashes when it asks the user."""
    payload = payload if isinstance(payload, dict) else {}
    if task_type == "memory.write":
        return {"scope": payload.get("scope", "private"), "key": payload.get("key"),
                "value": payload.get("value")}
    if task_type == "memory.forget":
        return {"scope": payload.get("scope", "private"), "key": payload.get("key")}
    if task_type == "exec.sandboxed":
        return jobproto.job_args(payload)
    return payload


def run_sandboxed(task, requested_by):
    """Ask the job-runner to run code and return the verified result.
    Returns the fields to merge into the result envelope."""
    if OWN_KEY is None or BUS is None:
        return {"status": "error", "error": "agent has no signing key or bus connection"}
    payload = task.get("payload") or {}
    image, command, timeout = payload.get("image"), payload.get("command"), payload.get("timeout", 60)
    if not isinstance(image, str) or not isinstance(command, str) or not isinstance(timeout, int):
        return {"status": "error", "error": "bad task payload: image, command, timeout"}
    job_id = jobproto.job_id_for(task.get("task_id"))
    seed, kid = OWN_KEY
    try:
        jobproto.request_job(BUS, seed, kid, AGENT_NAME, task.get("user_token"),
                             requested_by, job_id, image, command, timeout,
                             trust=trust.label(task))
        result, skipped = jobproto.wait_result(
            BUS, REGISTRY, AGENT_NAME, job_id, RESULT_INBOX,
            time.time() + min(timeout, jobproto.MAX_TIMEOUT_S) + JOB_WAIT_GRACE_S,
            progress=lambda: CURRENT_ACK and BUS.publish(CURRENT_ACK, b"+WPI"))
    except OSError as exc:
        return {"status": "error", "error": f"job request failed: {exc}"}
    if skipped:
        audit("job_result_skipped", count=skipped)
    if result is None:
        return {"status": "error", "error": "no signed job result before the deadline"}
    if result.get("status") == "denied":
        return {"status": "denied", "error": result.get("error", "denied by job-runner")}
    # The output is untrusted content: keep the label with it.
    return {"status": "ok", "trust": "untrusted", "result": result}


def handle_task(task):
    """Verify identity, then tool subset, then run the task.

    Memory is touched only after the gateway-issued identity verifies
    AND the verified user is this agent's owner. Every denial path
    returns before any memory call."""
    task_id = task.get("task_id") or str(uuid.uuid4())
    claims, auth_error = verify_task_claims(task, REGISTRY)
    requested_by = claims["sub"] if claims else None
    trust_level = trust.label(task)  # signed with the envelope; missing = untrusted
    base = {
        "task_id": task_id,
        "agent": AGENT_NAME,
        "delegated_by": task.get("delegated_by"),
        "requested_by": requested_by,
        "trust": trust_level,
    }
    if auth_error is not None:
        return {**base, "status": "denied", "error": auth_error}
    if task.get("agent") not in (None, AGENT_NAME):
        return {**base, "status": "denied",
                "error": "task names a different agent"}
    tier_tools = None
    if AGENT_SERVES == "household":
        tier = claims.get("tier")
        if tier not in AGENT_TIER_TOOLS:
            return {**base, "status": "denied",
                    "error": "no tier for this user: not served"}
        tier_tools = AGENT_TIER_TOOLS[tier]
        base["tier"] = tier
    elif requested_by != AGENT_OWNER:
        # This agent serves its owner only (registry). A supervisor may
        # delegate for its owner; it may not lend the agent to another user.
        return {**base, "status": "denied",
                "error": "requested_by is not a user this agent serves"}
    task_type = task.get("type")
    tool = TYPE_TO_TOOL.get(task_type)
    if tool is None:
        return {**base, "status": "denied",
                "error": f"unknown task type: {task_type!r}"}
    if tool not in AGENT_TOOLS:
        return {**base, "status": "denied",
                "error": f"tool {tool!r} is not granted to agent {AGENT_NAME}"}
    if tier_tools is not None and tool not in tier_tools:
        return {**base, "status": "denied",
                "error": f"tool {tool!r} is not allowed for tier {base['tier']!r}"}
    if tool not in trust.effective_tools(AGENT_TOOLS, trust_level):
        # Untrusted input: write tools only with a fresh confirmation for
        # exactly this action. Memory writes consume the jti here; for
        # exec.sandboxed the job-runner consumes it (it runs the write).
        try:
            how = trust.authorize(tool, trust_level, claims, AGENT_NAME,
                                  action_args(task_type, task.get("payload")),
                                  JTI_STORE, consume=(tool != "exec.sandboxed"))
        except trust.TrustError as exc:
            audit("write_refused", task_id=task_id, tool=tool, reason=str(exc))
            return {**base, "status": "denied", "error": str(exc)}
        audit("write_confirmed", task_id=task_id, tool=tool, how=how,
              jti=claims.get("jti"))
    if task_type == "exec.sandboxed":
        return {**base, **run_sandboxed(task, requested_by)}
    payload = task.get("payload") or {}
    try:
        if task_type == "echo":
            return {**base, "status": "ok", "result": {"echo": payload.get("text", "")}}
        scope = payload.get("scope", "private")
        key = payload.get("key")
        # Owner comes from the verified token only: the stable Pocket ID id
        # when present, else the username; a group scope needs the token's
        # group (memory.principal_for). Nothing from the payload picks it.
        owner = memory.principal_for(scope, claims.get("uid") or requested_by,
                                     claims.get("grp"))
        if task_type == "memory.write":
            note_id = memory.write(MEMORY_DIR, scope, owner, AGENT_NAME,
                                   key, payload.get("value"), owner)
            return {**base, "status": "ok", "result": {"id": note_id, "key": key}}
        if task_type == "memory.read":
            note = memory.read(MEMORY_DIR, scope, owner, AGENT_NAME, key, owner)
            return {**base, "status": "ok", "result": {"key": key, "value": note["value"]}}
        if task_type == "memory.list":
            keys = memory.list_keys(MEMORY_DIR, scope, owner, AGENT_NAME, owner)
            return {**base, "status": "ok", "result": {"keys": keys}}
        if task_type == "memory.forget":
            memory.forget(MEMORY_DIR, scope, owner, AGENT_NAME, key, owner)
            return {**base, "status": "ok", "result": {"forgotten": key}}
    except memory.PermissionDenied as exc:
        return {**base, "status": "denied", "error": str(exc)}
    except memory.NotFound as exc:
        return {**base, "status": "error", "error": str(exc)}
    except (ValueError, KeyError, TypeError) as exc:
        return {**base, "status": "error", "error": f"bad task payload: {exc}"}
    return {**base, "status": "error", "error": "unhandled task type"}


def heartbeat():
    try:
        os.makedirs(MEMORY_DIR, exist_ok=True)
        with open(HEARTBEAT_PATH, "w", encoding="utf-8") as fh:
            fh.write(str(int(time.time())))
    except OSError:
        pass


def load_bus_key():
    try:
        with open(BUS_KEY_PATH, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def main():
    audit("starting", supervisor=AGENT_SUPERVISOR, tools=AGENT_TOOLS)
    if not REGISTRY.get(GATEWAY):
        audit("fatal", error="no gateway key in keys.json: refusing to serve tasks")
        print("task-agent: keys.json has no 'gateway' public key; refusing "
              "to serve unauthenticated tasks (see README, Identity keys)",
              file=sys.stderr)
        return 2
    bus_key = load_bus_key()
    if bus_key is None:
        audit("fatal", error="no agent-bus nkey mounted (Secret agent-bus-nkey-agent-<name>)")
        return 2
    audit("identity", gateway_kids=sorted(REGISTRY[GATEWAY]),
          signs_results=OWN_KEY is not None)
    durable = f"agent-{AGENT_NAME}"
    prefix = f"_INBOX.{durable}"
    inbox = f"{prefix}.pull"
    while True:
        bus = busclient.Bus(NATS_URL, key_pem=bus_key, name=durable,
                            inbox_prefix=prefix)
        try:
            bus.connect()
            bus.subscribe(inbox)
            global BUS, RESULT_INBOX, CURRENT_ACK, JTI_STORE
            BUS, RESULT_INBOX = bus, f"{prefix}.job"
            JTI_STORE = trust.KvJtiStore(bus)
            bus.subscribe(RESULT_INBOX)
            # Lifecycle goes to this agent's own audit subject (the only
            # non-result subject it may publish on). Ids only.
            bus.publish(f"audit.agent.{AGENT_NAME}",
                        {"event": "started", "agent": AGENT_NAME,
                         "ts": int(time.time())})
            errs = bus.flush()
            if errs:
                raise busclient.NatsError(errs[0])
            audit("connected", consumer=f"{STREAM_NAME}/{durable}",
                  subject=f"agent.{AGENT_NAME}.inbox")
            heartbeat()
            while True:
                msg = bus.pull(STREAM_NAME, durable, inbox, expires_s=PULL_EXPIRES_S)
                heartbeat()
                if msg is None:
                    continue
                subject, raw, ack = msg
                if subject != f"agent.{AGENT_NAME}.inbox":
                    audit("unexpected_subject", subject=subject[:80])
                    if ack:
                        bus.publish(ack)
                    continue
                try:
                    task = json.loads(raw.decode())
                except (json.JSONDecodeError, UnicodeDecodeError):
                    # Unparseable payloads can never be handled; ack them
                    # so they are not redelivered forever.
                    audit("bad_message", subject=subject)
                    if ack:
                        bus.publish(ack)
                    continue
                if not isinstance(task, dict):
                    task = {"_not_an_object": True}
                CURRENT_ACK = ack
                result = handle_task(task)
                # Acknowledge only AFTER the result is published: a
                # crash before this point redelivers the task.
                bus.publish(out_subject(), sign_result(result))
                if ack:
                    bus.publish(ack)
                errs = bus.flush()
                if errs:
                    raise busclient.NatsError(errs[0])
                audit("task_done", task_id=result["task_id"],
                      type=task.get("type"), status=result["status"])
        except (OSError, busclient.NatsError, ValueError) as exc:
            audit("reconnecting", error=str(exc)[:160])
            time.sleep(5)
        finally:
            bus.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
