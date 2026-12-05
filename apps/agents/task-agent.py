"""Task-agent worker: a spawned agent that takes delegated work off the
NATS agent-events bus and reports results back, with identity verified
(design doc section 8; build order step 6).

Stdlib-only Python, same convention as chatto-web.py: stock
python:3.13-slim, no extra packages. The NATS client below is a minimal
implementation (CONNECT / SUB / PUB / PING / PONG / MSG) plus the
JetStream API calls the worker needs (consumer create via request /
reply). It does not need a NATS library.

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

Delivery (the second PR #67 review point -- fixed here):
  The worker does NOT use a Core NATS subscription. It creates (or
  reuses) a durable JetStream consumer `agent-tasks-<agent>` on the
  `agent-events` stream (apps/nats/streams.yaml), deliver_policy all,
  ack_policy explicit, filter_subject `agent.tasks.<agent>`. A task
  published while the worker is offline is stored by the stream and
  delivered when the worker returns; the worker acknowledges only
  after it has published the result, so a crash before that point
  redelivers the task (ack_wait 30s, max_deliver 5). Delivery is
  therefore at-least-once: handlers are idempotent by design (a
  memory.write of the same key/value rewrites the same note, an
  echo repeats), and a duplicate result carries the same task_id,
  so the supervisor can dedupe on it.

Bus contract (subjects under agent.>, all JSON envelopes):
  consume  agent.tasks.<agent>        supervisor -> this task agent
           (via the durable consumer above; deliver subject is a
           stable _INBOX subject, never a stream subject)
  publish  agent.results.<task_id>     this agent -> supervisor (reply)
  publish  agent.events.<agent>        lifecycle (started / stopped)

Task envelope (required):
  {task_id, agent, type, requested_by, delegated_by, payload,
   auth: {issuer, requested_by, sig}, reply_subject?}
    requested_by: Pocket ID preferred_username of the user who asked
      (same key space as chatto-web-grants.json). The work is always
      attributable to that user -- but only once verified via `auth`.
    delegated_by: supervisor agent name (normally "chatto").
    agent: this agent's name; a task naming another agent is denied.
    type: the task kind; it must be one of this agent's granted tools,
      and the spawner guarantees those tools are a subset of the
      supervisor's tools, never a superset.
    reply_subject: IGNORED unless it is exactly
      agent.results.<task_id>. A task may not redirect its reply to
      another subject (e.g. agent.tasks.<other>); the worker always
      replies on agent.results.<task_id> otherwise.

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

The worker never sees credentials: memory values are task notes, and
payloads on the bus reference data, they never embed secrets (design
section 5.3). Audit: one JSON line per task to stdout with ids, task
type and status only -- never payload, memory values, or usernames.

Env: AGENT_NAME, AGENT_OWNER (Pocket ID username), AGENT_TOOLS (JSON
list), AGENT_SUPERVISOR (default "chatto"), NATS_URL (default
nats://nats.dev.svc.cluster.local:4222), MEMORY_DIR (/workspace/memory),
IDENTITY_KEYS (default /config/keys.json; public keys), AGENT_KEY_PATH
(default /keys/private.pem; optional, from Secret agent-key-<name>).
"""
import json
import os
import socket
import sys
import time
import uuid

import idtoken
import memory

AGENT_NAME = os.environ.get("AGENT_NAME", "demo-task")
AGENT_OWNER = os.environ.get("AGENT_OWNER", "")
AGENT_SUPERVISOR = os.environ.get("AGENT_SUPERVISOR", "chatto")
NATS_URL = os.environ.get("NATS_URL", "nats://nats.dev.svc.cluster.local:4222")
MEMORY_DIR = os.environ.get("MEMORY_DIR", "/workspace/memory")
HEARTBEAT_PATH = os.path.join(MEMORY_DIR, ".heartbeat")
IDENTITY_KEYS = os.environ.get("IDENTITY_KEYS", "/config/keys.json")
AGENT_KEY_PATH = os.environ.get("AGENT_KEY_PATH", "/keys/private.pem")

STREAM_NAME = "agent-events"
CONSUMER_PREFIX = "agent-tasks-"
ACK_WAIT_NS = 30_000_000_000  # 30s: a task is handled in well under this
MAX_DELIVER = 5  # after this the server stops redelivering; no DLQ in v1

try:
    AGENT_TOOLS = json.loads(os.environ.get("AGENT_TOOLS", '["echo"]'))
except json.JSONDecodeError:
    AGENT_TOOLS = ["echo"]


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
    """Verify a task envelope's gateway-issued identity.

    Returns (requested_by, None) on success, where requested_by is the
    VERIFIED Pocket ID username (token `sub`) to act as. Returns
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
    return claims["sub"], None


def sign_result(result):
    """Sign a result with this agent's own key, when it has one."""
    if OWN_KEY is None:
        return result
    seed, kid = OWN_KEY
    return idtoken.sign_envelope(seed, kid, result)


def reply_subject_for(task, task_id):
    """The only reply subject a task may claim: agent.results.<task_id>.
    An envelope reply_subject naming anything else is ignored, so a
    task cannot redirect its reply onto another agent's task subject
    or the event bus."""
    wanted = task.get("reply_subject")
    default = f"agent.results.{task_id}"
    return wanted if wanted == default else default


# ---------------------------------------------------------------- NATS

class NatsClient:
    """Minimal NATS client over one TCP connection: core pub/sub plus
    the JetStream request/reply calls the worker needs."""

    def __init__(self, url):
        hostport = url.split("://", 1)[-1]
        host, _, port = hostport.partition(":")
        self.host = host or "localhost"
        self.port = int(port or 4222)
        self.sock = None
        self.buf = b""
        self.sid = 0

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=10)
        self.buf = b""
        info = self._read_line()
        if not info.startswith(b"INFO "):
            raise RuntimeError(f"unexpected NATS greeting: {info[:80]!r}")
        connect = json.dumps(
            {
                "verbose": False,
                "pedantic": False,
                "tls_required": False,
                "name": f"task-agent-{AGENT_NAME}",
                "lang": "python-stdlib",
                "version": "0.2",
                "protocol": 1,
            }
        ).encode()
        self.sock.sendall(b"CONNECT " + connect + b"\r\n")
        self.sock.sendall(b"PING\r\n")
        line = self._read_line()
        if line != b"PONG":
            raise RuntimeError(f"NATS CONNECT not acknowledged: {line[:80]!r}")

    def _read_line(self):
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("NATS connection closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("NATS connection closed")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def subscribe(self, subject):
        self.sid += 1
        self.sock.sendall(f"SUB {subject} {self.sid}\r\n".encode())
        return self.sid

    def publish(self, subject, payload=b""):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        elif isinstance(payload, str):
            payload = payload.encode()
        self.sock.sendall(
            b"PUB " + subject.encode() + b" " + str(len(payload)).encode()
            + b"\r\n" + payload + b"\r\n"
        )

    def request(self, subject, payload, timeout=10):
        """One request/reply round trip. Returns the decoded JSON reply."""
        inbox = f"_INBOX.{uuid.uuid4().hex}"
        self.subscribe(inbox)
        data = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
        self.sock.sendall(
            b"PUB " + subject.encode() + b" " + inbox.encode() + b" "
            + str(len(data)).encode() + b"\r\n" + data + b"\r\n"
        )
        deadline = time.time() + timeout
        self.sock.settimeout(max(1, int(deadline - time.time())))
        try:
            while True:
                _subject, raw, _reply = self.next_message()
                if _subject == inbox:
                    return json.loads(raw.decode())
        except socket.timeout:
            raise TimeoutError(f"no reply to {subject} within {timeout}s")
        finally:
            self.sock.settimeout(None)

    def js_create_durable_consumer(self, stream, durable, filter_subject,
                                   deliver_subject):
        """Create the worker's durable JetStream consumer, or reuse the
        existing one (error 10013, consumer already exists). Changing a
        consumer's config needs a manual `nats consumer delete` first:
        the server keeps the existing config, and this call does not
        silently rewrite it."""
        req = {
            "stream_name": stream,
            "config": {
                "durable_name": durable,
                "deliver_policy": "all",
                "ack_policy": "explicit",
                "ack_wait": ACK_WAIT_NS,
                "max_deliver": MAX_DELIVER,
                "filter_subject": filter_subject,
                "deliver_subject": deliver_subject,
                "replay_policy": "instant",
            },
        }
        resp = self.request(
            f"$JS.API.CONSUMER.DURABLE.CREATE.{stream}.{durable}", req,
            timeout=10,
        )
        err = resp.get("error") or {}
        if err and err.get("code") != 10013:  # 10013: consumer already exists
            raise RuntimeError(f"JetStream consumer create failed: {err!r}")
        if err:
            audit("consumer_reused", consumer=durable)
        return resp

    def next_message(self):
        """Block for the next MSG op; answer PINGs.
        Returns (subject, payload, reply_to or None)."""
        while True:
            line = self._read_line()
            if line == b"PING":
                self.sock.sendall(b"PONG\r\n")
                continue
            if line.startswith(b"MSG "):
                parts = line.split(b" ")
                # MSG <subject> <sid> [reply-to] <bytes>
                size = int(parts[-1])
                reply_to = parts[3].decode() if len(parts) == 5 else None
                payload = self._read_exact(size)
                self._read_exact(2)  # trailing CRLF
                return parts[1].decode(), payload, reply_to
            if line.startswith(b"-ERR"):
                raise RuntimeError(f"NATS error: {line!r}")
            # INFO / PONG / anything else: ignore and keep waiting.


# Map task type -> granted tool name. A type with no mapping is not runnable.
TYPE_TO_TOOL = {
    "echo": "echo",
    "memory.write": "memory.write",
    "memory.read": "memory.read",
    "memory.list": "memory.list",
    "memory.forget": "memory.forget",
}


def handle_task(task):
    """Verify identity, then tool subset, then run the task.

    Memory is touched only after the gateway-issued identity verifies
    AND the verified user is this agent's owner. Every denial path
    returns before any memory call."""
    task_id = task.get("task_id") or str(uuid.uuid4())
    requested_by, auth_error = verify_task(task, REGISTRY)
    base = {
        "task_id": task_id,
        "agent": AGENT_NAME,
        "delegated_by": task.get("delegated_by"),
        "requested_by": requested_by,
    }
    if auth_error is not None:
        return {**base, "status": "denied", "error": auth_error}
    if task.get("agent") not in (None, AGENT_NAME):
        return {**base, "status": "denied",
                "error": "task names a different agent"}
    if requested_by != AGENT_OWNER:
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
    payload = task.get("payload") or {}
    try:
        if task_type == "echo":
            return {**base, "status": "ok", "result": {"echo": payload.get("text", "")}}
        scope = payload.get("scope", "private")
        key = payload.get("key")
        if task_type == "memory.write":
            note_id = memory.write(
                MEMORY_DIR, scope, requested_by, AGENT_NAME,
                key, payload.get("value"), requested_by,
            )
            return {**base, "status": "ok", "result": {"id": note_id, "key": key}}
        if task_type == "memory.read":
            note = memory.read(
                MEMORY_DIR, scope, requested_by, AGENT_NAME, key, requested_by
            )
            return {**base, "status": "ok", "result": {"key": key, "value": note["value"]}}
        if task_type == "memory.list":
            keys = memory.list_keys(
                MEMORY_DIR, scope, requested_by, AGENT_NAME, requested_by
            )
            return {**base, "status": "ok", "result": {"keys": keys}}
        if task_type == "memory.forget":
            memory.forget(
                MEMORY_DIR, scope, requested_by, AGENT_NAME, key, requested_by
            )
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


def main():
    audit("starting", supervisor=AGENT_SUPERVISOR, tools=AGENT_TOOLS)
    if not REGISTRY.get(GATEWAY):
        audit("fatal", error="no gateway key in keys.json: refusing to serve tasks")
        print("task-agent: keys.json has no 'gateway' public key; refusing "
              "to serve unauthenticated tasks (see README, Identity keys)",
              file=sys.stderr)
        return 2
    audit("identity", gateway_kids=sorted(REGISTRY[GATEWAY]),
          signs_results=OWN_KEY is not None)
    consumer = CONSUMER_PREFIX + AGENT_NAME
    task_subject = f"agent.tasks.{AGENT_NAME}"
    deliver_subject = f"_INBOX.agent-deliver.{AGENT_NAME}"
    while True:
        try:
            client = NatsClient(NATS_URL)
            client.connect()
            client.js_create_durable_consumer(
                STREAM_NAME, consumer, task_subject, deliver_subject)
            client.subscribe(deliver_subject)
            client.publish(
                f"agent.events.{AGENT_NAME}",
                {"event": "started", "agent": AGENT_NAME,
                 "delegated_by": AGENT_SUPERVISOR, "ts": int(time.time())},
            )
            audit("connected", consumer=consumer, subject=task_subject)
            heartbeat()
            last_beat = time.time()
            while True:
                client.sock.settimeout(10)
                try:
                    subject, raw, reply_to = client.next_message()
                except socket.timeout:
                    if time.time() - last_beat > 5:
                        heartbeat()
                        last_beat = time.time()
                    continue
                finally:
                    client.sock.settimeout(None)
                if subject != task_subject:
                    # The worker subscribes only to the consumer's deliver
                    # subject, so a MSG on agent.tasks.<agent> IS a
                    # JetStream delivery: the server routes it to the
                    # deliver subject but keeps the ORIGINAL subject in
                    # the MSG header (and the ack reply-to in $JS.ACK.).
                    # Anything else (e.g. a late request reply) is ignored.
                    continue
                try:
                    task = json.loads(raw.decode())
                except (json.JSONDecodeError, UnicodeDecodeError):
                    # Unparseable payloads can never be handled; ack them
                    # so they are not redelivered forever.
                    audit("bad_message", subject=subject)
                    if reply_to:
                        client.publish(reply_to)
                    continue
                result = handle_task(task)
                # Acknowledge only AFTER the result is published: a
                # crash before this point redelivers the task.
                client.publish(reply_subject_for(task, result["task_id"]),
                               sign_result(result))
                if reply_to:
                    client.publish(reply_to)
                audit("task_done", task_id=result["task_id"],
                      type=task.get("type"), status=result["status"])
                heartbeat()
        except (OSError, ConnectionError, RuntimeError, TimeoutError) as exc:
            audit("reconnecting", error=str(exc)[:120])
            time.sleep(5)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
