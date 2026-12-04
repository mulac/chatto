"""Task-agent worker: a spawned agent that takes delegated work off the
NATS agent-events bus and reports results back, with identity attached
(design doc section 8; build order step 6).

Stdlib-only Python, same convention as chatto-web.py: stock
python:3.13-slim, no extra packages. The NATS client below is a minimal
core-NATS implementation (CONNECT / SUB / PUB / PING / PONG / MSG) --
enough for task/result messages. It does not need JetStream: publishing
to agent.> subjects is captured by the existing agent-events JetStream
stream (apps/nats/streams.yaml), so task and result traffic is durably
recorded there.

Bus contract (subjects under agent.>, all JSON envelopes):
  subscribe  agent.tasks.<agent>        supervisor -> this task agent
  publish    agent.results.<task_id>     this agent -> supervisor (reply)
  publish    agent.events.<agent>        lifecycle (started / stopped)

Task envelope (required):
  {task_id, type, requested_by, delegated_by, payload, reply_subject?}
    requested_by: Pocket ID preferred_username of the user who asked
      (same key space as chatto-web-grants.json). The work is always
      attributable to that user.
    delegated_by: supervisor agent name (normally "chatto").
    type: the task kind; it must be one of this agent's granted tools,
      and the spawner guarantees those tools are a subset of the
      supervisor's tools, never a superset.
    reply_subject: defaults to agent.results.<task_id>.

Result envelope:
  {task_id, agent, delegated_by, requested_by, status, result?, error?}
    status: "ok" | "denied" | "error". A task whose type is not in this
      agent's tools, or whose requested_by is not a user this agent may
      serve, is answered "denied" -- never executed.

Task types in this step (each maps to one granted tool):
  echo           return the payload text (connectivity / attribution check)
  memory.write   store a scoped note (memory.py; owner = requested_by)
  memory.read    read a scoped note (owner = requested_by; cross-user denied)
  memory.list    list scoped note keys for requested_by
  memory.forget  delete a scoped note + tombstone (owner = requested_by)

The worker never sees credentials: memory values are task notes, and
payloads on the bus reference data, they never embed secrets (design
section 5.3). Audit: one JSON line per task to stdout with ids, task
type and status only -- never payload or memory values.

Env: AGENT_NAME, AGENT_OWNER (Pocket ID username), AGENT_TOOLS (JSON
list), AGENT_SUPERVISOR (default "chatto"), NATS_URL (default
nats://nats.dev.svc.cluster.local:4222), MEMORY_DIR (/workspace/memory).
"""
import json
import os
import socket
import sys
import time
import uuid

import memory

AGENT_NAME = os.environ.get("AGENT_NAME", "demo-task")
AGENT_OWNER = os.environ.get("AGENT_OWNER", "")
AGENT_SUPERVISOR = os.environ.get("AGENT_SUPERVISOR", "chatto")
NATS_URL = os.environ.get("NATS_URL", "nats://nats.dev.svc.cluster.local:4222")
MEMORY_DIR = os.environ.get("MEMORY_DIR", "/workspace/memory")
HEARTBEAT_PATH = os.path.join(MEMORY_DIR, ".heartbeat")

try:
    AGENT_TOOLS = json.loads(os.environ.get("AGENT_TOOLS", '["echo"]'))
except json.JSONDecodeError:
    AGENT_TOOLS = ["echo"]


def audit(event, **fields):
    line = {"ts": int(time.time()), "agent": AGENT_NAME, "event": event}
    line.update(fields)
    print(json.dumps(line), flush=True)


class NatsClient:
    """Minimal core NATS client over one TCP connection."""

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
                "version": "0.1",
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

    def publish(self, subject, payload):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        elif isinstance(payload, str):
            payload = payload.encode()
        self.sock.sendall(
            b"PUB " + subject.encode() + b" " + str(len(payload)).encode()
            + b"\r\n" + payload + b"\r\n"
        )

    def next_message(self):
        """Block for the next MSG op; answer PINGs. Returns (subject, payload)."""
        while True:
            line = self._read_line()
            if line == b"PING":
                self.sock.sendall(b"PONG\r\n")
                continue
            if line.startswith(b"MSG "):
                parts = line.split(b" ")
                # MSG <subject> <sid> [reply-to] <bytes>
                size = int(parts[-1])
                payload = self._read_exact(size)
                self._read_exact(2)  # trailing CRLF
                return parts[1].decode(), payload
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
    """Validate identity + tool subset, run the task, return result envelope."""
    task_id = task.get("task_id") or str(uuid.uuid4())
    base = {
        "task_id": task_id,
        "agent": AGENT_NAME,
        "delegated_by": task.get("delegated_by"),
        "requested_by": task.get("requested_by"),
    }
    task_type = task.get("type")
    tool = TYPE_TO_TOOL.get(task_type)
    if tool is None:
        return {**base, "status": "denied",
                "error": f"unknown task type: {task_type!r}"}
    if tool not in AGENT_TOOLS:
        return {**base, "status": "denied",
                "error": f"tool {tool!r} is not granted to agent {AGENT_NAME}"}
    requested_by = task.get("requested_by")
    if not requested_by:
        return {**base, "status": "denied",
                "error": "task carries no requested_by identity"}
    if requested_by != AGENT_OWNER:
        # This agent serves its owner only (registry). A supervisor may
        # delegate for its owner; it may not lend the agent to another user.
        return {**base, "status": "denied",
                "error": "requested_by is not a user this agent serves"}
    if task.get("delegated_by") != AGENT_SUPERVISOR:
        return {**base, "status": "denied",
                "error": "delegated_by is not this agent's supervisor"}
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
    audit("starting", supervisor=AGENT_SUPERVISOR, owner="[registry]",
          tools=AGENT_TOOLS)
    while True:
        try:
            client = NatsClient(NATS_URL)
            client.connect()
            client.subscribe(f"agent.tasks.{AGENT_NAME}")
            client.publish(
                f"agent.events.{AGENT_NAME}",
                {"event": "started", "agent": AGENT_NAME,
                 "delegated_by": AGENT_SUPERVISOR, "ts": int(time.time())},
            )
            audit("connected", subject=f"agent.tasks.{AGENT_NAME}")
            heartbeat()
            last_beat = time.time()
            while True:
                client.sock.settimeout(10)
                try:
                    subject, raw = client.next_message()
                except socket.timeout:
                    if time.time() - last_beat > 5:
                        heartbeat()
                        last_beat = time.time()
                    continue
                finally:
                    client.sock.settimeout(None)
                try:
                    task = json.loads(raw.decode())
                except (json.JSONDecodeError, UnicodeDecodeError):
                    audit("bad_message", subject=subject)
                    continue
                result = handle_task(task)
                reply = task.get("reply_subject") or f"agent.results.{result['task_id']}"
                client.publish(reply, result)
                audit("task_done", task_id=result["task_id"],
                      type=task.get("type"), status=result["status"],
                      requested_by=task.get("requested_by"))
                heartbeat()
        except (OSError, ConnectionError, RuntimeError) as exc:
            audit("reconnecting", error=str(exc)[:120])
            time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
