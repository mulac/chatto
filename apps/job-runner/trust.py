"""Trust labels and write confirmations (design doc v2 sections 6.4 and 10; M5).

Every envelope carries `trust`, covered by its signature:
  "trusted"    the content came from the verified user through the gateway;
  "untrusted"  outside content (web page, email, file, job output, a sender
               who is not the token subject) is in it or behind it.
A missing or unknown label counts as untrusted (fail closed), and the label
is sticky: anything derived from an untrusted envelope stays untrusted.

Effective grants:
  trusted    the agent's granted tools, unchanged;
  untrusted  READ-class tools only. A WRITE-class tool runs on an untrusted
             envelope only with a fresh user confirmation for exactly that
             action, used once.

A confirmation is a gateway-issued user token (idtoken.py) whose `confirm`
claim is {"action": action_hash(agent, tool, args), "tool": tool}:
  - bound to the action: changing the agent, tool or any argument changes
    the hash, so a confirmation for one write cannot authorise another;
  - fresh: the token was issued at most CONFIRM_MAX_AGE_S ago (and is
    within its own exp, checked by idtoken);
  - single use: its jti is recorded in the `idtoken-jti` KV bucket with
    "create only if absent" (Nats-Expected-Last-Subject-Sequence: 0), so
    a second use fails everywhere, across restarts and replicas. Agents
    and the job-runner may only create keys there; the bucket denies
    deletes and keeps keys 600 s, longer than any token lives.
The gateway issues confirmations only after the user explicitly confirms
the described action (UI flow: M6); this module only verifies them.

Shared by task-agent.py and job-runner (identical copies, checked by a test).
"""
import hashlib
import json
import re
import time
import uuid

WRITE_CLASS = frozenset({"memory.write", "memory.forget", "exec.sandboxed", "git.write"})
CONFIRM_MAX_AGE_S = 120
JTI_BUCKET = "idtoken-jti"
_JTI_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class TrustError(Exception):
    """A refusal. The message is safe to log and to return to the caller."""


def label(envelope):
    return "trusted" if isinstance(envelope, dict) and envelope.get("trust") == "trusted" \
        else "untrusted"


def combine(*labels):
    """Sticky: any untrusted input makes the output untrusted."""
    return "trusted" if labels and all(l == "trusted" for l in labels) else "untrusted"


def is_write(tool):
    return tool in WRITE_CLASS


def effective_tools(tools, trust):
    tools = list(tools or [])
    return tools if trust == "trusted" else [t for t in tools if t not in WRITE_CLASS]


def action_hash(agent, tool, args):
    body = json.dumps({"agent": agent, "tool": tool, "args": args}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(body).hexdigest()


def confirmation_claim(agent, tool, args):
    """The `confirm` claim the gateway puts in a confirmation token."""
    return {"action": action_hash(agent, tool, args), "tool": tool}


def check_confirmation(claims, agent, tool, args, now=None):
    """Raise TrustError unless `claims` (an already verified user token)
    carry a fresh confirmation for exactly this action. Does not consume."""
    c = claims.get("confirm")
    if not isinstance(c, dict):
        raise TrustError(f"{tool} on untrusted input needs a user confirmation")
    if c.get("tool") != tool or c.get("action") != action_hash(agent, tool, args):
        raise TrustError("confirmation is for a different action")
    now = int(time.time() if now is None else now)
    if now - int(claims.get("iat", 0)) > CONFIRM_MAX_AGE_S:
        raise TrustError("confirmation is stale")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not _JTI_RE.match(jti):
        raise TrustError("confirmation has no usable jti")


def authorize(tool, trust, claims, agent, args, jti_store, consume=True, now=None):
    """The one gate for write tools. Returns "trusted", "read" or
    "confirmed"; raises TrustError on refusal."""
    if not is_write(tool):
        return "read"
    if trust == "trusted":
        return "trusted"
    check_confirmation(claims, agent, tool, args, now=now)
    if consume:
        if jti_store is None:
            raise TrustError("no replay store available: refusing confirmed write")
        if not jti_store.consume(claims["jti"], claims.get("exp", 0)):
            raise TrustError("confirmation already used")
    return "confirmed"


class MemoryJtiStore:
    """In-process store (tests only: not shared between processes)."""
    def __init__(self):
        self.seen = set()

    def consume(self, jti, exp):
        if jti in self.seen:
            return False
        self.seen.add(jti)
        return True


class KvJtiStore:
    """Single-use jti record in the agent-bus KV bucket `idtoken-jti`.

    `bus` is a connected busclient.Bus. Publishes to $KV.idtoken-jti.<jti>
    with Nats-Expected-Last-Subject-Sequence: 0 and waits for the
    JetStream PubAck: stored -> first use; error 10071 (wrong last
    sequence) -> already used. Anything else raises (fail closed)."""
    def __init__(self, bus, timeout=5):
        self.bus, self.timeout = bus, timeout

    def consume(self, jti, exp):
        if not _JTI_RE.match(jti or ""):
            raise TrustError("bad jti")
        bus = self.bus
        inbox = f"{bus.inbox_prefix}.jti.{uuid.uuid4().hex}"
        sid = bus.subscribe(inbox)
        hdr = b"NATS/1.0\r\nNats-Expected-Last-Subject-Sequence: 0\r\n\r\n"
        body = json.dumps({"exp": exp, "used": int(time.time())}).encode()
        subject = f"$KV.{JTI_BUCKET}.{jti}"
        bus.sock.sendall(f"HPUB {subject} {inbox} {len(hdr)} {len(hdr) + len(body)}\r\n".encode()
                         + hdr + body + b"\r\n")
        deadline = time.time() + self.timeout
        try:
            while True:
                msg = bus.next_message(deadline)
                # Only this inbox is ours; a stray pull status (408) for
                # another inbox is ignored.
                if msg is None or msg[0] == inbox:
                    break
        finally:
            bus.sock.sendall(f"UNSUB {sid}\r\n".encode())
        if msg is None:
            raise TrustError("replay store did not answer"
                             + (f" ({bus.errors[-1]})" if bus.errors else ""))
        ack = json.loads(msg[2] or b"{}")
        if "error" not in ack and ack.get("stream") == f"KV_{JTI_BUCKET}":
            return True
        if (ack.get("error") or {}).get("err_code") == 10071:
            return False
        raise TrustError(f"replay store error: {str(ack.get('error'))[:80]}")
