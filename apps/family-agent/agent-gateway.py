#!/usr/bin/env python3
"""agent-gateway: the family-agent pod's link to the agent-bus (M4).

Design doc v2 sections 3, 4.2 and 6. Runs as a sidecar in the
family-agent pod. It is the only holder of:
  - the gateway signing key (Secret gateway-signing-key, key
    private.pem), which mints user tokens and signs gateway envelopes;
  - the gateway's agent-bus nkey (Secret agent-bus-nkey-gateway).
Both Secrets are optional mounts: without either one the sidecar stays
up, reports itself degraded on /status and publishes nothing. OpenClaw,
WhatsApp and chatto-web never depend on it.

What it does now (M4):
  serve      Loopback HTTP on 127.0.0.1:18790 (no Service, no ingress).
             POST /inbound {chan, username, ref} from chatto-web after a
             web request has been authenticated and granted. For a known
             user (a valid Pocket ID username), it mints a user token
             (aud "chatto", 120 s), and publishes a gateway envelope to
             in.<chan>.<username> on the INBOUND stream, then an ids-only
             line to audit.gateway. The envelope carries a REFERENCE to
             the message (run id, sizes), never the message text: nothing
             consumes INBOUND yet, so chat content is not copied onto
             the bus.
             GET /healthz (always 200), GET /status (bus/signer state,
             counters; no user data).
  send-task  Operator CLI (kubectl exec): sign a task as the gateway,
             publish it to agent.<agent>.inbox, wait for the result on
             agent.<agent>.out. --mode unsigned|no-token|forged|
             tampered|wrong-user sends deliberately bad envelopes for refusal
             tests. Prints status and error only.
  status     Print /status.

WhatsApp: not published here. OpenClaw handles WhatsApp itself and its
admission stays the whatsapp-allowlist Secret. Without the
number-to-user binding (Secret whatsapp-bindings, M5/M6) a WhatsApp
sender is not a known user, so no token is minted for it.

Stdlib only (python:3.13-slim). Audit lines: ids, sizes, hashes; never
message content, usernames in clear, tokens or keys.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import busclient  # noqa: E402
import ed25519  # noqa: E402
import idtoken  # noqa: E402

NATS_URL = os.environ.get(
    "NATS_URL", "nats://agent-bus-nats.agent-bus.svc.cluster.local:4222")
BUS_KEY_PATH = os.environ.get("BUS_KEY_PATH", "/bus-key/private.pem")
SIGNING_KEY_PATH = os.environ.get("SIGNING_KEY_PATH", "/signing-key/private.pem")
IDENTITY_KEYS = os.environ.get("IDENTITY_KEYS", os.path.join(HERE, "keys.json"))
LISTEN = os.environ.get("LISTEN", "127.0.0.1")
PORT = int(os.environ.get("PORT", "18790"))
SUPERVISOR = os.environ.get("SUPERVISOR", "chatto")
TOKEN_TTL_S = 120
KEEPALIVE_S = 30
CHANNELS = ("web",)  # whatsapp joins with the bindings (M5/M6)
SUBJECT_TOKEN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
PREFIX = "_INBOX.gateway"


def audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "svc": "agent-gateway", "event": event}
    rec.update(fields)
    print(json.dumps(rec, sort_keys=True), flush=True)


def _hash(s):
    return hashlib.sha256(s.encode()).hexdigest()[:16]


def _read(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def load_signer():
    """(seed, kid) when the mounted key matches a published gateway kid in
    keys.json, else (None, reason). Never signs with an unpublished key:
    workers would refuse it anyway."""
    pem = _read(SIGNING_KEY_PATH)
    if pem is None:
        return None, "no signing key mounted (Secret gateway-signing-key)"
    try:
        seed = ed25519.seed_from_pem(pem)
    except ValueError:
        return None, "signing key is not an Ed25519 PKCS#8 PEM"
    pub = ed25519.public_key(seed)
    registry = idtoken.load_registry(IDENTITY_KEYS)
    for kid, known in registry.get("gateway", {}).items():
        if known == pub:
            return (seed, kid), None
    return None, "signing key matches no gateway kid in keys.json"


def new_bus(key):
    bus = busclient.Bus(NATS_URL, key_pem=key, name="agent-gateway",
                        inbox_prefix=PREFIX)
    bus.connect()
    return bus


def envelope(chan, username, ref, seed, kid, aud=SUPERVISOR):
    env = {
        "v": 1,
        "id": str(uuid.uuid4()),
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "type": "message",
        "from": "gateway",
        "to": f"agent:{aud}",
        "chan": chan,
        "requested_by": username,
        "user_token": idtoken.issue_user_token(seed, kid, username, chan, aud,
                                               ttl=TOKEN_TTL_S),
        "trust": "trusted",
        "provenance": [f"{chan}:{ref.get('run_id', '')}"],
        "payload": {"ref": ref},
    }
    return idtoken.sign_envelope(seed, kid, env)


class Gateway:
    def __init__(self):
        self.lock = threading.Lock()
        self.bus = None
        self.signer, self.signer_error = load_signer()
        self.bus_key = _read(BUS_KEY_PATH)
        self.stats = {"published": 0, "skipped": 0, "failed": 0}
        self.last_error = None
        self.connected_at = None

    def _ensure_bus(self):
        if self.bus_key is None:
            raise busclient.NatsError("no agent-bus nkey mounted (Secret agent-bus-nkey-gateway)")
        if self.bus is None:
            self.bus = new_bus(self.bus_key)
            self.connected_at = int(time.time())
            audit("bus_connected", url=NATS_URL.split("://")[-1])

    def _drop(self, exc):
        self.last_error = str(exc)[:200]
        if self.bus is not None:
            self.bus.close()
        self.bus = None
        self.connected_at = None

    def keepalive(self):
        while True:
            with self.lock:
                try:
                    self._ensure_bus()
                    errs = self.bus.flush()
                    if errs:
                        raise busclient.NatsError(errs[0])
                except (OSError, busclient.NatsError, ValueError) as exc:
                    if self.bus is not None or self.last_error != str(exc)[:200]:
                        audit("bus_down", error=str(exc)[:200])
                    self._drop(exc)
            time.sleep(KEEPALIVE_S)

    def status(self):
        return {"bus_connected": self.bus is not None,
                "connected_since": self.connected_at,
                "signer_ready": self.signer is not None,
                "signer_kid": self.signer[1] if self.signer else None,
                "signer_error": self.signer_error,
                "bus_key_mounted": self.bus_key is not None,
                "last_error": self.last_error, **self.stats}

    def inbound(self, chan, username, ref):
        if chan not in CHANNELS:
            self.stats["skipped"] += 1
            return 422, {"published": False, "reason": "channel not wired"}
        if not isinstance(username, str) or not SUBJECT_TOKEN.match(username) \
                or not idtoken.USERNAME_RE.match(username):
            self.stats["skipped"] += 1
            audit("inbound_skipped", chan=chan, reason="unknown_user")
            return 422, {"published": False, "reason": "user not known"}
        if self.signer is None:
            self.stats["skipped"] += 1
            return 503, {"published": False, "reason": self.signer_error}
        seed, kid = self.signer
        ref = {k: ref[k] for k in ("run_id", "chars", "auth")
               if isinstance(ref, dict) and k in ref}
        env = envelope(chan, username, ref, seed, kid)
        subject = f"in.{chan}.{username}"
        with self.lock:
            for attempt in (1, 2):
                try:
                    self._ensure_bus()
                    ack = json.loads(self.bus.request(subject, json.dumps(env),
                                                      timeout=3) or b"{}")
                    if ack.get("error") or ack.get("stream") != "INBOUND":
                        raise busclient.NatsError(f"publish not stored: {ack}")
                    self.bus.publish("audit.gateway", {
                        "event": "inbound", "chan": chan,
                        "user_hash": _hash(username), "id": env["id"],
                        "seq": ack.get("seq"), "kid": kid})
                    self.stats["published"] += 1
                    audit("inbound_published", chan=chan,
                          user_hash=_hash(username), id=env["id"],
                          stream_seq=ack.get("seq"))
                    return 200, {"published": True, "id": env["id"],
                                 "seq": ack.get("seq")}
                except (OSError, busclient.NatsError, ValueError) as exc:
                    self._drop(exc)
                    if attempt == 2:
                        self.stats["failed"] += 1
                        audit("inbound_failed", chan=chan, error=str(exc)[:200])
                        return 502, {"published": False, "reason": "bus unavailable"}
        return 502, {"published": False}


GATEWAY = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._send(200, {"ok": True})
        elif self.path == "/status":
            self._send(200, GATEWAY.status())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/inbound":
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= 16384:
                return self._send(413, {"error": "body size"})
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("not an object")
        except (ValueError, UnicodeDecodeError):
            return self._send(400, {"error": "bad json"})
        status, obj = GATEWAY.inbound(body.get("chan"), body.get("username"),
                                      body.get("ref") or {})
        self._send(status, obj)


def serve():
    global GATEWAY
    GATEWAY = Gateway()
    st = GATEWAY.status()
    audit("starting", signer_ready=st["signer_ready"], signer_kid=st["signer_kid"],
          signer_error=st["signer_error"], bus_key_mounted=st["bus_key_mounted"])
    threading.Thread(target=GATEWAY.keepalive, daemon=True).start()
    server = ThreadingHTTPServer((LISTEN, PORT), Handler)
    server.daemon_threads = True
    audit("listening", addr=f"{LISTEN}:{PORT}")
    server.serve_forever()


# ---------------------------------------------------------------- CLI

def build_task(agent, user, task_type, text, mode, signer):
    seed, kid = signer
    task_id = "gw-" + uuid.uuid4().hex[:12]
    sub = "nobody-else" if mode == "wrong-user" else user
    tok_seed = seed
    if mode == "forged":
        # A key nobody published, presented under the real kid.
        tok_seed = hashlib.sha256(os.urandom(32)).digest()
    env = {"task_id": task_id, "agent": agent, "type": task_type,
           "requested_by": sub, "delegated_by": "gateway", "trust": "trusted",
           "payload": {"text": text},
           "user_token": idtoken.issue_user_token(tok_seed, kid, sub, "web",
                                                  agent, ttl=TOKEN_TTL_S)}
    if mode == "no-token":
        env.pop("user_token")
        return env
    if mode == "unsigned":
        return env  # valid token, but the envelope carries no agent_sig
    env = idtoken.sign_envelope(tok_seed, kid, env)
    if mode == "tampered":
        env["payload"] = {"text": text + " (altered after signing)"}
    return env


def send_task(args):
    signer, err = load_signer()
    if signer is None:
        print(json.dumps({"error": err}))
        return 2
    key = _read(BUS_KEY_PATH)
    if key is None:
        print(json.dumps({"error": "no agent-bus nkey mounted"}))
        return 2
    bus = new_bus(key)
    try:
        bus.subscribe(f"agent.{args.agent}.out")
        if bus.flush():
            print(json.dumps({"error": bus.errors[-1]}))
            return 2
        env = build_task(args.agent, args.user, args.type, args.text, args.mode, signer)
        inbox = f"{PREFIX}.{uuid.uuid4().hex}"
        bus.subscribe(inbox)
        bus.publish(f"agent.{args.agent}.inbox", json.dumps(env), reply=inbox)
        ack, res = None, None
        deadline = time.time() + args.wait
        while ack is None or res is None:
            msg = bus.next_message(deadline)
            if msg is None:
                break
            subject, _headers, data = msg
            if subject == inbox:
                ack = json.loads(data or b"{}")
            else:
                cand = json.loads(data)
                if cand.get("task_id") == env["task_id"]:
                    res = cand
        out = {"mode": args.mode, "task_id": env["task_id"],
               "stream": (ack or {}).get("stream"),
               "stream_seq": (ack or {}).get("seq")}
        if res is None:
            out["error"] = "no result before timeout"
            print(json.dumps(out))
            return 1
        out.update({"status": res.get("status"), "error": res.get("error"),
                    "requested_by": res.get("requested_by"),
                    "result_signed": bool(res.get("agent_sig"))})
        if args.mode == "signed" and res.get("status") == "ok":
            out["echo_matches"] = (res.get("result") or {}).get("echo") == args.text
        print(json.dumps(out))
        return 0
    finally:
        bus.close()


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sub.add_parser("status")
    t = sub.add_parser("send-task")
    t.add_argument("--agent", required=True)
    t.add_argument("--user", required=True, help="Pocket ID username (token sub)")
    t.add_argument("--type", default="echo")
    t.add_argument("--text", default="m4 bus check")
    t.add_argument("--mode", default="signed",
                   choices=["signed", "unsigned", "no-token", "forged", "tampered",
                            "wrong-user"])
    t.add_argument("--wait", type=float, default=20)
    args = p.parse_args(argv)
    if args.cmd == "serve":
        serve()
        return 0
    if args.cmd == "status":
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/status", timeout=3) as r:
            print(r.read().decode())
        return 0
    return send_task(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
