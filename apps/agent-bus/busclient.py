"""Minimal stdlib NATS client with nkey auth, for the agent-bus.

CONNECT / PUB / SUB / PING / MSG / HMSG plus request/reply. The nkey
private key is an Ed25519 PKCS#8 PEM file (what `openssl genpkey
-algorithm ed25519` writes), mounted from an out-of-band Secret; the
server's nonce is signed with it and only the public nkey is sent.
"""
import base64
import collections
import json
import os
import socket
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(HERE, "..", "agents")):
    if _p not in sys.path:
        sys.path.append(_p)
import ed25519  # noqa: E402
import nkeys  # noqa: E402


class NatsError(Exception):
    pass


class Bus:
    def __init__(self, url, key_pem=None, name="agent-bus-client",
                 inbox_prefix="_INBOX", timeout=10):
        host_port = url.split("://", 1)[-1]
        host, _, port = host_port.rpartition(":")
        self.addr = (host or "127.0.0.1", int(port or 4222))
        self.key_pem = key_pem
        self.name = name
        self.inbox_prefix = inbox_prefix
        self.timeout = timeout
        self.sock = None
        self.buf = b""
        self.sid = 0
        self.errors = []
        # Messages for other subscriptions that arrived while request()
        # waited for its reply; next_message* returns them first.
        self.pending = collections.deque()

    # ---- connection
    def connect(self):
        self.sock = socket.create_connection(self.addr, timeout=self.timeout)
        self.buf = b""
        self.pending.clear()
        try:
            return self._handshake()
        except Exception:
            self.close()
            raise

    def _handshake(self):
        line = self._readline()
        if not line.startswith(b"INFO "):
            raise NatsError("no INFO from server")
        info = json.loads(line[5:])
        opts = {"verbose": False, "pedantic": False, "name": self.name,
                "lang": "python-stdlib", "version": "1", "protocol": 1,
                "headers": True, "no_responders": True}
        if self.key_pem is not None:
            seed = ed25519.seed_from_pem(self.key_pem)
            nonce = info.get("nonce", "").encode()
            sig = ed25519.sign(seed, nonce)
            opts["nkey"] = nkeys.encode_user_public(ed25519.public_key(seed))
            opts["sig"] = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        self.sock.sendall(b"CONNECT " + json.dumps(opts).encode()
                          + b"\r\nPING\r\n")
        while True:
            line = self._readline()
            if line == b"PONG":
                return info
            if line.startswith(b"-ERR"):
                raise NatsError(line.decode(errors="replace"))

    def close(self):
        if self.sock:
            self.sock.close()

    # ---- protocol
    def _readline(self):
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise NatsError("connection closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n):
        while len(self.buf) < n + 2:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise NatsError("connection closed")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n + 2:]
        return data

    def publish(self, subject, payload=b"", reply=None):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        elif isinstance(payload, str):
            payload = payload.encode()
        head = f"PUB {subject} {reply + ' ' if reply else ''}{len(payload)}\r\n"
        self.sock.sendall(head.encode() + payload + b"\r\n")

    def subscribe(self, subject):
        self.sid += 1
        self.sock.sendall(f"SUB {subject} {self.sid}\r\n".encode())
        return self.sid

    def flush(self):
        """Round-trip a PING; returns any -ERR lines seen meanwhile."""
        self.sock.sendall(b"PING\r\n")
        errs = []
        while True:
            line = self._readline()
            if line == b"PONG":
                self.errors += errs
                return errs
            if line == b"PING":
                # Answer server keepalives, or a long-lived client that
                # only ever flushes is dropped after two missed PINGs.
                self.sock.sendall(b"PONG\r\n")
            elif line.startswith(b"-ERR"):
                errs.append(line.decode(errors="replace"))
            elif line.startswith(b"MSG ") or line.startswith(b"HMSG "):
                # keep it for next_message(); dropping it here lost
                # messages that arrived during a flush.
                self.pending.append(self._parse_msg(line))

    def next_message(self, deadline):
        """(subject, headers_bytes, payload) or None at deadline.
        -ERR lines are collected in self.errors."""
        msg = self.next_message_full(deadline)
        return None if msg is None else msg[:3]

    def next_message_full(self, deadline):
        """(subject, headers_bytes, payload, reply_to or None) or None at
        deadline. reply_to is the JetStream ack subject for a pulled
        message."""
        if self.pending:
            return self.pending.popleft()
        got = self._read_message(deadline)
        return None if got is None else got[0]

    def _read_message(self, deadline):
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                line = self._readline()
            except socket.timeout:
                return None
            finally:
                self.sock.settimeout(self.timeout)
            if line == b"PING":
                self.sock.sendall(b"PONG\r\n")
            elif line.startswith(b"-ERR"):
                self.errors.append(line.decode(errors="replace"))
            elif line.startswith(b"MSG ") or line.startswith(b"HMSG "):
                return self._parse_msg(line), int(line.split()[2])

    def _parse_msg(self, line):
        p = line.split()
        if line.startswith(b"MSG "):
            # MSG <subject> <sid> [reply-to] <bytes>
            reply = p[3].decode() if len(p) == 5 else None
            return p[1].decode(), b"", self._read_exact(int(p[-1])), reply
        # HMSG <subject> <sid> [reply-to] <hdr_bytes> <total_bytes>
        reply = p[3].decode() if len(p) == 6 else None
        hlen, total = int(p[-2]), int(p[-1])
        data = self._read_exact(total)
        return p[1].decode(), data[:hlen], data[hlen:], reply

    def request(self, subject, payload=b"", timeout=5):
        inbox = f"{self.inbox_prefix}.{uuid.uuid4().hex}"
        sid = self.subscribe(inbox)
        self.publish(subject, payload, reply=inbox)
        deadline = time.time() + timeout
        # Only a message delivered to our inbox subscription is the reply.
        # Anything else (e.g. a 408 from a pull that expired meanwhile, or a
        # subscribed stream message) is kept for the caller's next
        # next_message() instead of being taken as the reply. That once made
        # a stored job result look unstored ("{}") and the job ran twice.
        msg = None
        while True:
            got = self._read_message(deadline)
            if got is None:
                break
            if got[1] == sid:  # delivered to our inbox subscription
                msg = got[0]
                break
            self.pending.append(got[0])
        self.sock.sendall(f"UNSUB {sid}\r\n".encode())
        if msg is None:
            raise NatsError(f"no reply on {subject}"
                            + (f" ({self.errors[-1]})" if self.errors else ""))
        _subj, headers, data, _reply = msg
        if headers and b" 503" in headers.split(b"\r\n", 1)[0]:
            raise NatsError(f"no responders for {subject}")
        return data

    def pull(self, stream, durable, inbox, expires_s=5):
        """Pull one message from a durable pull consumer.

        `inbox` must already be subscribed (under this client's inbox
        prefix). Returns (subject, payload, ack_subject) for a stream
        message, or None when the pull expired with nothing to deliver.
        Raises NatsError on a permissions error or a non-timeout status.
        """
        body = json.dumps({"batch": 1, "expires": int(expires_s * 1e9)})
        self.publish(f"$JS.API.CONSUMER.MSG.NEXT.{stream}.{durable}", body,
                     reply=inbox)
        deadline = time.time() + expires_s + 2
        while True:
            msg = self.next_message_full(deadline)
            if msg is None:
                if self.errors:
                    raise NatsError(self.errors.pop())
                return None
            subject, headers, payload, reply = msg
            if subject == inbox:
                # Status-only message: 404 no messages, 408 expired,
                # 409 e.g. consumer deleted / max waiting.
                status = headers.split(b"\r\n", 1)[0] if headers else b""
                if b" 404" in status or b" 408" in status:
                    return None
                raise NatsError(f"pull {stream}/{durable}: "
                                + status.decode(errors="replace"))
            return subject, payload, reply

    def js(self, api, body=None, timeout=5):
        data = self.request(f"$JS.API.{api}",
                            json.dumps(body) if body is not None else b"",
                            timeout=timeout)
        reply = json.loads(data or b"{}")
        if reply.get("error"):
            raise NatsError(f"{api}: {reply['error']}")
        return reply
