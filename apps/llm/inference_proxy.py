#!/usr/bin/env python3
"""Proxy streaming chat completions to the in-cluster vLLM Service.

The only forwarded call is POST /v1/chat/completions with stream=true and
model qwen3.8-flash-next. One request at a time. Output tokens are capped.
There is no second upstream and no cloud fallback. Request and response
bodies are not logged.
"""

import hmac
import http.client
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM_HOST = "vllm.llm.svc.cluster.local"
UPSTREAM_PORT = 80
UPSTREAM_PATH = "/v1/chat/completions"
MODEL = "qwen3.8-flash-next"
MAX_TOKENS = 2048
MAX_BODY = 1_048_576
CONNECT_TIMEOUT = 10
IDLE_TIMEOUT = 30
TOTAL_TIMEOUT = 180
LISTEN_PORT = 8080

_slot = threading.BoundedSemaphore(1)


def note(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def client_key() -> bytes:
    return os.environ["CLIENT_API_KEY"].encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/healthz":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            note("healthz 200")
            return
        self._reject(404, "not_found")

    def do_HEAD(self) -> None:
        if self.path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "3")
            self.end_headers()
            return
        self._reject(405, "method_not_allowed")

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self._reject(404, "not_found")
            return
        if not self._authorized():
            self._reject(401, "unauthorized")
            return
        if self.headers.get("Transfer-Encoding"):
            self._reject(411, "length_required")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._reject(411, "length_required")
            return
        if length <= 0 or length > MAX_BODY:
            self._reject(413, "body_size")
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self._reject(400, "invalid_json")
            return
        reason = validate(payload)
        if reason:
            self._reject(400, reason)
            return
        if not _slot.acquire(blocking=False):
            self._reject(429, "busy")
            return
        try:
            self._forward(json.dumps(payload).encode())
        except Exception as exc:
            note(f"forward_error {type(exc).__name__}")
            if not getattr(self, "_started", False):
                try:
                    self._reject(502, "upstream_error")
                except Exception:
                    return
        finally:
            _slot.release()

    def do_PUT(self) -> None:
        self._reject(405, "method_not_allowed")

    def do_PATCH(self) -> None:
        self._reject(405, "method_not_allowed")

    def do_DELETE(self) -> None:
        self._reject(405, "method_not_allowed")

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > 512:
            return False
        presented = token.strip().encode()
        expected = client_key()
        if not presented or not expected:
            return False
        return hmac.compare_digest(presented, expected)

    def _reject(self, code: int, reason: str) -> None:
        body = json.dumps({"error": {"message": reason, "type": "proxy_rejected"}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        note(f"reject {code} {reason}")

    def _forward(self, body: bytes) -> None:
        started = time.monotonic()
        self._started = False
        conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=CONNECT_TIMEOUT)
        try:
            conn.request(
                "POST",
                UPSTREAM_PATH,
                body=body,
                headers={
                    "Authorization": f"Bearer {os.environ['UPSTREAM_API_KEY']}",
                    "Content-Type": "application/json",
                    "Accept": "text/event-stream",
                    "Content-Length": str(len(body)),
                },
            )
            if conn.sock is not None:
                conn.sock.settimeout(IDLE_TIMEOUT)
            upstream = conn.getresponse()
            if upstream.status != 200:
                data = upstream.read(65536)
                self.send_response(upstream.status)
                self.send_header("Content-Type", upstream.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self._started = True
                self.wfile.write(data)
                note(f"upstream {upstream.status} bytes={len(data)}")
                return
            self.send_response(200)
            self.send_header("Content-Type", upstream.headers.get("Content-Type", "text/event-stream"))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._started = True
            while True:
                if time.monotonic() - started > TOTAL_TIMEOUT:
                    note("upstream total_timeout")
                    self._chunk(b"")
                    return
                chunk = upstream.read(8192)
                if not chunk:
                    self._chunk(b"")
                    note("upstream 200 stream_end")
                    return
                self._chunk(chunk)
        except (TimeoutError, OSError) as exc:
            note(f"upstream_timeout {type(exc).__name__}")
            if not self._started:
                self._reject(504, "upstream_timeout")
        finally:
            conn.close()

    def _chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):X}\r\n".encode())
        self.wfile.write(data)
        self.wfile.write(b"\r\n")
        self.wfile.flush()


def validate(payload: object) -> str | None:
    if not isinstance(payload, dict):
        return "invalid_body"
    if payload.get("model") != MODEL:
        return "model_not_allowed"
    if payload.get("stream") is not True:
        return "stream_required"
    choices = payload.get("n", 1)
    if isinstance(choices, bool) or not isinstance(choices, int) or choices != 1:
        return "n_not_allowed"
    saw_limit = False
    for key in ("max_tokens", "max_completion_tokens"):
        if key not in payload or payload[key] is None:
            continue
        value = payload[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > MAX_TOKENS:
            return "max_tokens"
        saw_limit = True
    if not saw_limit:
        payload["max_tokens"] = MAX_TOKENS
    return None


def main() -> None:
    client = os.environ.get("CLIENT_API_KEY", "").strip()
    upstream = os.environ.get("UPSTREAM_API_KEY", "").strip()
    if not client or not upstream:
        raise SystemExit("missing api key")
    if client == upstream:
        # The bot credential must not be the vLLM key. Refuse to serve if they match.
        raise SystemExit("client key matches upstream key")
    os.environ["CLIENT_API_KEY"] = client
    os.environ["UPSTREAM_API_KEY"] = upstream
    httpd = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    httpd.daemon_threads = True
    note(f"listen {LISTEN_PORT} model={MODEL} max_tokens={MAX_TOKENS}")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
