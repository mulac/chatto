#!/usr/bin/env python3
"""busclient.request() must take only the reply on its own inbox. A message
for another subscription that arrives first (a late pull status, a stream
message) is kept for the next next_message() call, not returned as the reply.
Needs nats-server on PATH (or NATS_SERVER); skipped otherwise."""
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import busclient  # noqa: E402


def find_server():
    path = os.environ.get("NATS_SERVER") or shutil.which("nats-server")
    return path if path and os.path.exists(path) else None


@unittest.skipUnless(find_server(), "nats-server not installed")
class RequestReplyMatching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        cls.srv = subprocess.Popen([find_server(), "-a", "127.0.0.1", "-p", str(port)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.url = f"nats://127.0.0.1:{port}"
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate(); cls.srv.wait(10)

    def test_other_message_first_is_kept_not_taken_as_reply(self):
        a = busclient.Bus(self.url, inbox_prefix="_INBOX.a"); a.connect()
        b = busclient.Bus(self.url, inbox_prefix="_INBOX.b"); b.connect()
        a.subscribe("other.subject"); a.flush()
        b.subscribe("svc.echo"); b.flush()

        def responder():
            m = b.next_message_full(time.time() + 5)
            # something else for `a` lands first, then the real reply
            b.publish("other.subject", b"NOT-THE-REPLY")
            b.flush()
            time.sleep(0.2)
            b.publish(m[3], b"REPLY")
            b.flush()
        t = threading.Thread(target=responder); t.start()
        self.assertEqual(a.request("svc.echo", b"ping", timeout=5), b"REPLY")
        t.join()
        msg = a.next_message(time.time() + 1)
        self.assertEqual((msg[0], msg[2]), ("other.subject", b"NOT-THE-REPLY"))
        self.assertIsNone(a.next_message(time.time() + 0.3))
        a.close(); b.close()

    def test_timeout_keeps_other_messages(self):
        a = busclient.Bus(self.url, inbox_prefix="_INBOX.a"); a.connect()
        a.subscribe("other.subject"); a.flush()
        a.publish("other.subject", b"X"); a.flush()
        with self.assertRaises(busclient.NatsError):
            a.request("nobody.here", b"", timeout=0.5)
        self.assertEqual(a.next_message(time.time() + 1)[2], b"X")
        a.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
