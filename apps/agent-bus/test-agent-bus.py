#!/usr/bin/env python3
"""Tests for the agent-bus renderer, and (when a nats-server binary is
available via $NATS_SERVER or PATH) a live permission test against a
throwaway local server with throwaway keys. No cluster, no secrets.

Run: python3 apps/agent-bus/test-agent-bus.py
"""
import base64
import copy
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import busclient  # noqa: E402
import ed25519  # noqa: E402
import nkeys  # noqa: E402

spec = importlib.util.spec_from_file_location("render_auth", os.path.join(HERE, "render-auth.py"))
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)
spec = importlib.util.spec_from_file_location("bus_init", os.path.join(HERE, "bus-init.py"))
bi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bi)

PKCS8 = bytes.fromhex("302e020100300506032b657004220420")


def pem_for(seed):
    body = base64.encodebytes(PKCS8 + seed).decode()
    return f"-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n".encode()


def seed_for(name):
    import hashlib
    return hashlib.sha256(b"test-only " + name.encode()).digest()


def nkey_for(name):
    return nkeys.encode_user_public(ed25519.public_key(seed_for(name)))


class Render(unittest.TestCase):
    def setUp(self):
        self.registry, self.public = ra.load()

    def test_committed_output_is_current(self):
        self.assertEqual(ra.main(["render-auth.py", "--check"]), 0)

    def test_ed25519_copy_matches_agents(self):
        with open(os.path.join(HERE, "ed25519.py"), "rb") as a, \
                open(os.path.join(HERE, "..", "agents", "ed25519.py"), "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_agents_copies_match(self):
        for name in ("busclient.py", "nkeys.py"):
            with open(os.path.join(HERE, name), "rb") as a, \
                    open(os.path.join(HERE, "..", "agents", name), "rb") as b:
                self.assertEqual(a.read(), b.read(), name)

    def test_sentinel_always_present_and_denied(self):
        users = ra.users(self.registry, {})
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["nkey"], ra.SENTINEL)
        self.assertEqual(users[0]["permissions"]["publish"], {"deny": [">"]})
        nkeys.decode_user_public(ra.SENTINEL)

    def test_only_gateway_and_admin_publish_inboxes(self):
        for user, perms in ra.roles(self.registry).items():
            allow = perms["publish"].get("allow", [])
            may = any(p in (">", "agent.*.inbox") or p.endswith(".inbox")
                      for p in allow)
            self.assertEqual(may, user in ("gateway", "admin"), user)

    def test_agent_subjects_are_its_own(self):
        perms = ra.agent_permissions("demo-task", ["echo", "k8s.read"])
        for p in perms["publish"]["allow"]:
            # the one shared subject: create-only jti records (trust.py)
            self.assertTrue("demo-task" in p or p.startswith("tool.") or p == ra.JTI_SUBJECT, p)
        self.assertIn("tool.k8s-read.req", perms["publish"]["allow"])
        self.assertEqual(perms["subscribe"]["allow"], ["_INBOX.agent-demo-task.>"])

    def test_unknown_user_and_bad_nkey_rejected(self):
        with self.assertRaises(SystemExit):
            ra.users(self.registry, {"mallory": nkey_for("x")})
        with self.assertRaises(ValueError):
            ra.users(self.registry, {"gateway": "Unot-a-key"})

    def test_key_absent_means_user_absent(self):
        users = ra.users(self.registry, {"gateway": nkey_for("gateway")})
        self.assertEqual([u["nkey"] for u in users],
                         [ra.SENTINEL, nkey_for("gateway")])


def find_server():
    path = os.environ.get("NATS_SERVER") or shutil.which("nats-server")
    return path if path and os.path.exists(path) else None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(find_server(), "nats-server not available")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="agent-bus-test-")
        registry, _ = ra.load()
        public = {u: nkey_for(u) for u in
                  ("gateway", "admin", "agent-demo-task", "agent-chatto")}
        merge = json.loads(ra.render(registry, public).split("\n", 6)[6]
                           )["spec"]["values"]["config"]["merge"]
        cls.port = free_port()
        conf = dict(merge, port=cls.port,
                    jetstream={"store_dir": os.path.join(cls.tmp, "js")})
        conf_path = os.path.join(cls.tmp, "nats.conf")
        with open(conf_path, "w") as fh:
            json.dump(conf, fh)
        cls.proc = subprocess.Popen([find_server(), "-c", conf_path],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        cls.url = f"nats://127.0.0.1:{cls.port}"
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        admin = cls.bus("admin")
        bi.ensure(admin, ra.bus_config(registry))
        admin.close()

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def bus(cls, user, prefix=None):
        b = busclient.Bus(cls.url, key_pem=pem_for(seed_for(user)), name=user,
                          inbox_prefix=prefix or f"_INBOX.{user}")
        b.connect()
        return b

    def test_anonymous_and_unknown_rejected(self):
        with self.assertRaises(busclient.NatsError):
            busclient.Bus(self.url).connect()
        with self.assertRaises(busclient.NatsError):
            self.bus("mallory")

    def test_init_is_idempotent(self):
        admin = self.bus("admin")
        created, existing = bi.ensure(admin, ra.bus_config(ra.load()[0]))
        admin.close()
        self.assertEqual(created, 0)
        self.assertGreater(existing, 0)

    def test_gateway_to_agent_round_trip(self):
        gw = self.bus("gateway")
        gw.publish("agent.demo-task.inbox", {"hello": 1})
        self.assertEqual(gw.flush(), [])
        gw.close()
        ag = self.bus("agent-demo-task")
        data = ag.request("$JS.API.CONSUMER.MSG.NEXT.AGENT_INBOX.agent-demo-task",
                          json.dumps({"batch": 1, "expires": 2_000_000_000}))
        self.assertEqual(json.loads(data), {"hello": 1})
        ag.publish("agent.demo-task.out", {"reply": 1})
        self.assertEqual(ag.flush(), [])
        ag.close()

    def test_agent_cannot_feed_agents_or_impersonate(self):
        ag = self.bus("agent-demo-task")
        for subject in ("agent.demo-task.inbox", "agent.chatto.inbox",
                        "agent.chatto.out", "in.web.calum", "sched.x",
                        "audit.gateway", "$JS.API.STREAM.DELETE.AUDIT"):
            ag.publish(subject, b"x")
            errs = ag.flush()
            self.assertTrue(errs and "Permissions Violation" in errs[0], subject)
        ag.close()

    def test_agent_cannot_read_other_agents_queue_or_bus(self):
        ag = self.bus("agent-demo-task")
        with self.assertRaises(busclient.NatsError):
            ag.request("$JS.API.CONSUMER.MSG.NEXT.AGENT_INBOX.agent-chatto",
                       json.dumps({"batch": 1, "expires": 500_000_000}), timeout=1)
        ag.subscribe("agent.>")
        errs = ag.flush()
        self.assertTrue(errs and "Permissions Violation" in errs[0])
        ag.close()

    def test_agent_must_use_its_own_inbox_prefix(self):
        ag = self.bus("agent-demo-task", prefix="_INBOX.agent-chatto")
        ag.subscribe("_INBOX.agent-chatto.x")
        self.assertTrue(ag.flush())
        ag.close()


if __name__ == "__main__":
    unittest.main(verbosity=1)
