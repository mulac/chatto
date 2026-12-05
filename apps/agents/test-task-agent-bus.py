#!/usr/bin/env python3
"""Live test: task-agent.py on agent-bus, against a throwaway local
nats-server (skipped when no nats-server binary is available via
$NATS_SERVER or PATH). Throwaway keys only; no cluster, no secrets.

Covers (M4):
  - a task published while the worker is offline is delivered when it
    starts (durable AGENT_INBOX consumer);
  - a gateway-signed task for the owner is answered "ok" on
    agent.demo-task.out;
  - unsigned, forged (wrong key under the gateway kid), tampered and
    other-user tasks are answered "denied";
  - the worker's own nkey cannot publish to another agent's inbox.

Run: NATS_SERVER=/path/to/nats-server python3 apps/agents/test-task-agent-bus.py
"""
import base64
import hashlib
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
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BUS = os.path.join(HERE, "..", "agent-bus")
sys.path.insert(0, HERE)
import busclient  # noqa: E402
import ed25519  # noqa: E402
import idtoken  # noqa: E402
import nkeys  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ra = _load("render_auth", os.path.join(BUS, "render-auth.py"))
bi = _load("bus_init", os.path.join(BUS, "bus-init.py"))
PKCS8 = bytes.fromhex("302e020100300506032b657004220420")


def seed_for(name):
    return hashlib.sha256(b"test-only " + name.encode()).digest()


def pem_for(seed):
    body = base64.encodebytes(PKCS8 + seed).decode()
    return f"-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n".encode()


def find_server():
    path = os.environ.get("NATS_SERVER") or shutil.which("nats-server")
    return path if path and os.path.exists(path) else None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


GW = seed_for("identity gateway")
FORGER = seed_for("identity forger")


def task(sub="calum", sign=True, seed=GW, aud="demo-task", **over):
    env = {"task_id": "t-" + uuid.uuid4().hex[:12], "agent": "demo-task",
           "type": "echo", "requested_by": sub, "delegated_by": "gateway",
           "trust": "trusted", "payload": {"text": "ping"},
           "user_token": idtoken.issue_user_token(seed, "gateway-1", sub,
                                                  "web", aud)}
    env.update(over)
    return idtoken.sign_envelope(seed, "gateway-1", env) if sign else env


@unittest.skipUnless(find_server(), "nats-server not available")
class WorkerOnBus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="task-agent-bus-")
        registry, _ = ra.load()
        public = {u: nkeys.encode_user_public(ed25519.public_key(seed_for(u)))
                  for u in ("gateway", "admin", "agent-demo-task")}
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
        keys = {"version": 1, "principals": {"gateway": [
            idtoken.public_key_entry("gateway-1", ed25519.public_key(GW))]}}
        cls.keys_path = os.path.join(cls.tmp, "keys.json")
        with open(cls.keys_path, "w") as fh:
            json.dump(keys, fh)
        cls.bus_key = os.path.join(cls.tmp, "bus.pem")
        with open(cls.bus_key, "wb") as fh:
            fh.write(pem_for(seed_for("agent-demo-task")))
        # Watch results before anything is published.
        cls.gw = cls.bus("gateway")
        cls.gw.subscribe("agent.demo-task.out")
        cls.gw.flush()
        # Published while the worker is offline: must still be delivered.
        cls.early = task()
        cls.gw.publish("agent.demo-task.inbox", cls.early)
        assert cls.gw.flush() == []
        env = dict(os.environ, AGENT_NAME="demo-task", AGENT_OWNER="calum",
                   AGENT_SUPERVISOR="chatto", NATS_URL=cls.url,
                   AGENT_TOOLS=json.dumps(["echo"]),
                   IDENTITY_KEYS=cls.keys_path, BUS_KEY_PATH=cls.bus_key,
                   AGENT_KEY_PATH=os.path.join(cls.tmp, "none.pem"),
                   MEMORY_DIR=os.path.join(cls.tmp, "mem"),
                   PYTHONDONTWRITEBYTECODE="1")
        cls.log = open(os.path.join(cls.tmp, "worker.log"), "w+")
        cls.worker = subprocess.Popen(
            [sys.executable, "-u", os.path.join(HERE, "task-agent.py")],
            env=env, stdout=cls.log, stderr=subprocess.STDOUT)
        cls.results = {}

    @classmethod
    def tearDownClass(cls):
        cls.worker.terminate()
        cls.worker.wait(10)
        cls.gw.close()
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def bus(cls, user):
        b = busclient.Bus(cls.url, key_pem=pem_for(seed_for(user)), name=user,
                          inbox_prefix=f"_INBOX.{user}")
        b.connect()
        return b

    def result_for(self, task_id, timeout=20):
        deadline = time.time() + timeout
        while task_id not in self.results and time.time() < deadline:
            msg = self.gw.next_message(deadline)
            if msg is None:
                break
            res = json.loads(msg[2])
            self.results[res["task_id"]] = res
        if task_id not in self.results:
            self.log.seek(0)
            self.fail(f"no result for {task_id}; worker log:\n{self.log.read()}")
        return self.results[task_id]

    def send(self, env):
        # No flush() here: busclient.flush() discards MSGs that arrive
        # before the PONG, which could swallow the result.
        self.gw.publish("agent.demo-task.inbox", env)
        res = self.result_for(env["task_id"])
        self.assertEqual(self.gw.errors, [])
        return res

    def test_1_offline_task_delivered(self):
        res = self.result_for(self.early["task_id"])
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["result"], {"echo": "ping"})
        self.assertEqual(res["requested_by"], "calum")

    def test_2_signed_ok(self):
        res = self.send(task())
        self.assertEqual(res["status"], "ok", res)

    def test_3_unsigned_denied(self):
        res = self.send(task(sign=False))
        self.assertEqual(res["status"], "denied", res)

    def test_4_no_token_denied(self):
        env = task(sign=False)
        env.pop("user_token")
        res = self.send(env)
        self.assertEqual(res["status"], "denied", res)

    def test_5_forged_denied(self):
        res = self.send(task(seed=FORGER))
        self.assertEqual(res["status"], "denied", res)
        self.assertIn("user_token rejected", res["error"])

    def test_6_tampered_denied(self):
        env = task()
        env["payload"] = {"text": "changed after signing"}
        res = self.send(env)
        self.assertEqual(res["status"], "denied", res)
        self.assertIn("envelope not signed by gateway", res["error"])

    def test_7_other_user_denied(self):
        res = self.send(task(sub="evan"))
        self.assertEqual(res["status"], "denied", res)

    def test_8_worker_nkey_cannot_feed_inboxes(self):
        ag = self.bus("agent-demo-task")
        ag.publish("agent.chatto.inbox", b"x")
        errs = ag.flush()
        ag.close()
        self.assertTrue(errs and "Permissions Violation" in errs[0], errs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
