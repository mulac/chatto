#!/usr/bin/env python3
"""Live tests for bus-backup.py and dlq-forwarder.py against throwaway
local nats-server instances with throwaway keys (skipped when no
nats-server binary is available via $NATS_SERVER or PATH). No cluster.

  - dead letter: a message that is delivered max_deliver times without an
    ack lands, intact, in dlq.AGENT_INBOX with its advisory id;
  - permissions: the dlq-forwarder and backup users cannot do more than
    their role (no publishing to inboxes, backup cannot read messages);
  - backup: records stream, KV and consumer config + state for every
    stream and holds no message payload; the backup user cannot read
    messages, take snapshots or publish; old sets are pruned.

Run: NATS_SERVER=/path/to/nats-server python3 apps/agent-bus/test-bus-ops.py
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

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import busclient  # noqa: E402
import ed25519  # noqa: E402
import nkeys  # noqa: E402


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ra = _load("render_auth", "render-auth.py")
bi = _load("bus_init", "bus-init.py")
df = _load("dlq_forwarder", "dlq-forwarder.py")
PKCS8 = bytes.fromhex("302e020100300506032b657004220420")
USERS = ("gateway", "admin", "agent-demo-task", "backup", "dlq-forwarder")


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


class Server:
    def __init__(self, tmp, name):
        registry, _ = ra.load()
        public = {u: nkeys.encode_user_public(ed25519.public_key(seed_for(u))) for u in USERS}
        merge = json.loads(ra.render(registry, public).split("\n", 6)[6]
                           )["spec"]["values"]["config"]["merge"]
        self.port = free_port()
        conf = dict(merge, port=self.port,
                    jetstream={"store_dir": os.path.join(tmp, name + "-js")})
        path = os.path.join(tmp, name + ".conf")
        with open(path, "w") as fh:
            json.dump(conf, fh)
        self.proc = subprocess.Popen([find_server(), "-c", path],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.url = f"nats://127.0.0.1:{self.port}"
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    def bus(self, user):
        b = busclient.Bus(self.url, key_pem=pem_for(seed_for(user)), name=user,
                          inbox_prefix=f"_INBOX.{user}")
        b.connect()
        return b

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)


@unittest.skipUnless(find_server(), "nats-server not available")
class Ops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bus-ops-")
        cls.registry, _ = ra.load()
        cls.srv = Server(cls.tmp, "main")
        cls.admin = cls.srv.bus("admin")
        bi.ensure(cls.admin, ra.bus_config(cls.registry))

    @classmethod
    def tearDownClass(cls):
        cls.admin.close()
        cls.srv.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- dead letters
    def test_1_fifth_failed_delivery_lands_in_dlq(self):
        # Same consumer as bus-config, with the timings scaled down (1 s
        # instead of 5 s .. 10 min) so the test runs in seconds.
        self.admin.js("CONSUMER.DELETE.AGENT_INBOX.agent-demo-task")
        self.admin.js("CONSUMER.CREATE.AGENT_INBOX.agent-demo-task", {
            "stream_name": "AGENT_INBOX", "config": {
                "durable_name": "agent-demo-task", "filter_subject": "agent.demo-task.inbox",
                "deliver_policy": "all", "ack_policy": "explicit", "max_deliver": 5,
                "ack_wait": 10**9, "backoff": [10**9] * 4, "max_ack_pending": 100}})
        gw = self.srv.bus("gateway")
        original = json.dumps({"task_id": "dead-1", "note": "poison"})
        gw.publish("agent.demo-task.inbox", original)
        self.assertEqual(gw.flush(), [])
        gw.close()
        agent = self.srv.bus("agent-demo-task")
        inbox = "_INBOX.agent-demo-task.pull"
        agent.subscribe(inbox)
        deliveries = 0
        settle = float("inf")
        deadline = time.time() + 40
        while time.time() < deadline:
            msg = agent.pull("AGENT_INBOX", "agent-demo-task", inbox, expires_s=2)
            if msg:
                deliveries += 1  # never acked
            if deliveries == 5 and settle == float("inf"):
                settle = time.time() + 4
            if deliveries >= 5 and not msg and time.time() > settle:
                break
        # A pull-consumer only gives up on a message when the agent pulls
        # again after the last ack_wait: the loop above keeps pulling, as
        # task-agent.py does, and sees no 6th delivery.
        agent.close()
        self.assertEqual(deliveries, 5)
        fwd = self.srv.bus("dlq-forwarder")
        fwd_inbox = "_INBOX.dlq-forwarder.pull"
        fwd.subscribe(fwd_inbox)
        handled = False
        deadline = time.time() + 30
        while time.time() < deadline and not handled:
            handled = df.run_once(fwd, fwd_inbox)
        fwd.close()
        self.assertTrue(handled, "no MAX_DELIVERIES advisory reached the forwarder")
        info = self.admin.js("STREAM.INFO.DLQ")["state"]
        self.assertEqual(info["messages"], 1)
        raw = self.admin.js("STREAM.MSG.GET.DLQ", {"seq": 1})["message"]
        self.assertEqual(raw["subject"], "dlq.AGENT_INBOX")
        entry = json.loads(base64.b64decode(raw["data"]))
        self.assertEqual((entry["stream"], entry["consumer"], entry["deliveries"]),
                         ("AGENT_INBOX", "agent-demo-task", 5))
        self.assertEqual(base64.b64decode(entry["original_b64"]).decode(), original)
        self.assertEqual(entry["original_subject"], "agent.demo-task.inbox")

    # -- permissions
    def test_2_forwarder_and_backup_roles_are_narrow(self):
        fwd = self.srv.bus("dlq-forwarder")
        for subject in ("agent.demo-task.inbox", "in.web.calum", "sched.x", "audit.gateway",
                        "$JS.API.STREAM.MSG.GET.AUDIT", "$JS.API.STREAM.DELETE.DLQ"):
            fwd.publish(subject, b"x")
            errs = fwd.flush()
            self.assertTrue(errs and "Permissions Violation" in errs[0], subject)
        fwd.close()
        bk = self.srv.bus("backup")
        for subject in ("agent.demo-task.inbox", "in.web.calum", "dlq.x",
                        "$JS.API.STREAM.MSG.GET.INBOUND", "$JS.API.STREAM.DELETE.INBOUND",
                        "$JS.API.STREAM.RESTORE.X", "$JS.API.CONSUMER.MSG.NEXT.AGENT_INBOX.x"):
            bk.publish(subject, b"x")
            errs = bk.flush()
            self.assertTrue(errs and "Permissions Violation" in errs[0], subject)
        bk.subscribe("in.>")
        errs = bk.flush()
        self.assertTrue(errs and "Permissions Violation" in errs[0])
        bk.close()

    # -- configuration and state record
    def run_backup(self, out_dir):
        key = os.path.join(self.tmp, "backup.pem")
        with open(key, "wb") as fh:
            fh.write(pem_for(seed_for("backup")))
        env = dict(os.environ, NATS_URL=self.srv.url, KEY_PATH=key, OUT_DIR=out_dir,
                   KEEP="2", PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, os.path.join(HERE, "bus-backup.py"), "backup"],
                              env=env, capture_output=True, text=True, timeout=120)

    def test_3_backup_records_config_and_state_only(self):
        gw = self.srv.bus("gateway")
        marker = "CHAT-TEXT-MARKER-" + os.urandom(8).hex()
        for i in range(5):
            ack = json.loads(gw.request("in.web.calum",
                                        json.dumps({"i": i, "text": marker}), timeout=5))
            self.assertEqual(ack["stream"], "INBOUND")
        gw.close()
        out = os.path.join(self.tmp, "backup")
        r = self.run_backup(out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(out, "last-ok")) as fh:
            stamp = fh.read().strip()
        with open(os.path.join(out, stamp, "bus-state.json")) as fh:
            raw = fh.read()
        self.assertNotIn(marker, raw)
        self.assertNotIn(base64.b64encode(marker.encode()).decode()[:20], raw)
        self.assertNotIn(marker, r.stdout + r.stderr)
        record = json.loads(raw)
        expected = {s["name"] for s in ra.bus_config(self.registry)["streams"]}
        self.assertEqual(set(record["streams"]), expected)
        self.assertEqual(record["streams"]["INBOUND"]["state"]["messages"], 5)
        self.assertEqual(record["streams"]["INBOUND"]["config"]["max_age"],
                         7 * 86400 * 10**9)
        self.assertIn("agent-demo-task", record["streams"]["AGENT_INBOX"]["consumers"])
        self.assertIn("dlq-forwarder", record["streams"]["ADVISORIES"]["consumers"])
        self.assertTrue(all("message" not in k for s in record["streams"].values() for k in s))
        for _ in range(3):  # KEEP=2 keeps the two newest sets
            time.sleep(1.1)
            self.assertEqual(self.run_backup(out).returncode, 0)
        self.assertEqual(len([d for d in os.listdir(out) if d[:1].isdigit()]), 2)

    def test_4_backup_user_cannot_read_or_snapshot(self):
        bk = self.srv.bus("backup")
        for subject in ("$JS.API.STREAM.SNAPSHOT.INBOUND", "$JS.API.STREAM.MSG.GET.INBOUND",
                        "$JS.API.DIRECT.GET.KV_routing", "$JS.API.STREAM.RESTORE.X",
                        "$JS.API.STREAM.DELETE.INBOUND", "$JS.API.CONSUMER.MSG.NEXT.INBOUND.x",
                        "$JS.SNAPSHOT.ACK.X.y.1.1"):
            bk.publish(subject, b"x")
            errs = bk.flush()
            self.assertTrue(errs and "Permissions Violation" in errs[0], subject)
        bk.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
