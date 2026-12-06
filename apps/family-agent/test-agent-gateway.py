#!/usr/bin/env python3
"""Tests for agent-gateway.py (M4).

Always: the shared modules copied into this directory match their
sources. With a nats-server binary ($NATS_SERVER or PATH): run the
gateway and a demo-task worker against a throwaway local server with
throwaway keys, then check
  - POST /inbound for a known web user stores one signed envelope on
    INBOUND (subject in.web.<user>) whose token verifies with keys.json
    and which carries no message text;
  - unknown users and the whatsapp channel are not published;
  - send-task: signed -> ok; unsigned, no-token, forged, tampered,
    wrong-user -> denied.
No cluster, no secrets.

Run: NATS_SERVER=/path/to/nats-server python3 apps/family-agent/test-agent-gateway.py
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
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.join(HERE, "..")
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


class Copies(unittest.TestCase):
    def test_shared_modules_match_sources(self):
        for name, src in (("busclient.py", "agent-bus"), ("nkeys.py", "agent-bus"),
                          ("ed25519.py", "agents"), ("idtoken.py", "agents")):
            with open(os.path.join(HERE, name), "rb") as a, \
                    open(os.path.join(APPS, src, name), "rb") as b:
                self.assertEqual(a.read(), b.read(), f"{name} differs from apps/{src}")

    def test_gateway_keys_are_a_subset_of_the_agents_copy(self):
        # The gateway only needs its own and the agents' public keys; it
        # does not have to roll when an unrelated principal (job-runner, a
        # new agent) is added. Every principal it does have must match.
        import json as _json
        with open(os.path.join(HERE, "keys.json")) as a, \
                open(os.path.join(APPS, "agents", "keys.json")) as b:
            mine, ref = _json.load(a)["principals"], _json.load(b)["principals"]
        self.assertIn("gateway", mine)
        for principal, keys in mine.items():
            self.assertEqual(keys, ref.get(principal), principal)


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


@unittest.skipUnless(find_server(), "nats-server not available")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ra = _load("render_auth", os.path.join(APPS, "agent-bus", "render-auth.py"))
        bi = _load("bus_init", os.path.join(APPS, "agent-bus", "bus-init.py"))
        cls.tmp = tempfile.mkdtemp(prefix="agent-gateway-test-")
        registry, _ = ra.load()
        public = {u: nkeys.encode_user_public(ed25519.public_key(seed_for(u)))
                  for u in ("gateway", "admin", "agent-demo-task")}
        merge = json.loads(ra.render(registry, public).split("\n", 6)[6]
                           )["spec"]["values"]["config"]["merge"]
        port = free_port()
        conf = dict(merge, port=port,
                    jetstream={"store_dir": os.path.join(cls.tmp, "js")})
        conf_path = os.path.join(cls.tmp, "nats.conf")
        with open(conf_path, "w") as fh:
            json.dump(conf, fh)
        cls.nats = subprocess.Popen([find_server(), "-c", conf_path],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.url = f"nats://127.0.0.1:{port}"
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        cls.admin = busclient.Bus(cls.url, key_pem=pem_for(seed_for("admin")),
                                  inbox_prefix="_INBOX.admin")
        cls.admin.connect()
        bi.ensure(cls.admin, ra.bus_config(registry))
        gw_seed = seed_for("identity gateway")
        cls.keys = os.path.join(cls.tmp, "keys.json")
        with open(cls.keys, "w") as fh:
            json.dump({"version": 1, "principals": {"gateway": [
                idtoken.public_key_entry("gateway-1", ed25519.public_key(gw_seed))]}}, fh)

        def write(name, data):
            path = os.path.join(cls.tmp, name)
            with open(path, "wb") as fh:
                fh.write(data)
            return path
        cls.gw_env = dict(os.environ, NATS_URL=cls.url, IDENTITY_KEYS=cls.keys,
                          BUS_KEY_PATH=write("gw-bus.pem", pem_for(seed_for("gateway"))),
                          SIGNING_KEY_PATH=write("gw-sign.pem", pem_for(gw_seed)),
                          PORT=str(free_port()), PYTHONDONTWRITEBYTECODE="1")
        cls.gw_log = open(os.path.join(cls.tmp, "gw.log"), "w+")
        cls.gw = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, "agent-gateway.py"), "serve"],
                                  env=cls.gw_env, stdout=cls.gw_log, stderr=subprocess.STDOUT)
        wenv = dict(os.environ, AGENT_NAME="demo-task", AGENT_OWNER="calum",
                    AGENT_SUPERVISOR="chatto", NATS_URL=cls.url,
                    AGENT_TOOLS=json.dumps(["echo"]), IDENTITY_KEYS=cls.keys,
                    BUS_KEY_PATH=write("w-bus.pem", pem_for(seed_for("agent-demo-task"))),
                    AGENT_KEY_PATH=os.path.join(cls.tmp, "none.pem"),
                    MEMORY_DIR=os.path.join(cls.tmp, "mem"), PYTHONDONTWRITEBYTECODE="1")
        cls.w_log = open(os.path.join(cls.tmp, "w.log"), "w+")
        cls.worker = subprocess.Popen([sys.executable, "-u", os.path.join(APPS, "agents", "task-agent.py")],
                                      env=wenv, stdout=cls.w_log, stderr=subprocess.STDOUT)
        cls.base = f"http://127.0.0.1:{cls.gw_env['PORT']}"
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.base + "/healthz", timeout=0.5).read()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        for p in (cls.gw, cls.worker):
            p.terminate()
            p.wait(10)
        cls.admin.close()
        cls.nats.terminate()
        cls.nats.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, body):
        req = urllib.request.Request(self.base + "/inbound", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_inbound_known_user_published_and_verifiable(self):
        status, body = self.post({"chan": "web", "username": "calum",
                                  "ref": {"run_id": "r1", "chars": 42, "auth": "web",
                                          "text": "must not be copied"}})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["published"])
        msg = self.admin.js("STREAM.MSG.GET.INBOUND", {"seq": body["seq"]})["message"]
        self.assertEqual(msg["subject"], "in.web.calum")
        env = json.loads(base64.b64decode(msg["data"]))
        self.assertNotIn("text", env["payload"]["ref"])
        claims = idtoken.verify_user_token(env["user_token"], idtoken.load_registry(self.keys), ["chatto"])
        self.assertEqual((claims["sub"], claims["chan"]), ("calum", "web"))
        idtoken.verify_envelope(env, idtoken.load_registry(self.keys), "gateway")
        with urllib.request.urlopen(self.base + "/status", timeout=3) as r:
            st = json.loads(r.read())
        self.assertTrue(st["bus_connected"] and st["signer_ready"])

    def test_unknown_user_and_whatsapp_not_published(self):
        for body in ({"chan": "web", "username": None},
                     {"chan": "web", "username": "someone@example.com"},
                     {"chan": "whatsapp", "username": "calum"}):
            status, out = self.post(body)
            self.assertEqual(status, 422, (body, out))
            self.assertFalse(out["published"])

    def cli(self, mode):
        r = subprocess.run([sys.executable, os.path.join(HERE, "agent-gateway.py"), "send-task",
                            "--agent", "demo-task", "--user", "calum", "--mode", mode,
                            "--wait", "15"], env=self.gw_env, capture_output=True, text=True,
                           timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads(r.stdout)

    def test_send_task_modes(self):
        ok = self.cli("signed")
        self.assertEqual(ok["status"], "ok", ok)
        self.assertTrue(ok["echo_matches"])
        self.assertEqual(ok["stream"], "AGENT_INBOX")
        for mode in ("unsigned", "no-token", "forged", "tampered", "wrong-user"):
            res = self.cli(mode)
            self.assertEqual(res["status"], "denied", res)


if __name__ == "__main__":
    unittest.main(verbosity=2)
