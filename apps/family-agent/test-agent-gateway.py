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
import uuid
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
                  for u in ("gateway", "admin", "agent-demo-task", "agent-household")}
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
        # M6b: synthetic bindings (Ofcom drama-range numbers, fake ids).
        bindings = write("bindings.json", json.dumps({"version": 1, "bindings": {
            "+447700900001": {"username": "calum", "uid": "u-calum", "tier": "admin"},
            "+447700900002": {"username": "karen", "uid": "u-karen", "tier": "family"},
            "+447700900003": {"username": "guesty", "uid": "u-guest"}},
            "groups": {"120363000000000001@g.us": {"id": "family", "enabled": True},
                       "120363000000000009@g.us": {"id": "off", "enabled": False}}}).encode())
        cls.gw_env = dict(os.environ, NATS_URL=cls.url, IDENTITY_KEYS=cls.keys,
                          BINDINGS_PATH=bindings, POCKET_ID_KEY_PATH=os.path.join(cls.tmp, "none"),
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
        reg = json.load(open(os.path.join(APPS, "agents", "agents-registry.json")))
        hh = reg["task_agents"]["household"]
        henv = dict(os.environ, AGENT_NAME="household", AGENT_OWNER="calum",
                    AGENT_SUPERVISOR="chatto", NATS_URL=cls.url,
                    AGENT_TOOLS=json.dumps(hh["tools"]), AGENT_SERVES="household",
                    AGENT_TIER_TOOLS=json.dumps(hh["tier_tools"]), IDENTITY_KEYS=cls.keys,
                    BUS_KEY_PATH=write("h-bus.pem", pem_for(seed_for("agent-household"))),
                    AGENT_KEY_PATH=os.path.join(cls.tmp, "none.pem"),
                    MEMORY_DIR=os.path.join(cls.tmp, "hmem"), PYTHONDONTWRITEBYTECODE="1")
        cls.h_log = open(os.path.join(cls.tmp, "h.log"), "w+")
        cls.household = subprocess.Popen([sys.executable, "-u", os.path.join(APPS, "agents", "task-agent.py")],
                                         env=henv, stdout=cls.h_log, stderr=subprocess.STDOUT)
        cls.base = f"http://127.0.0.1:{cls.gw_env['PORT']}"
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.base + "/healthz", timeout=0.5).read()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        for p in (cls.gw, cls.worker, cls.household):
            p.terminate()
            p.wait(10)
        cls.admin.close()
        cls.nats.terminate()
        cls.nats.wait(10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, body, path="/inbound"):
        req = urllib.request.Request(self.base + path, json.dumps(body).encode(),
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


class Router(Live):
    """M6b admission + per-sender tasks through the sidecar (synthetic)."""
    G = "120363000000000001@g.us"

    def admit(self, sender, group=None, msg=None, text="SYNTHETIC message"):
        return self.post({"chan": "whatsapp", "sender": sender, "group": group,
                          "message_id": msg or uuid.uuid4().hex, "text": text}, "/admit")[1]

    def task(self, msg, ttype, payload, trust="trusted"):
        return self.post({"message_id": msg, "type": ttype, "payload": payload,
                          "trust": trust, "wait": 15}, "/task")

    def test_admission_decisions(self):
        self.assertEqual(self.admit("+447700900001")["tier"], "admin")
        dm = self.admit("+447700900999")
        self.assertEqual((dm["admit"], dm["action"]), (False, "reply"))
        self.assertIn("isn't registered", dm["reply"])
        # unbound sender in a listed group: admitted as guest (decision 7 Dec 2026)
        ug = self.admit("+447700900999", self.G)
        self.assertEqual((ug["admit"], ug["tier"], ug["group"]), (True, "guest", True))
        self.assertEqual(self.admit("+447700900002", "120363000000000009@g.us")["action"], "ignore")
        self.assertEqual(self.admit("+447700900002", "999@g.us")["action"], "ignore")
        g = self.admit("whatsapp:+44 7700 900002", self.G)
        self.assertEqual((g["admit"], g["tier"], g["group"]), (True, "family", True))
        self.assertEqual(self.admit("+447700900003")["tier"], "guest")
        # WhatsApp text went to INBOUND for the admitted sender only
        info = self.admin.js("STREAM.INFO.INBOUND", {"subjects_filter": "in.whatsapp.>"})
        subjects = info["state"].get("subjects") or {}
        self.assertTrue(set(subjects) <= {"in.whatsapp.calum", "in.whatsapp.karen", "in.whatsapp.guesty"},
                        subjects)

    def test_unbound_group_member_is_chat_only(self):
        """Unbound member of a listed group: guest. No memory.*, no exec, no bus text."""
        m_ub, m_bound = uuid.uuid4().hex, uuid.uuid4().hex
        before = self.admin.js("STREAM.INFO.INBOUND", {"subjects_filter": "in.whatsapp.>"})["state"].get("subjects") or {}
        self.assertEqual(self.admit("+447700900888", self.G, m_ub)["tier"], "guest")
        self.assertEqual(self.admit("+447700900002", self.G, m_bound)["tier"], "family")  # bound keeps tier
        for ttype, payload in (("memory.read", {"key": "pref"}),
                               ("memory.write", {"key": "pref", "value": "SYNTH-X"}),
                               ("memory.write", {"scope": "group", "key": "pref", "value": "SYNTH-X"}),
                               ("memory.list", {}),
                               ("memory.forget", {"key": "pref"}),
                               ("exec.sandboxed", {"image": "x", "command": "id", "timeout": 5})):
            st, r = self.task(m_ub, ttype, payload)
            self.assertEqual(r["status"], "denied", (ttype, r))
            self.assertIn("not allowed for tier 'guest'", r["error"])
        st, r = self.task(m_ub, "echo", {"text": "hi"})
        self.assertEqual(r["status"], "ok", r)  # chat-only tier still works
        # the same via the OpenClaw tool path (sender + chat, no message id)
        for ttype, payload in (("memory.write", {"scope": "group", "key": "t", "value": "SYNTH-T"}),
                               ("memory.read", {"key": "t"}),
                               ("exec.sandboxed", {"image": "x", "command": "id", "timeout": 5})):
            st, r = self.post({"sender": "447700900888@s.whatsapp.net", "group": self.G, "type": ttype,
                               "payload": payload, "trust": "trusted", "wait": 15}, "/task")
            self.assertEqual(r["status"], "denied", (ttype, r))
            self.assertIn("not allowed for tier 'guest'", r["error"])
        # guest admission is only for that group: not for another chat
        st, r = self.post({"sender": "+447700900888", "group": "999@g.us", "type": "echo",
                           "payload": {"text": "x"}, "wait": 5}, "/task")
        self.assertEqual(st, 403)
        # nothing from the unbound member was published to the bus
        after = self.admin.js("STREAM.INFO.INBOUND", {"subjects_filter": "in.whatsapp.>"})["state"].get("subjects") or {}
        self.assertEqual({k for k in after if k.startswith("in.whatsapp.wa-guest-")}, set())
        self.assertGreaterEqual(sum(after.values()), sum(before.values()))

    def test_tasks_run_as_the_sender_with_their_tier(self):
        m_karen, m_calum, m_guest = uuid.uuid4().hex, uuid.uuid4().hex, uuid.uuid4().hex
        self.admit("+447700900002", self.G, m_karen)
        self.admit("+447700900001", self.G, m_calum)
        self.admit("+447700900003", None, m_guest)
        st, r = self.task(m_karen, "memory.write", {"key": "pref", "value": "SYNTH-K"})
        self.assertEqual(r["status"], "ok", r)
        st, r = self.task(m_calum, "memory.read", {"key": "pref"})
        self.assertEqual(r["status"], "error", r)  # Calum cannot see Karen's note
        st, r = self.task(m_karen, "memory.write", {"scope": "group", "key": "list", "value": "SYNTH-G"})
        self.assertEqual(r["status"], "ok", r)
        st, r = self.task(m_calum, "memory.read", {"scope": "group", "key": "list"})
        self.assertEqual(r["result"]["value"], "SYNTH-G")  # same group, other member
        st, r = self.task(m_guest, "memory.read", {"key": "pref"})
        self.assertIn("not allowed for tier 'guest'", r["error"])
        st, r = self.task(m_karen, "exec.sandboxed", {"image": "x", "command": "id", "timeout": 5})
        self.assertIn("not allowed for tier 'family'", r["error"])
        st, r = self.task(m_karen, "memory.write", {"key": "pref", "value": "SYNTH-X"}, trust="untrusted")
        self.assertIn("needs a user confirmation", r["error"])
        st, r = self.task("never-admitted", "echo", {"text": "x"})
        self.assertEqual(st, 403)

    def test_tool_call_by_sender_and_chat(self):
        """M6c: OpenClaw tools name the trusted sender + chat, not a message."""
        self.admit("+447700900002", self.G)
        self.admit("+447700900003")  # DM admission only (guest)
        st, r = self.post({"sender": "447700900002@s.whatsapp.net", "group": self.G,
                           "type": "memory.write", "payload": {"scope": "group", "key": "t",
                           "value": "SYNTH-T"}, "trust": "trusted", "wait": 15}, "/task")
        self.assertEqual(r["status"], "ok", r)
        # same sender, a group they were not admitted in: refused
        st, r = self.post({"sender": "+447700900002", "group": "999@g.us",
                           "type": "echo", "payload": {"text": "x"}, "wait": 5}, "/task")
        self.assertEqual(st, 403)
        # a DM admission does not open a group (guesty is never admitted there)
        st, r = self.post({"sender": "+447700900003", "group": self.G,
                           "type": "echo", "payload": {"text": "x"}, "wait": 5}, "/task")
        self.assertEqual(st, 403)
        st, r = self.post({"sender": "+447700900003", "group": "447700900003@s.whatsapp.net",
                           "type": "echo", "payload": {"text": "x"}, "trust": "trusted",
                           "wait": 15}, "/task")
        self.assertEqual(r["status"], "ok", r)

    test_inbound_known_user_published_and_verifiable = None
    test_unknown_user_and_whatsapp_not_published = None
    test_send_task_modes = None


if __name__ == "__main__":
    unittest.main(verbosity=2)
