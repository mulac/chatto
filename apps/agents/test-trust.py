#!/usr/bin/env python3
"""Tests for trust.py (M5 trust labels and write confirmations).

Offline: labels, effective grants, action binding, freshness, single use
(in-memory store). Live (skipped without nats-server via $NATS_SERVER or
PATH): KvJtiStore against a throwaway server with the rendered bus config,
an agent's own nkey: first use stored, second refused, a purge/rollup or a
delete by the agent does not make a jti reusable.

Run: NATS_SERVER=/path/to/nats-server python3 apps/agents/test-trust.py
"""
import importlib.util
import os
import sys
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import trust  # noqa: E402

AG = "demo-task"
ARGS = {"scope": "private", "key": "k", "value": "v"}


def claims(confirm=None, iat=None, jti=None):
    now = int(time.time())
    c = {"sub": "calum", "iat": iat or now, "exp": (iat or now) + 300,
         "jti": jti or str(uuid.uuid4())}
    if confirm is not None:
        c["confirm"] = confirm
    return c


class Offline(unittest.TestCase):
    def test_labels_fail_closed(self):
        self.assertEqual(trust.label({"trust": "trusted"}), "trusted")
        for env in ({}, {"trust": None}, {"trust": "Trusted"}, {"trust": "untrusted"}, None, []):
            self.assertEqual(trust.label(env), "untrusted")
        self.assertEqual(trust.combine("trusted", "untrusted"), "untrusted")
        self.assertEqual(trust.combine(), "untrusted")

    def test_untrusted_is_read_only(self):
        tools = ["echo", "memory.read", "memory.write", "memory.forget", "exec.sandboxed"]
        self.assertEqual(trust.effective_tools(tools, "trusted"), tools)
        self.assertEqual(trust.effective_tools(tools, "untrusted"), ["echo", "memory.read"])

    def test_read_and_trusted_need_nothing(self):
        self.assertEqual(trust.authorize("memory.read", "untrusted", {}, AG, {}, None), "read")
        self.assertEqual(trust.authorize("memory.write", "trusted", {}, AG, ARGS, None), "trusted")

    def test_confirmation_bound_fresh_single_use(self):
        store = trust.MemoryJtiStore()
        ok = claims(trust.confirmation_claim(AG, "memory.write", ARGS))
        with self.assertRaisesRegex(trust.TrustError, "needs a user confirmation"):
            trust.authorize("memory.write", "untrusted", claims(), AG, ARGS, store)
        with self.assertRaisesRegex(trust.TrustError, "needs a user confirmation"):
            trust.authorize("memory.write", "untrusted", claims(True), AG, ARGS, store)
        for agent, tool, args in ((AG, "memory.write", {**ARGS, "value": "w"}),
                                  ("other", "memory.write", ARGS),
                                  (AG, "memory.forget", ARGS)):
            with self.assertRaisesRegex(trust.TrustError, "different action"):
                trust.authorize(tool, "untrusted", ok, agent, args, store)
        stale = claims(trust.confirmation_claim(AG, "memory.write", ARGS),
                       iat=int(time.time()) - trust.CONFIRM_MAX_AGE_S - 5)
        with self.assertRaisesRegex(trust.TrustError, "stale"):
            trust.authorize("memory.write", "untrusted", stale, AG, ARGS, store)
        self.assertEqual(trust.authorize("memory.write", "untrusted", ok, AG, ARGS, store),
                         "confirmed")
        with self.assertRaisesRegex(trust.TrustError, "already used"):
            trust.authorize("memory.write", "untrusted", ok, AG, ARGS, store)
        # no store: refuse rather than allow an unrecorded use
        ok2 = claims(trust.confirmation_claim(AG, "memory.write", ARGS))
        with self.assertRaisesRegex(trust.TrustError, "no replay store"):
            trust.authorize("memory.write", "untrusted", ok2, AG, ARGS, None)
        # check-only (consume=False) does not burn the jti
        trust.authorize("memory.write", "untrusted", ok2, AG, ARGS, store, consume=False)
        trust.authorize("memory.write", "untrusted", ok2, AG, ARGS, store)

    def test_hash_is_canonical(self):
        self.assertEqual(trust.action_hash(AG, "t", {"a": 1, "b": 2}),
                         trust.action_hash(AG, "t", {"b": 2, "a": 1}))


class LiveKv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "tjr", os.path.join(HERE, "..", "job-runner", "test-job-runner.py"))
        cls.tjr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tjr)
        if not cls.tjr.ops.find_server():
            raise unittest.SkipTest("no nats-server")
        import tempfile
        cls.tmp = tempfile.mkdtemp(prefix="trust-kv-")
        cls.srv = cls.tjr.Server(cls.tmp)
        admin = cls.srv.bus("admin")
        cls.tjr.bi.ensure(admin, cls.tjr.ra.bus_config(cls.tjr.GRANTS))
        admin.close()

    @classmethod
    def tearDownClass(cls):
        cls.srv.proc.terminate()
        cls.srv.proc.wait(10)
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_kv_single_use(self):
        bus = self.srv.bus("agent-sbx")
        store = trust.KvJtiStore(bus)
        jti = str(uuid.uuid4())
        self.assertTrue(store.consume(jti, 0))
        self.assertFalse(store.consume(jti, 0))
        self.assertTrue(store.consume(str(uuid.uuid4()), 0))
        # The agent tries to free the jti: purge with rollup, then delete
        # via the KV API. Neither may make it reusable.
        hdr = b"NATS/1.0\r\nKV-Operation: PURGE\r\nNats-Rollup: sub\r\n\r\n"
        subj = f"$KV.{trust.JTI_BUCKET}.{jti}"
        bus.sock.sendall(f"HPUB {subj} {len(hdr)} {len(hdr)}\r\n".encode() + hdr + b"\r\n")
        bus.publish(f"$JS.API.STREAM.MSG.DELETE.KV_{trust.JTI_BUCKET}", b'{"seq":1}')
        bus.flush()
        self.assertFalse(trust.KvJtiStore(self.srv.bus("agent-sbx")).consume(jti, 0))
        with self.assertRaises(trust.TrustError):
            store.consume("bad.subject.*", 0)
        bus.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
