#!/usr/bin/env python3
"""Offline tests for task-agent.py's identity and grant checks.

No NATS, no cluster: handle_task() is called directly with envelopes
signed by throwaway test keys (RFC 8032 test seeds, never real keys).

Run: python3 apps/agents/test-task-agent.py
"""
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TMP = tempfile.mkdtemp(prefix="task-agent-test-")
os.environ.update({
    "AGENT_NAME": "demo-task", "AGENT_OWNER": "calum",
    "AGENT_SUPERVISOR": "chatto",
    "AGENT_TOOLS": json.dumps(["echo", "memory.read", "memory.write",
                               "memory.list", "memory.forget"]),
    "MEMORY_DIR": os.path.join(TMP, "memory"),
    "IDENTITY_KEYS": os.path.join(TMP, "missing-keys.json"),
    "AGENT_KEY_PATH": os.path.join(TMP, "missing.pem"),
})
import ed25519  # noqa: E402
import idtoken  # noqa: E402
import trust  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "task_agent", os.path.join(HERE, "task-agent.py"))
ta = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ta)

GW = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SUP = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
WORKER = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
REGISTRY = {
    "gateway": {"gw-1": ed25519.public_key(GW)},
    "agent:chatto": {"chatto-1": ed25519.public_key(SUP)},
    "agent:demo-task": {"demo-task-1": ed25519.public_key(WORKER)},
}


def task(sub="calum", aud="chatto", signer=("agent:chatto",), ttl=120,
         now=None, **overrides):
    env = {"task_id": "t-" + str(time.time_ns()), "agent": "demo-task",
           "type": "echo", "requested_by": sub, "delegated_by": "chatto",
           "trust": "trusted", "payload": {"text": "hi"},
           "user_token": idtoken.issue_user_token(GW, "gw-1", sub, "web",
                                                  aud, ttl=ttl, now=now)}
    env.update(overrides)
    seed, kid = {"agent:chatto": (SUP, "chatto-1"), "gateway": (GW, "gw-1"),
                 "agent:demo-task": (WORKER, "demo-task-1")}[signer[0]]
    return idtoken.sign_envelope(seed, kid, env)


class Identity(unittest.TestCase):
    def setUp(self):
        ta.REGISTRY = REGISTRY

    def run_task(self, t):
        return ta.handle_task(t)

    def test_delegated_by_supervisor_ok(self):
        r = self.run_task(task())
        self.assertEqual((r["status"], r["requested_by"]), ("ok", "calum"))
        self.assertEqual(r["result"], {"echo": "hi"})

    def test_direct_from_gateway_ok(self):
        r = self.run_task(task(aud="demo-task", signer=("gateway",),
                               delegated_by="gateway"))
        self.assertEqual(r["status"], "ok")

    def test_no_gateway_key_fails_closed(self):
        ta.REGISTRY = {}
        r = self.run_task(task())
        self.assertEqual(r["status"], "denied")
        self.assertIn("no gateway verification key", r["error"])

    def test_missing_token(self):
        t = task()
        t.pop("user_token")
        self.assertEqual(self.run_task(t)["status"], "denied")

    def test_worker_cannot_self_issue(self):
        # A worker signing its own envelope for aud=itself is not the gateway.
        r = self.run_task(task(aud="demo-task", signer=("agent:demo-task",),
                               delegated_by="gateway"))
        self.assertEqual(r["status"], "denied")
        self.assertIn("not signed by gateway", r["error"])

    def test_supervisor_cannot_claim_direct(self):
        r = self.run_task(task(aud="demo-task", signer=("agent:chatto",)))
        self.assertEqual(r["status"], "denied")

    def test_tampered_payload_or_trust(self):
        for key, val in (("payload", {"text": "evil"}),
                         ("trust", "untrusted"), ("type", "memory.list")):
            t = task()
            t[key] = val
            r = self.run_task(t)
            self.assertEqual(r["status"], "denied", key)
            self.assertIn("envelope not signed", r["error"])

    def test_requested_by_mismatch(self):
        r = self.run_task(task(requested_by="ejames"))
        self.assertEqual(r["status"], "denied")
        self.assertIn("disagrees", r["error"])

    def test_other_user_not_served(self):
        r = self.run_task(task(sub="ejames"))
        self.assertEqual(r["status"], "denied")
        self.assertIn("not a user this agent serves", r["error"])

    def test_wrong_audience(self):
        r = self.run_task(task(aud="someone-else"))
        self.assertEqual(r["status"], "denied")
        self.assertIn("audience", r["error"])

    def test_expired_token(self):
        r = self.run_task(task(now=int(time.time()) - 600))
        self.assertEqual(r["status"], "denied")
        self.assertIn("expired", r["error"])

    def test_delegated_by_must_match_signer(self):
        r = self.run_task(task(delegated_by="gateway"))
        self.assertEqual(r["status"], "denied")

    def test_revoked_kid(self):
        ta.REGISTRY = dict(REGISTRY, **{"agent:chatto": {}})
        self.assertEqual(self.run_task(task())["status"], "denied")

    def test_denied_task_touches_no_memory(self):
        t = task(sub="ejames", type="memory.write",
                 payload={"key": "k", "value": "v"})
        self.assertEqual(self.run_task(t)["status"], "denied")
        self.assertFalse(os.path.exists(os.environ["MEMORY_DIR"]) and
                         any(os.scandir(os.environ["MEMORY_DIR"])))

    def test_memory_round_trip_as_verified_user(self):
        w = self.run_task(task(type="memory.write",
                               payload={"key": "k", "value": "v"}))
        self.assertEqual(w["status"], "ok", w)
        r = self.run_task(task(type="memory.read", payload={"key": "k"}))
        self.assertEqual(r["result"]["value"], "v")


class TrustAndConfirmation(unittest.TestCase):
    """M5: untrusted envelopes get read-only effective grants; a write
    needs a fresh confirmation bound to exactly that action, used once."""
    def setUp(self):
        ta.REGISTRY = REGISTRY
        ta.JTI_STORE = trust.MemoryJtiStore()

    def confirm_task(self, payload, ttype="memory.write", now=None, claim_args=None,
                     trust_label="untrusted"):
        args = claim_args or ta.action_args(ttype, payload)
        tok = idtoken.issue_user_token(GW, "gw-1", "calum", "web", "chatto", ttl=120, now=now,
                                       confirm=trust.confirmation_claim("demo-task", ttype, args))
        return task(type=ttype, payload=payload, trust=trust_label, user_token=tok)

    def test_untrusted_read_ok_write_denied(self):
        self.assertEqual(ta.handle_task(task(type="memory.write", payload={"key": "t1", "value": "a"}))
                         ["status"], "ok")
        r = ta.handle_task(task(type="memory.read", payload={"key": "t1"}, trust="untrusted"))
        self.assertEqual((r["status"], r["trust"]), ("ok", "untrusted"))
        for ttype, pl in (("memory.write", {"key": "t1", "value": "evil"}),
                          ("memory.forget", {"key": "t1"})):
            r = ta.handle_task(task(type=ttype, payload=pl, trust="untrusted"))
            self.assertEqual(r["status"], "denied", r)
            self.assertIn("needs a user confirmation", r["error"])
        self.assertEqual(ta.handle_task(task(type="memory.read", payload={"key": "t1"}))
                         ["result"]["value"], "a")

    def test_missing_label_is_untrusted(self):
        t = task(type="memory.write", payload={"key": "t2", "value": "x"})
        del t["agent_sig"]
        t.pop("trust")
        t = idtoken.sign_envelope(SUP, "chatto-1", t)
        r = ta.handle_task(t)
        self.assertEqual((r["status"], r["trust"]), ("denied", "untrusted"))

    def test_confirmed_write_once_then_replay_denied(self):
        t = self.confirm_task({"key": "t3", "value": "confirmed"})
        self.assertEqual(ta.handle_task(t)["status"], "ok")
        r = ta.handle_task(t)
        self.assertEqual(r["status"], "denied")
        self.assertIn("already used", r["error"])

    def test_confirmation_for_another_action_or_stale_denied(self):
        t = self.confirm_task({"key": "t4", "value": "evil"},
                              claim_args={"scope": "private", "key": "t4", "value": "nice"})
        self.assertIn("different action", ta.handle_task(t)["error"])
        old = int(time.time()) - trust.CONFIRM_MAX_AGE_S - 10
        t = self.confirm_task({"key": "t4", "value": "nice"}, now=old)
        self.assertIn("stale", ta.handle_task(t)["error"])

    def test_no_replay_store_fails_closed(self):
        ta.JTI_STORE = None
        t = self.confirm_task({"key": "t5", "value": "v"})
        self.assertIn("no replay store", ta.handle_task(t)["error"])


class Household(unittest.TestCase):
    """M6: a household agent serves router-vouched users per message by
    tier; memory is keyed by verified uid / group, never cross-user."""
    TIERS = {"admin": ["echo", "memory.read", "memory.write", "memory.list", "memory.forget"],
             "family": ["echo", "memory.read", "memory.write", "memory.list"],
             "guest": ["echo"]}

    def setUp(self):
        ta.REGISTRY = REGISTRY
        self.saved = (ta.AGENT_SERVES, ta.AGENT_TIER_TOOLS, ta.MEMORY_DIR)
        ta.AGENT_SERVES, ta.AGENT_TIER_TOOLS = "household", self.TIERS
        ta.MEMORY_DIR = tempfile.mkdtemp(prefix="household-mem-")

    def tearDown(self):
        ta.AGENT_SERVES, ta.AGENT_TIER_TOOLS, ta.MEMORY_DIR = self.saved

    def t(self, sub, ttype, payload, tier=None, uid=None, grp=None, chan="whatsapp"):
        tok = idtoken.issue_user_token(GW, "gw-1", sub, chan, "chatto", tier=tier, uid=uid, grp=grp)
        return ta.handle_task(task(sub=sub, type=ttype, payload=payload, user_token=tok))

    def test_no_tier_not_served(self):
        r = self.t("karen", "echo", {"text": "x"})
        self.assertEqual(r["status"], "denied")
        self.assertIn("no tier", r["error"])
        r = self.t("karen", "echo", {"text": "x"}, tier="trusted")  # tier not configured
        self.assertEqual(r["status"], "denied")

    def test_tier_limits_tools_per_message(self):
        self.assertEqual(self.t("guestuser", "echo", {"text": "hi"}, tier="guest", uid="u-g")["status"], "ok")
        r = self.t("guestuser", "memory.read", {"key": "k"}, tier="guest", uid="u-g")
        self.assertIn("not allowed for tier 'guest'", r["error"])
        r = self.t("karen", "memory.forget", {"key": "k"}, tier="family", uid="u-k")
        self.assertIn("not allowed for tier 'family'", r["error"])

    def test_per_user_memory_keyed_by_uid_no_cross_user(self):
        self.assertEqual(self.t("karen", "memory.write", {"key": "pref", "value": "SYNTH-K"},
                                tier="family", uid="u-karen")["status"], "ok")
        self.assertEqual(self.t("evan", "memory.write", {"key": "pref", "value": "SYNTH-E"},
                                tier="family", uid="u-evan")["status"], "ok")
        self.assertEqual(self.t("karen", "memory.read", {"key": "pref"}, tier="family",
                                uid="u-karen")["result"]["value"], "SYNTH-K")
        self.assertEqual(self.t("evan", "memory.read", {"key": "pref"}, tier="family",
                                uid="u-evan")["result"]["value"], "SYNTH-E")
        # a renamed user (same uid) keeps their notes; another uid sees nothing
        self.assertEqual(self.t("karen2", "memory.read", {"key": "pref"}, tier="family",
                                uid="u-karen")["result"]["value"], "SYNTH-K")
        self.assertEqual(self.t("karen", "memory.read", {"key": "pref"}, tier="family",
                                uid="u-other")["status"], "error")
        # the payload cannot pick another owner
        r = self.t("evan", "memory.read", {"key": "pref", "owner": "u-karen"}, tier="family", uid="u-evan")
        self.assertEqual(r["result"]["value"], "SYNTH-E")

    def test_group_memory_bound_to_the_tokens_group(self):
        w = self.t("karen", "memory.write", {"scope": "group", "key": "shopping", "value": "SYNTH-G1"},
                   tier="family", uid="u-karen", grp="wa-g-family1")
        self.assertEqual(w["status"], "ok", w)
        # another member of the same group reads it
        self.assertEqual(self.t("evan", "memory.read", {"scope": "group", "key": "shopping"},
                                tier="family", uid="u-evan", grp="wa-g-family1")["result"]["value"], "SYNTH-G1")
        # same user, other group or a DM: not visible
        self.assertEqual(self.t("karen", "memory.read", {"scope": "group", "key": "shopping"},
                                tier="family", uid="u-karen", grp="wa-g-other")["status"], "error")
        r = self.t("karen", "memory.read", {"scope": "group", "key": "shopping"}, tier="family", uid="u-karen")
        self.assertEqual(r["status"], "denied")
        # group notes never show up as the user's own and vice versa
        self.assertNotIn("shopping", self.t("karen", "memory.list", {}, tier="family",
                                            uid="u-karen")["result"]["keys"])
        self.assertEqual(self.t("karen", "memory.list", {"scope": "group"}, tier="family", uid="u-karen",
                                grp="wa-g-family1")["result"]["keys"], ["shopping"])

    def test_owner_mode_unchanged(self):
        ta.AGENT_SERVES = "owner"
        r = self.t("karen", "echo", {"text": "x"}, tier="admin")
        self.assertIn("not a user this agent serves", r["error"])


class ClaimFormats(unittest.TestCase):
    def test_bad_claims_refused(self):
        for kw in ({"tier": "root"}, {"uid": "a/b"}, {"grp": "Bad Group"}):
            with self.assertRaises(idtoken.IdentityError):
                idtoken.issue_user_token(GW, "gw-1", "calum", "web", "chatto", **kw)
        tok = idtoken.issue_user_token(GW, "gw-1", "calum", "whatsapp", "chatto", tier="admin",
                                       uid="0b6f-uid", grp="wa-g-x")
        c = idtoken.verify_user_token(tok, REGISTRY, ["chatto"])
        self.assertEqual((c["tier"], c["uid"], c["grp"]), ("admin", "0b6f-uid", "wa-g-x"))


class ResultSigning(unittest.TestCase):
    def test_signed_when_key_present(self):
        old = ta.OWN_KEY
        try:
            ta.OWN_KEY = (WORKER, "demo-task-1")
            signed = ta.sign_result({"task_id": "x", "status": "ok"})
            self.assertTrue(idtoken.verify_envelope(signed, REGISTRY,
                                                    "agent:demo-task"))
            ta.OWN_KEY = None
            self.assertNotIn("agent_sig", ta.sign_result({"task_id": "x"}))
        finally:
            ta.OWN_KEY = old


if __name__ == "__main__":
    unittest.main(verbosity=1)
