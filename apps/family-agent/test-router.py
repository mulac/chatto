#!/usr/bin/env python3
"""Offline tests for router.py (M6b): bindings parsing, tiers from Pocket ID
groups via a fake read API, cache and fail-closed fallbacks. Synthetic data
only (Ofcom drama-range numbers, fake ids)."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import router  # noqa: E402

TIERS = json.load(open(os.path.join(HERE, "tiers.json")))
SEEN = []


class FakePocket(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SEEN.append((self.path, self.headers.get("X-API-KEY")))
        if self.headers.get("X-API-KEY") != "test-read-key":
            self.send_response(401); self.end_headers(); return
        if self.path.startswith("/api/users?search=karen"):
            body = {"data": [{"id": "u-karen", "username": "karen"}, {"id": "u-k2", "username": "karen2"}]}
        elif self.path == "/api/users/u-karen/groups":
            body = [{"name": "family"}, {"name": "chat"}]
        elif self.path == "/api/users/u-calum/groups":
            body = [{"name": "homelab-admins"}]
        else:
            self.send_response(404); self.end_headers(); return
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)


def idtoken_username_re():
    import idtoken  # same rule the token issuer enforces for `sub`
    return idtoken.USERNAME_RE.pattern


class RouterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakePocket)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        fd, cls.path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump({"version": 1, "bindings": {
                "+447700900001": {"username": "calum", "uid": "u-calum"},
                "+447700900002": {"username": "karen", "tier": "family"},
                "+447700900004": {"username": "BAD NAME"},
                "+447700900005": {"username": "dup1"}, "447700900005": {"username": "dup2"}},
                "groups": {"1203@g.us": {"id": "family", "enabled": True},
                           "not-a-group": {"id": "x", "enabled": True},
                           "1209@g.us": {"id": "Bad Id", "enabled": True}}}, fh)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        os.remove(cls.path)

    def test_config_rules(self):
        users, groups = router.load_config(self.path)
        self.assertEqual(sorted(users), ["+447700900001", "+447700900002"])
        self.assertEqual(groups, {"1203@g.us": "wa-g-family"})
        self.assertEqual(router.load_config("/nonexistent"), ({}, {}))

    def test_tier_priority(self):
        self.assertEqual(router.tier_from_groups(["family", "homelab-admins"], TIERS), "admin")
        self.assertEqual(router.tier_from_groups(["family"], TIERS), "trusted")
        self.assertEqual(router.tier_from_groups(["chat"], TIERS), "guest")
        self.assertEqual(router.tier_from_groups(["random"], TIERS), "guest")

    def test_pocket_lookup_and_fallbacks(self):
        p = router.PocketIdTiers(self.url, "test-read-key", TIERS)
        r = router.Router(self.path, TIERS, p)
        self.assertEqual(r.decide("whatsapp", "+447700900001")["tier"], "admin")      # by uid
        self.assertEqual(r.decide("whatsapp", "+447700900002")["tier"], "trusted")    # by search
        p.key = "wrong"  # lookup now fails: cached tier stays, never escalates
        self.assertEqual(r.decide("whatsapp", "+447700900002")["tier"], "trusted")
        p.cache.clear()
        self.assertEqual(r.decide("whatsapp", "+447700900002")["tier"], "family")     # binding fallback
        self.assertEqual(r.decide("whatsapp", "+447700900001")["tier"], "guest")      # no fallback
        self.assertTrue(all(k in ("test-read-key", "wrong") for _, k in SEEN))

    def test_decisions(self):
        r = router.Router(self.path, TIERS, None)
        self.assertEqual(r.decide("whatsapp", "+447700900999")["action"], "reply")
        # unbound group sender in a listed group: admitted as GUEST (chat only)
        gst = r.decide("whatsapp", "+447700900999", "1203@g.us")
        self.assertEqual((gst["admit"], gst["tier"], gst["grp"], gst["uid"], gst["bound"]),
                         (True, "guest", "wa-g-family", None, False))
        self.assertTrue(gst["username"].startswith("wa-guest-"))
        self.assertRegex(gst["username"], idtoken_username_re())
        self.assertEqual(r.decide("whatsapp", "+447700900002", "9@g.us")["action"], "ignore")
        d = r.decide("whatsapp", "447700900002@s.whatsapp.net", "1203@g.us")
        self.assertEqual((d["username"], d["grp"], d["tier"]), ("karen", "wa-g-family", "family"))
        self.assertFalse(r.decide("web", "+447700900002")["admit"])
        lf = router.log_fields(d, "+447700900002", "1203@g.us")
        self.assertNotIn("karen", json.dumps(lf))
        self.assertNotIn("447700900002", json.dumps(lf))
        lg = router.log_fields(gst, "+447700900999", "1203@g.us")
        self.assertNotIn("447700900999", json.dumps(lg))
        self.assertEqual((lg["tier"], lg["bound"]), ("guest", False))

    def test_unbound_group_sender_is_guest_never_more(self):
        """Decision 7 Dec 2026 (t432u/t433u): anyone in a listed group can chat, nothing else."""
        # Pocket ID would say admin for the bound number; the unbound one never gets a lookup
        p = router.PocketIdTiers(self.url, "test-read-key", TIERS)
        r = router.Router(self.path, TIERS, p)
        SEEN.clear()
        for sender in ("+447700900999", "447700900998@s.whatsapp.net", "whatsapp:+44 7700 900997", "123456789@lid"):
            d = r.decide("whatsapp", sender, "1203@g.us")
            self.assertEqual((d["admit"], d["tier"], d["uid"]), (True, "guest", None), sender)
            self.assertFalse(d["bound"])
        self.assertEqual(SEEN, [])  # no Pocket ID lookup for unbound senders
        # a bound sender keeps their per-person tier in the same group and in DMs
        self.assertEqual(r.decide("whatsapp", "+447700900001", "1203@g.us")["tier"], "admin")
        self.assertEqual(r.decide("whatsapp", "+447700900002", "1203@g.us")["tier"], "trusted")
        self.assertEqual(r.decide("whatsapp", "+447700900001")["tier"], "admin")
        self.assertTrue(r.decide("whatsapp", "+447700900001", "1203@g.us")["bound"])
        # the guest subject is stable per sender, differs between senders, never holds the number
        a1 = r.decide("whatsapp", "+447700900999", "1203@g.us")["username"]
        a2 = r.decide("whatsapp", "447700900999@s.whatsapp.net", "1203@g.us")["username"]
        b = r.decide("whatsapp", "+447700900998", "1203@g.us")["username"]
        self.assertEqual(a1, a2)
        self.assertNotEqual(a1, b)
        self.assertNotIn("447700900999", a1)
        # a bound username that could pose as a guest subject is not accepted
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump({"version": 1, "bindings": {"+447700900010": {"username": "wa-guest-abcdef0123456789"}},
                       "groups": {"1203@g.us": {"id": "family", "enabled": True}}}, fh)
        try:
            self.assertEqual(router.load_config(path)[0], {})
        finally:
            os.remove(path)
        # no sender at all in a group: ignored
        self.assertEqual(r.decide("whatsapp", "", "1203@g.us")["action"], "ignore")
        self.assertEqual(r.decide("whatsapp", None, "1203@g.us")["action"], "ignore")

    def test_unlisted_group_and_unknown_dm_rejected(self):
        r = router.Router(self.path, TIERS, None)
        for sender in ("+447700900999", "+447700900002"):  # unbound and bound alike
            d = r.decide("whatsapp", sender, "9@g.us")
            self.assertEqual((d["admit"], d["action"]), (False, "ignore"))
        d = r.decide("whatsapp", "+447700900999")  # unknown number, DM
        self.assertEqual((d["admit"], d["action"]), (False, "reply"))
        self.assertFalse(r.decide("web", "+447700900999", "1203@g.us")["admit"])

    def test_groups_only_secret(self):
        """whatsapp-bindings with just group IDs: no numbers, group members are guests, DMs refused."""
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump({"version": 1, "groups": {"1203@g.us": {"id": "family", "enabled": True}}}, fh)
        try:
            r = router.Router(path, TIERS, None)
            self.assertEqual(r.users, {})
            self.assertEqual(r.groups, {"1203@g.us": "wa-g-family"})
            self.assertEqual(r.decide("whatsapp", "+447700900999", "1203@g.us")["tier"], "guest")
            self.assertEqual(r.decide("whatsapp", "+447700900999")["action"], "reply")
            self.assertEqual(r.decide("whatsapp", "+447700900999", "9@g.us")["action"], "ignore")
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
