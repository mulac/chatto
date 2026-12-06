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
        self.assertEqual(r.decide("whatsapp", "+447700900999", "1203@g.us")["action"], "ignore")
        self.assertEqual(r.decide("whatsapp", "+447700900002", "9@g.us")["action"], "ignore")
        d = r.decide("whatsapp", "447700900002@s.whatsapp.net", "1203@g.us")
        self.assertEqual((d["username"], d["grp"], d["tier"]), ("karen", "wa-g-family", "family"))
        self.assertFalse(r.decide("web", "+447700900002")["admit"])
        lf = router.log_fields(d, "+447700900002", "1203@g.us")
        self.assertNotIn("karen", json.dumps(lf))
        self.assertNotIn("447700900002", json.dumps(lf))


if __name__ == "__main__":
    unittest.main(verbosity=2)
