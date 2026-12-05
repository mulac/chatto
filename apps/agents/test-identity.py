#!/usr/bin/env python3
"""Offline tests for ed25519.py and idtoken.py. No network, no cluster.

Run: python3 apps/identity/test-identity.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519  # noqa: E402
import idtoken  # noqa: E402

# RFC 8032 section 7.1, TEST 1, 2, 3 and SHA(abc).
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


class Ed25519Vectors(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for sk, pk, msg, sig in VECTORS:
            sk, pk, msg, sig = map(bytes.fromhex, (sk, pk, msg, sig))
            self.assertEqual(ed25519.public_key(sk), pk)
            self.assertEqual(ed25519.sign(sk, msg), sig)
            self.assertTrue(ed25519.verify(pk, msg, sig))

    def test_rejects_tampering(self):
        sk, pk, _, sig = map(bytes.fromhex, VECTORS[1])
        self.assertFalse(ed25519.verify(pk, b"\x73", sig))
        bad = bytearray(sig)
        bad[0] ^= 1
        self.assertFalse(ed25519.verify(pk, b"\x72", bytes(bad)))
        # S >= L must be rejected (malleability).
        s = int.from_bytes(sig[32:], "little") + ed25519.L
        mall = sig[:32] + int.to_bytes(s, 32, "little")
        self.assertFalse(ed25519.verify(pk, b"\x72", mall))
        self.assertFalse(ed25519.verify(pk[:31], b"\x72", sig))
        self.assertFalse(ed25519.verify(pk, b"\x72", sig[:63]))

    def test_openssl_pem_round_trip(self):
        """If openssl is present, PEM parsing matches OpenSSL's keys."""
        try:
            with tempfile.TemporaryDirectory() as d:
                key = os.path.join(d, "k.pem")
                subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                                "-out", key], check=True,
                               capture_output=True)
                pub = subprocess.run(["openssl", "pkey", "-in", key,
                                      "-pubout"], check=True,
                                     capture_output=True).stdout
                with open(key, "rb") as fh:
                    seed = ed25519.seed_from_pem(fh.read())
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("openssl not available")
        self.assertEqual(ed25519.public_key(seed),
                         ed25519.public_from_pem(pub))


def _registry(**principals):
    return {p: {kid: pub} for p, (kid, pub) in principals.items()}


class UserTokens(unittest.TestCase):
    def setUp(self):
        self.gw_seed = bytes.fromhex(VECTORS[0][0])
        self.gw_pub = ed25519.public_key(self.gw_seed)
        self.reg = {"gateway": {"gw-1": self.gw_pub}}
        self.now = 1_800_000_000

    def issue(self, **kw):
        args = dict(sub="calum", chan="web", aud="chatto", ttl=120,
                    now=self.now)
        args.update(kw)
        return idtoken.issue_user_token(self.gw_seed, "gw-1", **args)

    def test_valid(self):
        c = idtoken.verify_user_token(self.issue(), self.reg, ["chatto"],
                                      now=self.now + 10)
        self.assertEqual((c["sub"], c["chan"], c["aud"]),
                         ("calum", "web", "chatto"))

    def test_expired(self):
        with self.assertRaisesRegex(idtoken.IdentityError, "expired"):
            idtoken.verify_user_token(self.issue(), self.reg, ["chatto"],
                                      now=self.now + 120 + 31)

    def test_future(self):
        with self.assertRaisesRegex(idtoken.IdentityError, "future"):
            idtoken.verify_user_token(self.issue(), self.reg, ["chatto"],
                                      now=self.now - 60)

    def test_wrong_audience(self):
        with self.assertRaisesRegex(idtoken.IdentityError, "audience"):
            idtoken.verify_user_token(self.issue(), self.reg, ["demo-task"],
                                      now=self.now)

    def test_unknown_or_revoked_kid(self):
        with self.assertRaisesRegex(idtoken.IdentityError, "kid"):
            idtoken.verify_user_token(self.issue(), {"gateway": {}},
                                      ["chatto"], now=self.now)
        with self.assertRaisesRegex(idtoken.IdentityError, "kid"):
            idtoken.verify_user_token(self.issue(), {}, ["chatto"],
                                      now=self.now)

    def test_other_key_rejected(self):
        other = bytes.fromhex(VECTORS[2][0])
        tok = idtoken.issue_user_token(other, "gw-1", "calum", "web",
                                       "chatto", now=self.now)
        with self.assertRaisesRegex(idtoken.IdentityError, "signature"):
            idtoken.verify_user_token(tok, self.reg, ["chatto"],
                                      now=self.now)

    def test_tampered_claims(self):
        h, p, s = self.issue().split(".")
        claims = json.loads(idtoken.b64u_decode(p))
        claims["sub"] = "ejames"
        p2 = idtoken.b64u(json.dumps(claims).encode())
        with self.assertRaisesRegex(idtoken.IdentityError, "signature"):
            idtoken.verify_user_token(".".join((h, p2, s)), self.reg,
                                      ["chatto"], now=self.now)

    def test_alg_none_rejected(self):
        h, p, s = self.issue().split(".")
        h2 = idtoken.b64u(json.dumps({"alg": "none", "kid": "gw-1"}).encode())
        with self.assertRaisesRegex(idtoken.IdentityError, "alg"):
            idtoken.verify_user_token(".".join((h2, p, "")), self.reg,
                                      ["chatto"], now=self.now)

    def test_replay(self):
        cache = idtoken.JtiCache()
        tok = self.issue()
        idtoken.verify_user_token(tok, self.reg, ["chatto"], now=self.now,
                                  jti_cache=cache)
        with self.assertRaisesRegex(idtoken.IdentityError, "replayed"):
            idtoken.verify_user_token(tok, self.reg, ["chatto"],
                                      now=self.now + 1, jti_cache=cache)

    def test_issue_validation(self):
        for kw in ({"sub": "Calum@Example.com"}, {"chan": "sms"},
                   {"aud": "Bad Agent"}, {"ttl": 301}, {"ttl": 0}):
            with self.assertRaises(idtoken.IdentityError):
                self.issue(**kw)

    def test_malformed(self):
        for tok in ("", "a.b", "a.b.c.d", "!!.??.**", None, 7):
            with self.assertRaises(idtoken.IdentityError):
                idtoken.verify_user_token(tok, self.reg, ["chatto"],
                                          now=self.now)


class EnvelopeSignatures(unittest.TestCase):
    def setUp(self):
        self.seed = bytes.fromhex(VECTORS[1][0])
        self.reg = {"agent:chatto": {"chatto-1": ed25519.public_key(self.seed)}}
        self.env = {"v": 1, "id": "x", "type": "task", "from": "agent:chatto",
                    "to": "agent:demo-task", "user_token": "t",
                    "trust": "trusted", "payload": {"op": "echo", "n": 1}}

    def test_round_trip(self):
        signed = idtoken.sign_envelope(self.seed, "chatto-1", self.env)
        self.assertTrue(idtoken.verify_envelope(signed, self.reg,
                                                "agent:chatto"))

    def test_tamper_and_wrong_principal(self):
        signed = idtoken.sign_envelope(self.seed, "chatto-1", self.env)
        for key, val in (("trust", "untrusted"), ("payload", {"op": "rm"}),
                         ("to", "agent:other")):
            bad = dict(signed, **{key: val})
            with self.assertRaises(idtoken.IdentityError):
                idtoken.verify_envelope(bad, self.reg, "agent:chatto")
        with self.assertRaises(idtoken.IdentityError):
            idtoken.verify_envelope(signed, self.reg, "agent:demo-task")
        with self.assertRaises(idtoken.IdentityError):
            idtoken.verify_envelope(self.env, self.reg, "agent:chatto")


class Registry(unittest.TestCase):
    def test_load_and_fail_closed(self):
        pub = ed25519.public_key(bytes.fromhex(VECTORS[0][0]))
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "keys.json")
            with open(good, "w") as fh:
                json.dump({"version": 1, "principals": {"gateway": [
                    idtoken.public_key_entry("gw-1", pub),
                    {"kid": "bad", "alg": "RS256", "x": "AA"}]}}, fh)
            self.assertEqual(idtoken.load_registry(good),
                             {"gateway": {"gw-1": pub}})
            self.assertEqual(idtoken.load_registry(os.path.join(d, "no")), {})
        shipped = os.path.join(HERE, "keys.json")
        if os.path.exists(shipped):
            self.assertIsInstance(idtoken.load_registry(shipped), dict)


if __name__ == "__main__":
    unittest.main(verbosity=1)
