"""Signed identity for the agent platform (design doc section 4.2).

Two primitives, both Ed25519 (ed25519.py), both verifiable with public keys
only:

1. User token: a compact JWS (header.payload.signature, base64url, alg
   EdDSA) issued by the gateway for every inbound message. Claims:
     iss  "gateway"            sub  Pocket ID username
     chan "whatsapp" | "web"   aud  target agent id
     iat, exp (exp - iat <= MAX_TTL_S), jti (unique), optional confirm.
   Only the gateway holds the signing key. Workers and tools hold public
   keys from keys.json (Git), so no worker can mint a user token.

2. Agent signature: an agent acting for a user signs the canonical form of
   its outbound envelope with its own key ("<kid>.<sig>"), and keeps the
   original user token inside. A receiver verifies both and then applies
   its own grant check (the delegation rule in section 4.2).

keys.json shape (public keys only; private keys are out-of-band Secrets):
  {"version": 1,
   "principals": {
     "gateway":        [{"kid": "gateway-1", "alg": "EdDSA", "x": "<b64url>"}],
     "agent:demo-task": [{"kid": "demo-task-1", "alg": "EdDSA", "x": "..."}]}}
Several kids per principal allow rotation; removing a kid revokes it.
"""
import base64
import json
import re
import threading
import time
import uuid

try:  # imported as a module from the same ConfigMap directory
    import ed25519
except ImportError:  # pragma: no cover - tests add the path explicitly
    from . import ed25519  # type: ignore

MAX_TTL_S = 300
LEEWAY_S = 30
CHANNELS = ("whatsapp", "web")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
# M6 optional claims (router-issued): stable Pocket ID user id, the tier
# derived from the user's Pocket ID groups, and the conversation (group
# chat) the message arrived in. Absent = not asserted.
UID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
TIERS = ("admin", "trusted", "family", "guest")


class IdentityError(Exception):
    """Any verification failure. The message is safe to log (no secrets)."""


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text):
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise IdentityError("bad base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


# ---- key registry ------------------------------------------------------

def load_registry(path):
    """Read keys.json. Returns {principal: {kid: pubkey_bytes}}.

    An unreadable or malformed file yields an empty registry, so every
    verification fails closed.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        out = {}
        for principal, keys in (data.get("principals") or {}).items():
            for k in keys or []:
                if k.get("alg") != "EdDSA":
                    continue
                pub = b64u_decode(k.get("x", ""))
                if len(pub) == 32 and k.get("kid"):
                    out.setdefault(principal, {})[k["kid"]] = pub
        return out
    except Exception:
        return {}


def public_key_entry(kid, pub):
    return {"kid": kid, "alg": "EdDSA", "x": b64u(pub)}


# ---- user tokens (gateway) ---------------------------------------------

def issue_user_token(seed, kid, sub, chan, aud, ttl=120, now=None,
                     confirm=None, uid=None, tier=None, grp=None):
    """Gateway only. Returns a compact EdDSA JWS for one inbound message."""
    if not USERNAME_RE.match(sub or ""):
        raise IdentityError("sub is not a valid Pocket ID username")
    if chan not in CHANNELS:
        raise IdentityError("unknown channel")
    if not AGENT_ID_RE.match(aud or ""):
        raise IdentityError("aud is not a valid agent id")
    if not 0 < ttl <= MAX_TTL_S:
        raise IdentityError("ttl out of range")
    now = int(time.time() if now is None else now)
    header = {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    claims = {"iss": "gateway", "sub": sub, "chan": chan, "aud": aud,
              "iat": now, "exp": now + ttl, "jti": str(uuid.uuid4())}
    if confirm is not None:
        claims["confirm"] = confirm
    for name, value, ok in (("uid", uid, UID_RE.match), ("tier", tier, TIERS.__contains__),
                            ("grp", grp, GROUP_RE.match)):
        if value is not None:
            if not isinstance(value, str) or not ok(value):
                raise IdentityError(f"bad {name}")
            claims[name] = value
    signing_input = (b64u(_canonical_json(header)) + "." +
                     b64u(_canonical_json(claims))).encode()
    return signing_input.decode() + "." + b64u(ed25519.sign(seed, signing_input))


class JtiCache:
    """Remembers token ids until they expire, to refuse replays."""

    def __init__(self):
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_add(self, jti, exp, now):
        with self._lock:
            for k in [k for k, v in self._seen.items() if v < now]:
                del self._seen[k]
            if jti in self._seen:
                return False
            self._seen[jti] = exp + LEEWAY_S
            return True


def verify_user_token(token, registry, audiences, now=None, jti_cache=None):
    """Verify a gateway user token. Returns its claims or raises.

    audiences: the agent ids this receiver accepts as `aud`.
    """
    if not isinstance(token, str) or token.count(".") != 2:
        raise IdentityError("malformed token")
    h64, p64, s64 = token.split(".")
    try:
        header = json.loads(b64u_decode(h64))
        claims = json.loads(b64u_decode(p64))
    except (ValueError, IdentityError):
        raise IdentityError("malformed token")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise IdentityError("malformed token")
    if header.get("alg") != "EdDSA":
        raise IdentityError("unsupported alg")
    pub = registry.get("gateway", {}).get(header.get("kid"))
    if pub is None:
        raise IdentityError("unknown or revoked gateway kid")
    if not ed25519.verify(pub, (h64 + "." + p64).encode(), b64u_decode(s64)):
        raise IdentityError("bad signature")
    now = int(time.time() if now is None else now)
    if claims.get("iss") != "gateway":
        raise IdentityError("wrong issuer")
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise IdentityError("missing iat/exp")
    if exp - iat > MAX_TTL_S or exp <= iat:
        raise IdentityError("token lifetime out of range")
    if now > exp + LEEWAY_S:
        raise IdentityError("token expired")
    if iat > now + LEEWAY_S:
        raise IdentityError("token issued in the future")
    if claims.get("aud") not in audiences:
        raise IdentityError("wrong audience")
    if not USERNAME_RE.match(str(claims.get("sub") or "")):
        raise IdentityError("bad subject")
    if claims.get("chan") not in CHANNELS:
        raise IdentityError("bad channel")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise IdentityError("missing jti")
    if "uid" in claims and not UID_RE.match(str(claims["uid"])):
        raise IdentityError("bad uid")
    if "tier" in claims and claims["tier"] not in TIERS:
        raise IdentityError("bad tier")
    if "grp" in claims and not GROUP_RE.match(str(claims["grp"])):
        raise IdentityError("bad grp")
    if jti_cache is not None and not jti_cache.check_and_add(jti, exp, now):
        raise IdentityError("token replayed")
    return claims


# ---- agent envelope signatures -----------------------------------------

def _envelope_signing_input(envelope):
    body = {k: v for k, v in envelope.items() if k != "agent_sig"}
    return _canonical_json(body)


def sign_envelope(seed, kid, envelope):
    """Return a copy of envelope with agent_sig set ("<kid>.<b64url sig>")."""
    env = dict(envelope)
    env.pop("agent_sig", None)
    sig = ed25519.sign(seed, _envelope_signing_input(env))
    env["agent_sig"] = kid + "." + b64u(sig)
    return env


def verify_envelope(envelope, registry, principal):
    """Check agent_sig was made by `principal` (e.g. "agent:chatto")."""
    sig = envelope.get("agent_sig") if isinstance(envelope, dict) else None
    if not isinstance(sig, str) or "." not in sig:
        raise IdentityError("envelope not signed")
    kid, s64 = sig.rsplit(".", 1)
    pub = registry.get(principal, {}).get(kid)
    if pub is None:
        raise IdentityError("unknown or revoked agent kid")
    if not ed25519.verify(pub, _envelope_signing_input(envelope),
                          b64u_decode(s64)):
        raise IdentityError("bad envelope signature")
    return True


# ---- CLI: public-key entry for keys.json --------------------------------

def _main(argv):
    """`python3 idtoken.py pubkey-entry <kid> < public.pem`

    Reads an Ed25519 PUBLIC key PEM on stdin (never a private key) and
    prints the keys.json entry for it. Used when adding or rotating a
    key; see apps/agents/README.md, "Identity keys".
    """
    import sys
    if len(argv) != 3 or argv[1] != "pubkey-entry":
        print(_main.__doc__, file=sys.stderr)
        return 2
    pem = sys.stdin.buffer.read()
    if b"PRIVATE KEY" in pem:
        print("refusing: that is a private key; pipe the public key "
              "(openssl pkey -pubout) instead", file=sys.stderr)
        return 2
    print(json.dumps(public_key_entry(argv[2], ed25519.public_from_pem(pem))))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_main(sys.argv))
