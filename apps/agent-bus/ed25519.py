"""Ed25519 (RFC 8032, pure Ed25519), stdlib only.

Why this exists: the platform's services run on stock python:3.13-slim with
code from ConfigMaps and no third-party packages. The standard library has
no Ed25519, so this is a small implementation of RFC 8032 section 5.1,
checked against the RFC's section 7.1 test vectors in test-identity.py.

Scope and limits (not hidden):
  - Verification is the hot path (workers and tools). Signing happens only
    in the gateway, a few times per inbound message.
  - Pure Python big-integer arithmetic is not constant-time. A co-located
    attacker able to time many gateway signatures could in theory learn
    something about the gateway key. Within this cluster that attacker
    would already be past NetworkPolicy; the upgrade path is swapping this
    module for the `cryptography` package in a built image, with the same
    functions.
  - Verification is strict: S < L, canonical point encodings, cofactorless
    equation [S]B == R + [k]A (RFC 8032 5.1.7).
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _inv(x):
    return pow(x, P - 2, P)


# Points in extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z.
def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, p):
    q = (0, 1, 1, 0)  # neutral element
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _equal(p, q):
    if (p[0] * q[2] - q[0] * p[2]) % P != 0:
        return False
    return (p[1] * q[2] - q[1] * p[2]) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(p):
    zinv = _inv(p[2])
    x = p[0] * zinv % P
    y = p[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _secret_expand(seed):
    if len(seed) != 32:
        raise ValueError("Ed25519 private key seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed):
    """32-byte public key for a 32-byte private seed."""
    a, _ = _secret_expand(seed)
    return _compress(_mul(a, G))


def sign(seed, msg):
    """64-byte signature of msg (bytes) with the 32-byte private seed."""
    a, prefix = _secret_expand(seed)
    pub = _compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    rs = _compress(_mul(r, G))
    k = int.from_bytes(_sha512(rs + pub + msg), "little") % L
    s = (r + k * a) % L
    return rs + int.to_bytes(s, 32, "little")


def verify(pub, msg, sig):
    """True if sig is a valid signature of msg under the 32-byte public key."""
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 32:
        return False
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False
    a_pt = _decompress(bytes(pub))
    if a_pt is None:
        return False
    rs = bytes(sig[:32])
    r_pt = _decompress(rs)
    if r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(_sha512(rs + bytes(pub) + msg), "little") % L
    return _equal(_mul(s, G), _add(r_pt, _mul(k, a_pt)))


# ---- PEM helpers (OpenSSL `genpkey -algorithm ed25519` output) ----------

_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _pem_body(pem, label):
    import base64
    text = pem.decode() if isinstance(pem, bytes) else pem
    begin = "-----BEGIN %s-----" % label
    end = "-----END %s-----" % label
    if begin not in text or end not in text:
        raise ValueError("not a PEM %s" % label)
    body = text.split(begin, 1)[1].split(end, 1)[0]
    return base64.b64decode("".join(body.split()))


def seed_from_pem(pem):
    """32-byte seed from an unencrypted PKCS#8 Ed25519 PRIVATE KEY PEM."""
    der = _pem_body(pem, "PRIVATE KEY")
    if len(der) != 48 or not der.startswith(_PKCS8_PREFIX):
        raise ValueError("not an unencrypted PKCS#8 Ed25519 private key")
    return der[16:]


def public_from_pem(pem):
    """32-byte public key from an SPKI Ed25519 PUBLIC KEY PEM."""
    der = _pem_body(pem, "PUBLIC KEY")
    if len(der) != 44 or not der.startswith(_SPKI_PREFIX):
        raise ValueError("not an Ed25519 SPKI public key")
    return der[12:]
