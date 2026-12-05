"""Minimal NATS nkey public-key encoding (user keys, prefix 'U')."""
import base64

PREFIX_USER = 20 << 3  # 'U'


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return crc


def encode_user_public(pub32):
    if len(pub32) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    raw = bytes([PREFIX_USER]) + pub32
    raw += crc16(raw).to_bytes(2, "little")
    return base64.b32encode(raw).decode().rstrip("=")


def decode_user_public(text):
    if not isinstance(text, str) or len(text) != 56 or not text.startswith("U"):
        raise ValueError("not a NATS user public nkey")
    raw = base64.b32decode(text + "=" * (-len(text) % 8))
    body, crc = raw[:-2], int.from_bytes(raw[-2:], "little")
    if crc16(body) != crc or body[0] != PREFIX_USER:
        raise ValueError("bad nkey checksum or prefix")
    return body[1:]
