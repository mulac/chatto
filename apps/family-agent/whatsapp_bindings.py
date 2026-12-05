"""WhatsApp number -> Pocket ID username binding (design doc v2 gap 4).

The gateway uses this to decide WHO a WhatsApp message is from before it
mints a user token (apps/agents/idtoken.py, chan="whatsapp"). The only
source is the out-of-band Secret `family-agent/whatsapp-bindings` (key
`bindings.json`), which Calum creates after checking the person out of
band (in person or on a call). Never Git: phone numbers are personal
data. A WhatsApp message can never create, change or claim a binding.

bindings.json:
  {"version": 1,
   "bindings": {"+447700900123": {"username": "calum"},
                "+447700900456": "ejames"}}        # short form also OK

Rules (fail closed):
  - unreadable / malformed file -> no bindings: every sender is unknown;
  - numbers must be E.164 (+ and 8-15 digits); others are dropped;
  - usernames must be Pocket ID usernames (same rule as idtoken.py);
  - a username may be bound to several numbers, but a number to one
    username only (duplicates after normalisation drop BOTH entries);
  - an unknown sender gets no token, no tools, and only the fixed
    "not registered" reply (or nothing).
  - logs never carry the number: use redact() (keyed hash prefix).
"""
import hashlib
import hmac
import json
import re

E164_RE = re.compile(r"^\+[1-9][0-9]{7,14}$")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
DEFAULT_PATH = "/secrets/whatsapp-bindings/bindings.json"


def normalise(number):
    """'+44 7700 900123' / 'whatsapp:+447700900123' / '447700900123@s.whatsapp.net'
    -> '+447700900123', or None if it is not a plausible E.164 number."""
    if not isinstance(number, str):
        return None
    n = number.strip()
    if n.lower().startswith("whatsapp:"):
        n = n[9:]
    n = n.split("@", 1)[0].split(":", 1)[0]
    n = re.sub(r"[\s\-().]", "", n)
    if n and not n.startswith("+"):
        n = "+" + n
    return n if E164_RE.match(n) else None


def load(path=DEFAULT_PATH):
    """Return {e164: username}. Any problem with the file -> {}."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        raw = data.get("bindings") or {}
        if not isinstance(raw, dict):
            return {}
    except Exception:
        return {}
    out, dupes = {}, set()
    for number, entry in raw.items():
        user = entry.get("username") if isinstance(entry, dict) else entry
        e164 = normalise(number)
        if e164 is None or not isinstance(user, str) or not USERNAME_RE.match(user):
            continue
        if e164 in out and out[e164] != user:
            dupes.add(e164)
        out[e164] = user
    for d in dupes:
        out.pop(d, None)
    return out


def resolve(bindings, sender):
    """Verified sender (from OpenClaw's inbound event) -> username or None."""
    e164 = normalise(sender)
    return bindings.get(e164) if e164 else None


def allowlist(bindings):
    """The OpenClaw channels.whatsapp.allowFrom list, derived from the
    bindings (gap 4: the allowlist becomes a view of the binding)."""
    return sorted(bindings)


def redact(number, key=b"whatsapp-log"):
    """Stable, non-reversible tag for logs: 'wa:' + 10 hex chars."""
    e164 = normalise(number) or str(number)
    return "wa:" + hmac.new(key, e164.encode(), hashlib.sha256).hexdigest()[:10]
