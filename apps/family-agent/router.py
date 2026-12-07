"""Router (M6b): WhatsApp sender -> Pocket ID user -> tier, per message.

Runs inside the agent-gateway sidecar (the only holder of the gateway
signing key). OpenClaw's admission plugin (apps/family-agent/plugins/
agent-admission) asks it about EVERY WhatsApp message, DM or group, before
dispatch; the plugin fails closed if the router errors, hangs or is down
(tested on a throwaway OpenClaw 2026.12.1, 6 Dec 2026).

Inputs (all out of band, never Git, never from a message):
  - Secret whatsapp-bindings, bindings.json (Calum):
      {"version": 1,
       "bindings": {"+4477...": {"username": "karen", "uid": "<pocket id>",
                                 "tier": "family"}},      # tier optional
       "groups":   {"<group jid>": {"id": "family", "enabled": true}}}
    `uid` is the stable Pocket ID user id (memory is keyed by it).
    `tier` is a fallback used only while no Pocket ID lookup is configured.
  - Pocket ID groups -> tier (tiers.json, Git), using the existing groups
    (t411u, design v2.2): homelab-admins -> admin, family -> trusted,
    chat -> guest. Highest of those wins; none -> guest. Do not create
    new Pocket ID groups.
    Looked up with the API key in Secret pocket-id-api-key when it is
    mounted (cached TOKEN_CACHE_S); lookup failure -> cached tier, else the
    binding's fallback tier, else guest (never more than the last known).

Decisions (fail closed):
  DM, bound sender      -> admit, tier, token (uid, tier; no grp)
  DM, unknown sender    -> refuse with the fixed "not registered" reply
  group not enabled     -> ignore (no reply, no dispatch)
  group, unbound sender -> admit as GUEST (chat only), decision 7 Dec 2026:
                           anyone in a listed group can talk to the agent
                           there (OpenClaw already requires an @mention).
                           Tier "guest" has no memory.* and no
                           exec.sandboxed (tier_tools, enforced by the task
                           agent per call). No uid, no Pocket ID lookup, no
                           bus publish. The token subject is a keyed hash
                           "wa-guest-<16 hex>", never the number.
  group, bound sender   -> admit with grp=<group id>, the SENDER's tier
Each decision is per message: the sender's identity rides in the token,
so in a group every message carries its actual sender.
Logs: redacted numbers, hashed usernames, never message text.
"""
import hashlib
import hmac
import json
import re
import time
import urllib.parse
import urllib.request

import whatsapp_bindings as wb

TIER_ORDER = ("admin", "trusted", "family", "guest")
GROUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,40}$")
UID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
NOT_REGISTERED = ("This number isn't registered with the family assistant. "
                  "Ask Calum to add you.")
TIER_CACHE_S = 300
GUEST_PREFIX = "wa-guest-"  # token subject of unbound group senders


def guest_subject(sender, key=b"whatsapp-guest"):
    """Stable, non-reversible token subject for an unbound group sender.
    Matches idtoken.USERNAME_RE; the number is not recoverable from it."""
    ident = wb.normalise(sender) or str(sender or "")[:64]
    return GUEST_PREFIX + hmac.new(key, ident.encode(), hashlib.sha256).hexdigest()[:16]


def sender_key(sender):
    """Key for per-sender admission state: E.164 when it is one, else the raw id."""
    return wb.normalise(sender) or (str(sender)[:64] if sender else "")


def load_config(path):
    """bindings.json -> (users {e164: {username, uid, tier}}, groups {jid: id})."""
    users, groups = {}, {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return users, groups
    names = wb.load(path)  # number/username validation + duplicate rule
    for number, entry in (data.get("bindings") or {}).items():
        e164 = wb.normalise(number)
        if e164 not in names or names[e164].startswith(GUEST_PREFIX):
            continue  # unbound/invalid, or a username that could pose as a guest subject
        entry = entry if isinstance(entry, dict) else {}
        uid = entry.get("uid")
        tier = entry.get("tier")
        users[e164] = {"username": names[e164],
                       "uid": uid if isinstance(uid, str) and UID_RE.match(uid) else None,
                       "tier": tier if tier in TIER_ORDER else None}
    for jid, entry in (data.get("groups") or {}).items():
        if not isinstance(entry, dict) or entry.get("enabled") is not True:
            continue
        gid = entry.get("id")
        if isinstance(jid, str) and jid.endswith("@g.us") and isinstance(gid, str) \
                and GROUP_ID_RE.match(gid):
            groups[jid] = "wa-g-" + gid
    return users, groups


def tier_from_groups(group_names, tiers_cfg):
    mapping = tiers_cfg.get("groups_to_tier") or {}
    have = {mapping[g] for g in group_names if g in mapping}
    for t in TIER_ORDER:
        if t in have:
            return t
    return "guest"


class PocketIdTiers:
    """Read-only lookup: username -> Pocket ID group names (cached)."""
    def __init__(self, base_url, api_key, tiers_cfg, timeout=3):
        self.base, self.key, self.cfg, self.timeout = base_url.rstrip("/"), api_key, tiers_cfg, timeout
        self.cache = {}

    def _get(self, path):
        req = urllib.request.Request(self.base + path, headers={"X-API-KEY": self.key,
                                                                "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read())

    def lookup(self, username, uid=None):
        hit = self.cache.get(username)
        if hit and hit[1] > time.time():
            return hit[0]
        try:
            if not uid:
                q = urllib.parse.quote(username)
                users = self._get(f"/api/users?search={q}&pagination[limit]=20").get("data") or []
                match = [u for u in users if u.get("username") == username]
                if len(match) != 1:
                    raise LookupError("user not found")
                uid = match[0]["id"]
            groups = self._get(f"/api/users/{urllib.parse.quote(uid)}/groups")
            names = [g.get("name") for g in (groups if isinstance(groups, list) else groups.get("data") or [])]
            tier = tier_from_groups(names, self.cfg)
            self.cache[username] = (tier, time.time() + TIER_CACHE_S)
            return tier
        except Exception:
            return hit[0] if hit else None  # stale cache, else unknown


class Router:
    def __init__(self, bindings_path, tiers_cfg, pocket=None):
        self.bindings_path, self.tiers_cfg, self.pocket = bindings_path, tiers_cfg, pocket
        self.reload()

    def reload(self):
        self.users, self.groups = load_config(self.bindings_path)

    def tier_for(self, user):
        tier = self.pocket.lookup(user["username"], user["uid"]) if self.pocket else None
        return tier or user["tier"] or "guest"

    def decide(self, chan, sender, group=None):
        if chan != "whatsapp":
            return {"admit": False, "action": "ignore", "reason": "channel not routed"}
        e164 = wb.normalise(sender)
        user = self.users.get(e164) if e164 else None
        if group:
            grp = self.groups.get(group)
            if grp is None:
                return {"admit": False, "action": "ignore", "reason": "group not enabled"}
            if user is None:
                if not sender:
                    return {"admit": False, "action": "ignore", "reason": "group sender unknown"}
                return {"admit": True, "username": guest_subject(sender), "uid": None,
                        "tier": "guest", "grp": grp, "bound": False,
                        "reason": "unbound group member: guest"}
            return {"admit": True, "username": user["username"], "uid": user["uid"],
                    "tier": self.tier_for(user), "grp": grp, "bound": True}
        if user is None:
            return {"admit": False, "action": "reply", "reply": NOT_REGISTERED,
                    "reason": "unknown sender"}
        return {"admit": True, "username": user["username"], "uid": user["uid"],
                "tier": self.tier_for(user), "grp": None, "bound": True}


def log_fields(decision, sender, group=None):
    """Audit-safe view of a decision: no number, no username, no text."""
    out = {"admit": decision["admit"], "reason": decision.get("reason"),
           "sender": wb.redact(sender) if sender else None,
           "group": ("g:" + hashlib.sha256(group.encode()).hexdigest()[:10]) if group else None}
    if decision["admit"]:
        out.update(tier=decision["tier"], grp=decision["grp"],
                   bound=decision.get("bound", True),
                   user_hash=hashlib.sha256(decision["username"].encode()).hexdigest()[:12])
    return out
