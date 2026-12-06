"""Scoped memory store for the agent platform (design doc sections 7, 8, 11).

Default store decision (recorded here and in apps/agents/README.md): plain
files on the agent's own workspace PVC. One agent = one PVC, one writer, tiny
volume, and the layout itself is the audit trail. A database becomes the
right call when cross-agent search or embeddings are needed; until then it
is a second store to run, back up, and scope correctly, for no benefit.

Layout under MEMORY_DIR (default /workspace/memory):

  private/<pocket-username>/<agent>/<key>.json   only that user + that agent
  shared/<pocket-username>/<key>.json            household memory, per user
  group/<grp>/<key>.json                         one group chat's memory (M6)
  _audit/forget.log                              tombstones, ids only

Scoping rules, enforced here (not left to the caller):
  - every op carries acting_user (Pocket ID preferred_username, the same
    key space as chatto-web-grants.json) and owner_user;
  - a read/write/list/forget is allowed only when acting_user == owner_user;
  - a private note is additionally bound to one agent name;
  - a shared note is readable by any agent acting for the SAME user, never
    by another user;
  - a cross-user attempt raises PermissionDenied and writes nothing, reads
    nothing, and leaks nothing (not even whether the note exists);
  - "owner" is the verified token identity: the stable Pocket ID user id
    (`uid` claim) when the token carries one, else the username;
  - a group note belongs to ONE group chat (`grp` claim, issued by the
    router only for a bound member of that group). It is readable and
    writable only by a task acting on a token whose grp equals that group:
    never from a DM, never from another group. Per-user notes are never
    readable through a group, and group notes never through a DM;
  - forget deletes the file and appends a tombstone (timestamp, owner,
    scope, key, agent). The note content is never written to the audit log.

No secrets, tokens, or phone numbers are ever stored here: memory values
are task notes, never credentials (design principle: no secrets in agent
hands; tools hold credentials server-side).
"""
import argparse
import json
import os
import sys
import time
import uuid

DEFAULT_DIR = "/workspace/memory"


class PermissionDenied(Exception):
    pass


class NotFound(Exception):
    pass


def _safe_segment(value, what):
    """One path segment: no separators, no dot segments, no empty."""
    if not value or not isinstance(value, str):
        raise ValueError(f"{what} must be a non-empty string")
    if value in (".", "..") or "/" in value or "\\" in value or "\x00" in value:
        raise ValueError(f"{what} is not a safe path segment: {value!r}")
    return value


def _note_path(root, scope, owner, agent, key):
    _safe_segment(owner, "owner")
    _safe_segment(key, "key")
    if scope == "private":
        _safe_segment(agent, "agent")
        return os.path.join(root, "private", owner, agent, key + ".json")
    if scope == "shared":
        return os.path.join(root, "shared", owner, key + ".json")
    if scope == "group":
        return os.path.join(root, "group", owner, key + ".json")
    raise ValueError(f"unknown scope: {scope!r} (want 'private', 'shared' or 'group')")


def _check_user(acting_user, owner_user):
    if not acting_user or acting_user != owner_user:
        raise PermissionDenied(
            "memory access denied: acting user does not own this memory"
        )


def principal_for(scope, verified_owner, verified_group):
    """The memory owner a verified task may act as in `scope`.
    private/shared -> the verified user; group -> the verified group chat
    (refused when the token names no group)."""
    if scope == "group":
        if not verified_group:
            raise PermissionDenied("group memory needs a message from that group")
        return verified_group
    return verified_owner


def write(root, scope, owner, agent, key, value, acting_user):
    """Store a note. Only the owning user may write their own memory."""
    _check_user(acting_user, owner)
    path = _note_path(root, scope, owner, agent, key)
    now = int(time.time())
    note = {
        "id": str(uuid.uuid4()),
        "owner": owner,
        "agent": agent if scope == "private" else None,
        "scope": scope,
        "key": key,
        "value": value,
        "created_at": now,
        "updated_at": now,
    }
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            old = json.load(fh)
        note["id"] = old.get("id", note["id"])
        note["created_at"] = old.get("created_at", now)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + f".tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(note, fh)
    os.replace(tmp, path)
    return note["id"]


def read(root, scope, owner, agent, key, acting_user):
    """Read a note. Cross-user reads are denied without revealing existence."""
    _check_user(acting_user, owner)
    path = _note_path(root, scope, owner, agent, key)
    if not os.path.exists(path):
        raise NotFound(f"no {scope} memory note {key!r} for this user")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def list_keys(root, scope, owner, agent, acting_user):
    """List note keys only (never values) for the owning user."""
    _check_user(acting_user, owner)
    if scope == "private":
        _safe_segment(agent, "agent")
        base = os.path.join(root, "private", owner, agent)
    elif scope == "shared":
        base = os.path.join(root, "shared", owner)
    elif scope == "group":
        _safe_segment(owner, "group")
        base = os.path.join(root, "group", owner)
    else:
        raise ValueError(f"unknown scope: {scope!r}")
    if not os.path.isdir(base):
        return []
    return sorted(
        name[: -len(".json")]
        for name in os.listdir(base)
        if name.endswith(".json")
    )


def forget(root, scope, owner, agent, key, acting_user):
    """Delete a note and append an id-only tombstone to the audit log."""
    _check_user(acting_user, owner)
    path = _note_path(root, scope, owner, agent, key)
    if not os.path.exists(path):
        raise NotFound(f"no {scope} memory note {key!r} for this user")
    os.remove(path)
    audit_dir = os.path.join(root, "_audit")
    os.makedirs(audit_dir, exist_ok=True)
    tombstone = {
        "ts": int(time.time()),
        "event": "forget",
        "owner": owner,
        "scope": scope,
        "key": key,
        "agent": agent,
    }
    with open(os.path.join(audit_dir, "forget.log"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(tombstone) + "\n")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scoped agent memory store")
    parser.add_argument("--dir", default=os.environ.get("MEMORY_DIR", DEFAULT_DIR))
    parser.add_argument("--scope", choices=["private", "shared"], default="private")
    parser.add_argument("--owner", required=True, help="Pocket ID username owning the note")
    parser.add_argument("--agent", default="", help="Agent name (private scope)")
    parser.add_argument("--user", required=True, help="Acting Pocket ID username")
    parser.add_argument("--key", help="Note key")
    parser.add_argument("--value", help="Note value (write only)")
    parser.add_argument("command", choices=["write", "read", "list", "forget"])
    args = parser.parse_args(argv)

    try:
        if args.command == "write":
            if args.key is None or args.value is None:
                parser.error("write needs --key and --value")
            note_id = write(
                args.dir, args.scope, args.owner, args.agent,
                args.key, args.value, args.user,
            )
            print(json.dumps({"ok": True, "id": note_id}))
        elif args.command == "read":
            if args.key is None:
                parser.error("read needs --key")
            note = read(
                args.dir, args.scope, args.owner, args.agent, args.key, args.user
            )
            print(json.dumps(note))
        elif args.command == "list":
            keys = list_keys(args.dir, args.scope, args.owner, args.agent, args.user)
            print(json.dumps({"ok": True, "keys": keys}))
        elif args.command == "forget":
            if args.key is None:
                parser.error("forget needs --key")
            forget(args.dir, args.scope, args.owner, args.agent, args.key, args.user)
            print(json.dumps({"ok": True, "forgotten": args.key}))
    except PermissionDenied as exc:
        print(json.dumps({"ok": False, "error": "denied", "detail": str(exc)}))
        return 3
    except NotFound as exc:
        print(json.dumps({"ok": False, "error": "not_found", "detail": str(exc)}))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
