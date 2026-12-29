"""Offline comparison of live, staged and independently restored Hestia inventories."""

import hashlib
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

LEGACY = "sha256:596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def"
STATE = "state/user_state.sqlite"
EXTRA = (
    "state/scraper/comps.sqlite",
    "state/live_listings.sqlite",
    "state/decisions.sqlite",
)


def require(ok):
    if not ok:
        raise ValueError("Recovery gate mismatch")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def reader(path):
    require(path.is_file() and path.stat().st_size and not path.is_symlink())
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)


def inspect_db(path, household=False):
    # Logical content, including committed WAL frames, independent of the exporter's
    # inventory. Never log statements or member identifiers.
    with closing(reader(path)) as db:
        db.execute("BEGIN")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        h = hashlib.sha256()
        for line in db.iterdump():
            h.update(line.encode() + b"\0")
        if household:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master")}
            require(not tables.intersection({"scoped_backup", "member_binding"}))
            if "owner_assignment" in tables:
                ((assigned,),) = db.execute(
                    "SELECT owner FROM owner_assignment"
                ).fetchall()
                return h.hexdigest(), assigned
        return h.hexdigest(), None


def inventory(root, mode):
    state = root / "state"
    require(not state.is_symlink())
    household, assigned = inspect_db(root / STATE, True)
    paths = [key for key in EXTRA if os.path.lexists(root / key)]
    owners = []
    if mode == "oidc":
        from app.members import members

        owners = members(state)
        require(owners and assigned in owners)
        paths += [f"state/members/{owner}/user_state.sqlite" for owner in owners]
    else:
        require(
            assigned is None
            and not any(
                os.path.lexists(root / p)
                for p in (
                    "state/member-index",
                    "state/members",
                    "backups/before-assignment.tar",
                )
            )
        )
    files = {STATE: household}
    for key in paths:
        require((root / key).resolve(strict=True) == root.resolve() / key)
        files[key] = inspect_db(root / key)[0]
    return dict(files=files, owners=owners)


def snapshot(root, mode):
    path = (root / "snapshots/current").resolve(strict=True)
    require(path.is_relative_to((root / "snapshots").resolve()) and path.is_dir())
    manifest = path / "manifest.json"
    require(
        not manifest.is_symlink()
        and isinstance(json.loads(manifest.read_bytes()), dict)
    )
    receipt = path / "release.json"
    sealed = os.path.lexists(receipt)
    require(not receipt.is_symlink())
    if not sealed:
        # Only the explicitly reviewed old unassigned household can use this path.
        require(mode == "legacy")
    return dict(
        target=str(path),
        manifest=digest(manifest),
        receipt=digest(receipt) if sealed else None,
    )


def run(step, root, work, mode, target):
    require(
        mode in ("legacy", "off", "oidc")
        and re.fullmatch("sha256:[a-f0-9]{64}", target)
    )
    require((mode == "legacy") == (target == LEGACY))
    if mode != "legacy":
        from app import recovery

        require(os.environ["HESTIA_GIT_SHA"] == os.environ["EXPECTED_COMMIT"])
        require(os.environ["HESTIA_VERSION"] == os.environ["EXPECTED_RELEASE"])
        require(os.environ["HESTIA_AUTH"] == mode)
    stage = work / "stage"
    frozen = inventory(root, mode)
    snap = snapshot(root, mode)
    record = dict(target=target, mode=mode, inventory=frozen, snapshot=snap)
    if step == "stage":
        stage.mkdir()
        if mode == "legacy":
            for key in frozen["files"]:
                dst = stage / Path(key).name
                with (
                    closing(reader(root / key)) as db,
                    closing(sqlite3.connect(dst)) as copy,
                ):
                    db.backup(copy)
                    copy.execute("PRAGMA journal_mode=DELETE")
            (stage / "snapshot-manifest.json").write_bytes(
                (root / "snapshots/current/manifest.json").read_bytes()
            )
        else:
            with (stage / "recovery.tar").open("xb") as stream:
                result = recovery.export(root, stream)
            require(result["owners"] == frozen["owners"])
        record["checksums"] = {p.name: digest(p) for p in stage.iterdir()}
        (stage / "manifest.json").write_text(json.dumps(record, sort_keys=True))
        (stage / "SHA256SUMS").write_text(
            "".join(f"{digest(p)}  {p.name}\n" for p in sorted(stage.iterdir()))
        )
    elif step == "verify":
        restored = work / "verify/scratch/stage"
        saved = json.loads((stage / "manifest.json").read_bytes())
        checks = saved.pop("checksums")
        require(
            record == saved
            and (restored / "manifest.json").read_bytes()
            == (stage / "manifest.json").read_bytes()
        )
        require(
            {p.name for p in restored.iterdir()}
            == set(checks) | {"manifest.json", "SHA256SUMS"}
        )
        for name, value in checks.items():
            require(
                not (restored / name).is_symlink() and digest(restored / name) == value
            )
        if mode == "legacy":
            for key, value in frozen["files"].items():
                require(inspect_db(restored / Path(key).name)[0] == value)
            require(digest(restored / "snapshot-manifest.json") == snap["manifest"])
        else:
            dest = work / "replayed"
            with (restored / "recovery.tar").open("rb") as stream:
                result = recovery.restore(
                    stream,
                    dest,
                    require_decision=mode == "oidc",
                    minimum_members=len(frozen["owners"]),
                )
            require(
                inventory(dest, mode) == frozen and result["owners"] == frozen["owners"]
            )
            require(digest(dest / "snapshots/current/release.json") == snap["receipt"])
            print(
                "Replay verified",
                len(result["owners"]),
                "members",
                result["decisions"],
                "decisions",
            )
    else:
        raise ValueError("Unknown phase")
    require(inventory(root, mode) == frozen and snapshot(root, mode) == snap)
    print(step, mode, target, "verified")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        run(
            sys.argv[1],
            Path("/data"),
            Path("/scratch"),
            os.environ["GATE_MODE"],
            os.environ["HESTIA_TARGET_DIGEST"],
        )
    except Exception:
        sys.exit("Recovery gate failed. Keep writers closed and inspect privately.")
