"""Offline comparison of live, staged and independently restored Hestia inventories."""

import fcntl
import shutil
import tempfile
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


def history_counts(path):
    # Validate the archived root as well as each workspace. Recovery's own
    # member checks alone do not cover the root's revision fingerprints.
    from app.decisions.profiles import prepare_profiles
    from app.recovery import check_profiles

    counts = {}
    with closing(reader(path)) as db, closing(sqlite3.connect(":memory:")) as schema:
        prepare_profiles(schema)
        for name in ("profile_history", "evaluation", "calibration_history"):
            require(
                db.execute(
                    "SELECT type FROM sqlite_master WHERE name=?", (name,)
                ).fetchall()
                == [("table",)]
            )
            for pragma in ("table_info", "foreign_key_list", "index_list"):
                sql = f"PRAGMA {pragma}({name})"
                require(sorted(db.execute(sql)) == sorted(schema.execute(sql)))
            counts[name] = db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
        require(
            counts["profile_history"] > 0
            and db.execute("PRAGMA foreign_key_check").fetchone() is None
        )
        check_profiles(db)
    return counts


def _copied_inventory(root, mode, expected=None):
    state = root / "state"
    require(not state.is_symlink())
    household, assigned = inspect_db(root / STATE, True)
    paths = [key for key in EXTRA if os.path.lexists(root / key)]
    owners = []
    if mode == "oidc":
        from app.members import members

        owners = members(state)
        require(owners and assigned in owners and expected)
        require(expected == roster(assigned, owners))
        from app import household as shared

        require(shared.assignment(state) == assigned)
        shared.verify(state, assigned)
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
    result = dict(files=files, owners=owners)
    if mode == "oidc":
        result["history"] = {
            key: history_counts(root / key)
            for key in files
            if key == STATE or key.startswith("state/members/")
        }
    return result


def roster(assigned, owners):
    # This comparison input MUST come from a separately retained, reconciled
    # inventory. Never bootstrap it by scanning the volume being checked.
    return hashlib.sha256(
        json.dumps([assigned, sorted(owners)], separators=(",", ":")).encode()
    ).hexdigest()


# Independently retained read-only receipt, 2026-12-28 20:06:48.
V7_NAME = "uk-enriched-20261226v7"
V7_MANIFEST = "b3187c68660b52d5f15bbc1e8fe48041a8cd12537b6e4fff049e42265eae952b"
V7_FILES = frozenset((
    "hestia_snapshot.sqlite", "london_postcodes.pmtiles", "london_streets.pmtiles",
    "geography.duckdb", "uk_locations.parquet", "uk_assets.duckdb",
    "uk_towns.parquet", "uk_enrichments.parquet", "price_paid_resolved.parquet",
))


def unique_keys(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def anchored_v7(path, raw, policy):
    require(policy == {"manifest": V7_MANIFEST} and path.name == V7_NAME)
    # Authenticate the exact bytes we parse, before trusting any filenames.
    require(hashlib.sha256(raw).hexdigest() == V7_MANIFEST)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    require(isinstance(data, dict))
    hashes, sizes = data.get("sha256"), data.get("files")
    require(isinstance(hashes, dict) and set(hashes) == V7_FILES)
    require(isinstance(sizes, dict) and set(sizes) == V7_FILES)
    require({p.name for p in path.iterdir()} == V7_FILES | {"manifest.json"})
    for name in V7_FILES:
        item = path / name
        require(not item.is_symlink() and item.is_file())
        require(type(sizes[name]) is int and 0 < sizes[name] == item.stat().st_size)
        require(isinstance(hashes[name], str) and re.fullmatch("[0-9a-f]{64}", hashes[name]))
        require(digest(item) == hashes[name])


def snapshot(root, mode, v7):
    base = (root / "snapshots").resolve(strict=True)
    path = (base / "current").resolve(strict=True)
    require(path.is_relative_to(base) and path.is_dir())
    manifest = path / "manifest.json"
    require(not manifest.is_symlink() and manifest.stat().st_size and manifest.is_file())
    receipt = path / "release.json"
    sealed = os.path.lexists(receipt)
    require(not receipt.is_symlink())
    anchored = isinstance(v7, dict) and set(v7) == {"manifest"}
    if anchored:
        require(mode == "off" and not sealed and path == base / V7_NAME)
        require(manifest.stat().st_size <= 4 * 1024 * 1024)
    raw = manifest.read_bytes()
    if anchored:
        anchored_v7(path, raw, v7)
    else:
        require(isinstance(json.loads(raw, object_pairs_hook=unique_keys), dict))
    if not sealed:
        if mode != "legacy":
            require(mode == "off" and v7)
            if not anchored:
                require(set(v7) == {"files", "manifest"} and len(v7["files"]) == 9)
                require(digest(manifest) == v7["manifest"] and "release.json" not in v7["files"])
                files = {
                    f.name: digest(f)
                    for f in path.iterdir()
                    if f.is_file() and not f.is_symlink() and f.name != "manifest.json"
                }
                require(len(list(path.iterdir())) == len(files) + 1 and files == v7["files"])
            from app.releases import validate, verify_receipt

            verify_receipt(path)
            validate(path)
    else:
        require(not v7)
    return dict(
        target=str(path),
        manifest=digest(manifest),
        receipt=digest(receipt) if sealed else None,
    )


def source_files(root):
    # Open SQLite only after copying the frozen DB, WAL and journals into
    # private writable scratch. Never use immutable=1 on a possibly live WAL.
    paths = {}
    for key in (STATE, *EXTRA, "state/members", "state/member-index"):
        source = root / key
        if key in ("state/members", "state/member-index"):
            candidates = [source, *source.rglob("*")]
        else:
            candidates = [
                Path(str(source) + suffix) for suffix in ("", "-wal", "-journal")
            ]
        for item in candidates:
            if not os.path.lexists(item):
                continue
            require(
                item.resolve(strict=True) == item.absolute() and not item.is_symlink()
            )
            name = str(item.relative_to(root))
            if item.is_dir():
                paths[name] = None
            else:
                require(item.is_file() and item.stat().st_nlink == 1)
                if not name.endswith(".sqlite-shm"):
                    paths[name] = digest(item)
    return paths


def run(step, root, work, mode, target, policy=None):
    policy = {} if policy is None else policy
    require(isinstance(policy, dict) and ("v7" not in policy or (mode == "off" and policy["v7"])))
    require(set(policy) <= {"inventorySha256", "v7"})
    expected = policy.get("inventorySha256")
    require(bool(expected) == (mode == "oidc"))
    if mode != "oidc":
        require(not os.path.lexists(root / "backups/before-assignment.tar"))
    fd = os.open(root / "state", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=work) as folder:
            clone = Path(folder)
            paths = source_files(root)
            for name, checksum in paths.items():
                dest = clone / name
                if checksum is None:
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(root / name, dest)
                    require(digest(dest) == checksum)
            (clone / "snapshots").symlink_to((root / "snapshots").resolve(strict=True))
            require(source_files(root) == paths)
            run_copy(step, clone, work, mode, target, expected, policy.get("v7"))
            require(source_files(root) == paths)
    finally:
        os.close(fd)


def run_copy(step, root, work, mode, target, expected, v7):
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
    frozen = _copied_inventory(root, mode, expected)
    evaluations = sum(row["evaluation"] for row in frozen.get("history", {}).values())
    snap = snapshot(root, mode, v7)
    record = dict(target=target, mode=mode, inventory=frozen, snapshot=snap)
    if step == "stage":
        stage.mkdir()
        if mode == "legacy" or v7:
            for key in frozen["files"]:
                if v7 and key == STATE:
                    continue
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
        if mode != "legacy":
            with (stage / "recovery.tar").open("xb") as stream:
                result = recovery.export(root, stream, state_only=bool(v7))
            require(result["owners"] == frozen["owners"])
            if mode == "oidc":
                require(result["decisions"] == evaluations)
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
        if mode == "legacy" or v7:
            for key, value in frozen["files"].items():
                if v7 and key == STATE:
                    continue
                require(inspect_db(restored / Path(key).name)[0] == value)
            require(digest(restored / "snapshot-manifest.json") == snap["manifest"])
        if mode != "legacy":
            dest = work / "replayed"
            with (restored / "recovery.tar").open("rb") as stream:
                result = recovery.restore(
                    stream,
                    dest,
                    require_decision=evaluations > 0,
                    minimum_members=len(frozen["owners"]),
                    state_only=bool(v7),
                )
            if v7:
                for key in frozen["files"]:
                    if key == STATE:
                        continue
                    (dest / key).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(restored / Path(key).name, dest / key)
            require(
                _copied_inventory(dest, mode, expected) == frozen
                and result["owners"] == frozen["owners"]
            )
            if mode == "oidc":
                require(result["decisions"] == evaluations)
            if not v7:
                require(
                    digest(dest / "snapshots/current/release.json") == snap["receipt"]
                )
            print(
                "Replay verified",
                len(result["owners"]),
                "members",
                result["decisions"],
                "decisions",
            )
    else:
        raise ValueError("Unknown phase")
    require(
        _copied_inventory(root, mode, expected) == frozen
        and snapshot(root, mode, v7) == snap
    )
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
            json.loads(Path("/recovery/policy.json").read_text(), object_pairs_hook=unique_keys),
        )
    except Exception:
        sys.exit("Recovery gate failed. Keep writers closed and inspect privately.")
