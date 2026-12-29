"""Disposable drill. Run with the candidate checkout on PYTHONPATH and restic on PATH."""

import json
import os
import shutil
import secrets
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps/property-predeploy"))
import gate
from app.members import fence, owner_key
from app.household import key
from app.scraper.sweep_index import ensure_schema

TARGET = "sha256:" + "1" * 64


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    repo = Path(os.environ["HESTIA_CHECKOUT"]).resolve()
    assert not any(os.environ.get(v) for v in ("HESTIA_STATE_DB", "HESTIA_DATA_DIR"))
    base = tmp_path / "fixtures"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--basetemp",
            base,
            "tests/test_auth.py::test_explicit_household",
        ],
        cwd=repo,
        check=True,
    )
    (root,) = base.glob("test_explicit_household[0-9]/source")
    # Independent fixture policy, not enumerated from the volume.
    issuer, client = "https://id.example", "house"
    shared = key(issuer, client)
    people = [owner_key(issuer, client, subject) for subject in ("one", "two")]
    policy = {"inventorySha256": gate.roster(shared, [shared, *people])}
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from hestia_inventory import policy as approved

    assert policy == approved(
        dict(issuer=issuer, client=client, subjects=["two", "one"])
    )
    assert policy != approved(dict(issuer=issuer, client=client, subjects=[]))
    paths = [root / "state/members" / owner / "user_state.sqlite" for owner in people]
    (root / "state/scraper").mkdir()
    with closing(sqlite3.connect(root / gate.EXTRA[0])) as db, db:
        ensure_schema(db)
    work = tmp_path / "scratch"
    work.mkdir()
    for k, v in {
        "HESTIA_AUTH": "oidc",
        "HESTIA_VERSION": "1.0.9999",
        "EXPECTED_RELEASE": "1.0.9999",
        "HESTIA_GIT_SHA": "1" * 40,
        "EXPECTED_COMMIT": "1" * 40,
    }.items():
        monkeypatch.setenv(k, v)
    return root, paths, work, policy


def encrypted_readback(work):
    # No inherited restic settings, no network or production repository.
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(work.parent),
        "RESTIC_REPOSITORY": str(work.parent / "repo"),
        "RESTIC_PASSWORD": secrets.token_hex(32),
    }

    def restic(*args):
        return subprocess.check_output(["restic", *args], cwd=work.parent, env=env)

    restic("init")
    result = restic("backup", "--json", "scratch/stage")
    snap = json.loads(result.splitlines()[-1])["snapshot_id"]
    assert len(snap) == 64
    restic("restore", snap, "--target", "scratch/verify")


def test_roundtrip(fixture, monkeypatch):
    root, paths, work, policy = fixture

    def phase(name):
        gate.run(name, root, work, "oidc", TARGET, policy)

    with fence(root / "state"), pytest.raises(BlockingIOError):
        phase("stage")
    assert not (work / "stage").exists()
    with closing(sqlite3.connect(paths[0])) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("CREATE TABLE wal_probe(value)")
        db.execute("INSERT INTO wal_probe VALUES(42)")
        db.commit()
        assert Path(str(paths[0]) + "-wal").stat().st_size > 0
        phase("stage")
        encrypted_readback(work)
        phase("verify")
        restored = work / "replayed" / paths[0].relative_to(root)
        with closing(sqlite3.connect(restored)) as copy:
            assert copy.execute("SELECT * FROM wal_probe").fetchall() == [(42,)]
        db.execute("INSERT INTO wal_probe VALUES(43)")
        db.commit()
        with pytest.raises(ValueError, match="gate mismatch"):
            phase("verify")
        db.execute("DELETE FROM wal_probe WHERE value=43")
        db.commit()
        archive = work / "verify/scratch/stage/recovery.tar"
        archive.write_bytes(b"truncated")
        with pytest.raises(ValueError, match="gate mismatch"):
            phase("verify")


def test_missing_and_legacy(fixture, monkeypatch):
    root, paths, work, policy = fixture
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "legacy", gate.LEGACY)
    paths[1].rename(work / "missing")
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "oidc", TARGET, policy)
    paths[1].parent.rename(work / "absent-directory")
    (root / "state/member-index" / paths[1].parent.name).unlink()
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "oidc", TARGET, policy)
    (root / "state/member-index").rename(work / "index")
    (root / "state/members").rename(work / "members")
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "legacy", gate.LEGACY)
    # Separate synthetic baseline. Never edit real member inventories.
    with closing(sqlite3.connect(root / gate.STATE)) as db, db:
        db.execute("DROP TABLE owner_assignment")
    (root / "backups").rename(work / "prior")
    monkeypatch.setenv("HESTIA_AUTH", "off")
    (root / "snapshots/current/release.json").unlink()
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "off", TARGET)
    gate.run("stage", root, work, "legacy", gate.LEGACY)
    assert not (root / "snapshots/current/release.json").exists()


def test_v7_auth_off_and_closed_readonly_wal(fixture, monkeypatch):
    source, _, work, _ = fixture
    from app.db import init_state_db

    old = work.parent / "prior-house"
    monkeypatch.setenv("HESTIA_AUTH", "off")
    monkeypatch.setenv("HESTIA_DATA_DIR", str(old))
    init_state_db()
    assert not (old / "state/user_state.sqlite-shm").exists()
    snap = old / "snapshots/current"
    shutil.copytree(source / "snapshots/current", snap)
    (snap / "release.json").unlink()
    for n in range(5):
        (snap / f"extra-{n}").write_bytes(b"fixture")
    v7 = dict(
        files={
            p.name: gate.digest(p) for p in snap.iterdir() if p.name != "manifest.json"
        },
        manifest=gate.digest(snap / "manifest.json"),
    )
    policy = {"v7": v7}
    state = old / "state"
    (old / gate.STATE).chmod(0o400)
    state.chmod(0o500)
    try:
        before = gate.source_files(old)
        with pytest.raises(ValueError):
            gate.run(
                "stage", old, work, "off", TARGET, {"v7": dict(v7, manifest="0" * 64)}
            )
        gate.run("stage", old, work, "off", TARGET, policy)
        encrypted_readback(work)
        gate.run("verify", old, work, "off", TARGET, policy)
        assert before == gate.source_files(old)
        assert not (snap / "release.json").exists()
        assert not (state / "user_state.sqlite-shm").exists()
        (snap / "extra-0").write_bytes(b"tampered")
        with pytest.raises(ValueError):
            gate.run("verify", old, work, "off", TARGET, policy)
    finally:
        state.chmod(0o700)
