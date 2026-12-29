"""Disposable drill. Run with the candidate checkout on PYTHONPATH and restic on PATH."""

import json
import os
import secrets
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps/property-predeploy"))
import gate
from app.members import fence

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
            "tests/test_auth.py::test_member_recovery",
        ],
        cwd=repo,
        check=True,
    )
    (root,) = base.glob("test_member_recovery[0-9]/source")
    paths = sorted((root / "state/members").glob("*/user_state.sqlite"))
    assert len(paths) == 2
    with closing(sqlite3.connect(root / gate.STATE)) as db, db:
        db.execute("CREATE TABLE owner_assignment(owner TEXT PRIMARY KEY)")
        db.execute("INSERT INTO owner_assignment VALUES(?)", (paths[0].parent.name,))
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
    return root, paths, work


def test_roundtrip(fixture, monkeypatch):
    root, paths, work = fixture

    def phase(name):
        gate.run(name, root, work, "oidc", TARGET)

    with fence(root / "state"), pytest.raises(BlockingIOError):
        phase("stage")
    # A failed attempt must not be reused.
    (work / "stage/recovery.tar").unlink(missing_ok=True)
    (work / "stage").rmdir()
    with closing(sqlite3.connect(paths[0])) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("CREATE TABLE wal_probe(value)")
        db.execute("INSERT INTO wal_probe VALUES(42)")
        db.commit()
        assert Path(str(paths[0]) + "-wal").stat().st_size > 0
        phase("stage")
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
    root, paths, work = fixture
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "legacy", gate.LEGACY)
    paths[1].rename(work / "missing")
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "oidc", TARGET)
    (root / "state/member-index").rename(work / "index")
    (root / "state/members").rename(work / "members")
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "legacy", gate.LEGACY)
    # Separate synthetic baseline. Never edit real member inventories.
    with closing(sqlite3.connect(root / gate.STATE)) as db, db:
        db.execute("DROP TABLE owner_assignment")
    monkeypatch.setenv("HESTIA_AUTH", "off")
    (root / "snapshots/current/release.json").unlink()
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "off", TARGET)
    gate.run("stage", root, work, "legacy", gate.LEGACY)
    assert not (root / "snapshots/current/release.json").exists()
