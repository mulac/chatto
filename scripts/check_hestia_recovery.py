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
        env=dict(os.environ, HESTIA_DATA_DIR=str(tmp_path / "clean")),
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
    return setup_gate(root, paths, tmp_path, monkeypatch, policy)


def setup_gate(root, paths, tmp_path, monkeypatch, policy):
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
        history = json.loads((work / "stage/manifest.json").read_text())["inventory"][
            "history"
        ]
        assert sum(row["evaluation"] for row in history.values()) == 1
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


@pytest.fixture
def zero_household(tmp_path, monkeypatch):
    from app.assign_legacy import assign, frozen_inventory
    from app.db import init_state_db, get_state_conn
    from app.decisions.profiles import capture, latest

    root = tmp_path / "fresh"
    issuer, client = "https://id.example", "house"
    owner = key(issuer, client)
    monkeypatch.setenv("HESTIA_DATA_DIR", str(root))
    monkeypatch.delenv("HESTIA_STATE_DB", raising=False)
    monkeypatch.setenv("HESTIA_AUTH", "off")
    monkeypatch.setenv("HESTIA_ISSUER", issuer)
    monkeypatch.setenv("HESTIA_CLIENT_ID", client)
    from tests.test_transition_release import bundle

    (root / "snapshots").mkdir(parents=True)
    bundle(root / "snapshots/snap")
    (root / "snapshots/current").symlink_to("snap")
    init_state_db()
    # Create revisions only. Never insert or delete an evaluation.
    with closing(get_state_conn()) as db, db:
        for i in range(
            db.execute("SELECT count(*) FROM profile_history").fetchone()[0], 18
        ):
            prior = latest(db, "coastal_mum")
            capture(db, dict(prior, label=f"Fixture {i}"), prior, prior.get("cap_gbp"))
    assign(
        root,
        dict(
            issuer=issuer,
            client=client,
            scope="household",
            group="Hestia-users",
            shareHouseholdApproved=True,
            sourceSha256=frozen_inventory(root),
        ),
    )
    policy = {"inventorySha256": gate.roster(owner, [owner])}
    return setup_gate(
        root,
        [root / "state/members" / owner / "user_state.sqlite"],
        tmp_path,
        monkeypatch,
        policy,
    )


def test_zero_encrypted(zero_household):
    root, paths, work, policy = zero_household
    gate.run("stage", root, work, "oidc", TARGET, policy)
    frozen = json.loads((work / "stage/manifest.json").read_text())["inventory"]
    counts = dict(profile_history=18, evaluation=0, calibration_history=0)
    assert frozen["history"] == {
        gate.STATE: counts,
        str(paths[0].relative_to(root)): counts,
    }
    encrypted_readback(work)
    # Even matching stage and readback metadata must match the frozen database.
    for field in ("evaluation", "calibration_history"):
        manifests = [
            work / "stage/manifest.json",
            work / "verify/scratch/stage/manifest.json",
        ]
        original = manifests[0].read_bytes()
        forged = json.loads(original)
        forged["inventory"]["history"][gate.STATE][field] = 1
        for path in manifests:
            path.write_text(json.dumps(forged))
        with pytest.raises(ValueError, match="gate mismatch"):
            gate.run("verify", root, work, "oidc", TARGET, policy)
        for path in manifests:
            path.write_bytes(original)
    gate.run("verify", root, work, "oidc", TARGET, policy)
    assert (
        gate._copied_inventory(work / "replayed", "oidc", policy["inventorySha256"])
        == frozen
    )


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE evaluation",
        "DROP TABLE calibration_history",
        "ALTER TABLE evaluation RENAME COLUMN body TO missing",
        "DELETE FROM profile_history",
        "UPDATE profile_history SET body=json_set(body,'$.label','tampered')",
        "DELETE FROM profile_history WHERE rowid=(SELECT min(rowid) FROM profile_history WHERE track='coastal_mum')",
    ],
)
def test_invalid_history(zero_household, sql):
    root, _, work, policy = zero_household
    with closing(sqlite3.connect(root / gate.STATE)) as db, db:
        db.execute(sql)
    with pytest.raises(ValueError):
        gate.run("stage", root, work, "oidc", TARGET, policy)


def test_anchored_v7_encrypted_restore(fixture, monkeypatch):
    from app.db import init_state_db
    from tests.test_transition_coastal_gb_heatmap import _write_gb_coastal_snapshot

    source, _, work, _ = fixture
    old = work.parent / "anchored-house"
    monkeypatch.setenv("HESTIA_AUTH", "off")
    monkeypatch.setenv("HESTIA_DATA_DIR", str(old))
    init_state_db()
    snap = old / "snapshots" / gate.V7_NAME
    shutil.copytree(source / "snapshots/current", snap)
    (snap.parent / "current").symlink_to(snap.name)
    (snap / "release.json").unlink()
    _write_gb_coastal_snapshot(snap)
    for name in ("uk_towns.parquet", "uk_enrichments.parquet", "price_paid_resolved.parquet"):
        shutil.copyfile(snap / "uk_locations.parquet", snap / name)
    manifest = snap / "manifest.json"
    manifest.write_text(json.dumps({
        "files": {n: (snap / n).stat().st_size for n in gate.V7_FILES},
        "sha256": {n: gate.digest(snap / n) for n in gate.V7_FILES},
    }))
    # Fix the synthetic anchor before running either phase.
    monkeypatch.setattr(gate, "V7_MANIFEST", gate.digest(manifest))
    policy = {"v7": {"manifest": gate.V7_MANIFEST}}
    gate.run("stage", old, work, "off", TARGET, policy)
    encrypted_readback(work)
    gate.run("verify", old, work, "off", TARGET, policy)
    assert not (snap / "release.json").exists()
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ValueError):
        gate.run("verify", old, work, "off", TARGET, policy)
