"""Offline integration tests. Explicit invocation requires the private sibling checkout."""

import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
import yaml
from prepare import OLD, PATH, prepare, workloads

DIGEST = "sha256:" + "b" * 64


def run(*args, cwd=None, env=None, check=True, **kwargs):
    return subprocess.run(
        args, cwd=cwd, env=env, check=check, capture_output=True, text=True, **kwargs
    )


@pytest.fixture(scope="module")
def release(tmp_path_factory):
    folder = tmp_path_factory.mktemp("release")
    repo = Path(os.environ["HESTIA_CHECKOUT"]).resolve()
    sha = run("git", "rev-parse", "HEAD", cwd=repo).stdout.strip()
    pins = folder / "pins"
    run("bash", "deploy/pin-image.sh", sha, DIGEST, "1.0.999", pins, cwd=repo)
    run("bash", pins / "render.sh", folder)
    for part in ("app", "predeploy"):
        (folder / part).mkdir()
        (folder / f"{part}.yaml").rename(folder / part / "all.yaml")
    run(
        sys.executable,
        pins / "validate.py",
        folder / "app/all.yaml",
        folder / "predeploy/all.yaml",
        "--expect-images",
        "4",
    )
    return folder, repo, sha


@pytest.mark.parametrize("rev", ["6e54a414", "ad1a2fc", "d3c9ed40"])
def test_old_release(release, rev):
    artifact, repo, _ = release
    sha = run("git", "rev-parse", rev, cwd=repo).stdout.strip()
    with pytest.raises(ValueError, match="release tree"):
        prepare(Path(PATH), artifact, repo, sha, DIGEST)


def test_reject_drift_and_inconsistent_artifacts(release, tmp_path):
    artifact, repo, sha = release
    for old in OLD:
        with pytest.raises(ValueError, match="new immutable index"):
            prepare(Path(PATH), artifact, repo, sha, "sha256:" + old)
    for digest in ["latest", "sha256:" + "a" * 64]:
        with pytest.raises(ValueError):
            prepare(Path(PATH), artifact, repo, sha, digest)
    drift = tmp_path / "other"
    drift.write_bytes(Path(PATH).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="post-164"):
        prepare(drift, artifact, repo, sha, DIGEST)
    altered = tmp_path / "changed"
    shutil.copytree(artifact / "app", altered / "app")
    shutil.copytree(artifact / "predeploy", altered / "predeploy")
    for part, before, after in (
        ("app", sha, "0" * 40),
        ("app", "app.recovery", "app.unrelated"),
        ("app", "HESTIA_DATA_DIR", "HESTIA_AUTH"),
        ("predeploy", DIGEST, "sha256:" + "c" * 64),
    ):
        path = altered / part / "all.yaml"
        original = path.read_text()
        assert before in original
        path.write_text(original.replace(before, after))
        with pytest.raises(ValueError):
            prepare(Path(PATH), altered, repo, sha, DIGEST)
        path.write_text(original)


def test_render_and_run_backup(release, tmp_path):
    artifact, repo, sha = release
    patch = prepare(Path(PATH), artifact, repo, sha, DIGEST)
    root = tmp_path / "review"
    shutil.copytree(Path(PATH).parent, (root / PATH).parent)

    def render():
        return run("kustomize", "build", (root / PATH).parent).stdout

    before = render()
    run("git", "apply", "-", cwd=root, input=patch)
    after = render()
    assert "HESTIA_AUTH" not in after and "JOIN_ENABLED" not in after
    expected = list(yaml.safe_load_all(before))
    for obj in expected:
        if obj["kind"] not in ("Deployment", "CronJob"):
            continue
        spec = obj["spec"]
        if obj["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        (container,) = spec["template"]["spec"]["containers"]
        container["image"] = f"ghcr.io/mulac/hestia:sha-{sha}@{DIGEST}"
        if obj["metadata"]["name"] == "property-state-backup":
            container.pop("args")
            container["command"] = ["python", "-m", "app.recovery", "nightly"]
    assert expected == list(yaml.safe_load_all(after))
    command = workloads(after)["property-state-backup"]["command"]
    # Hestia builds synthetic signed sessions, per-member WAL history, profile
    # revisions, saved/hidden homes and verifies them after restore.
    fixtures = tmp_path / "fixtures"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("HESTIA_", "JOIN_", "PYTHONPATH"))
    }
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    run(
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "--basetemp",
        fixtures,
        "tests/test_auth.py::test_member_recovery",
        cwd=repo,
        env=env,
    )
    (data,) = fixtures.glob("test_member_recovery[0-9]/source")
    backups = data / "backups"
    backups.rename(data / "previous")
    env["HESTIA_DATA_DIR"] = str(data)
    with closing(
        sqlite3.connect(next((data / "state/members").glob("*/user_state.sqlite")))
    ) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE wal_probe(value)")
        db.execute("INSERT INTO wal_probe VALUES (42)")
        db.commit()
        run(*command, cwd=repo, env=env)
        (archive,) = backups.glob("state-*.tar")
        target = tmp_path / "restored"
        result = run(
            "python",
            "-m",
            "app.recovery",
            "restore",
            archive,
            target,
            "--state-only",
            "--minimum-members",
            "2",
            cwd=repo,
            env=env,
        )
        assert "2 member databases and 2 decisions" in result.stdout
        path = Path(db.execute("PRAGMA database_list").fetchone()[2]).relative_to(data)
        with closing(sqlite3.connect(target / path)) as copy:
            assert copy.execute("SELECT value FROM wal_probe").fetchall() == [(42,)]
    (data / path).rename(tmp_path / "missing")
    assert run(*command, cwd=repo, env=env, check=False).returncode
    assert list(backups.glob("state-*.tar")) == [archive]

    # A standalone household has no registered members. Only use the already
    # synthetic household file. Never remove a member tree from a live volume.
    from preflight import check

    household = tmp_path / "household"
    (household / "state").mkdir(parents=True)
    legacy = household / "state/user_state.sqlite"
    with (
        closing(sqlite3.connect(data / "state/user_state.sqlite")) as src,
        closing(sqlite3.connect(legacy)) as dst,
    ):
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
    with pytest.raises(ValueError, match="prior assignment"):
        check(data)
    run(sys.executable, Path(__file__).with_name("preflight.py"), household, env=env)
    env["HESTIA_DATA_DIR"] = str(household)
    run(*command, cwd=repo, env=env)
    (baseline,) = (household / "backups").glob("state-*.tar")
    run(
        "python",
        "-m",
        "app.recovery",
        "restore",
        baseline,
        tmp_path / "legacy-check",
        "--state-only",
        "--allow-empty-history",
        cwd=repo,
        env=env,
    )
    with closing(sqlite3.connect(legacy)) as db:
        db.execute("CREATE TABLE owner_assignment(owner)")
        with pytest.raises(ValueError, match="assigned"):
            check(household)
        db.execute("DROP TABLE owner_assignment")
        db.execute("DROP TRIGGER require_workspace_profile_writer")
        with pytest.raises(ValueError, match="guard"):
            check(household)
