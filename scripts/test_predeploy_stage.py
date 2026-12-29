"""Tests for the SQLite staging script embedded in apps/property-predeploy/configmap.yaml."""
from __future__ import annotations

import fcntl
import io
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def stage_script() -> str:
    text = (ROOT / "apps" / "property-predeploy" / "configmap.yaml").read_text(encoding="utf-8")
    body = text.split("  stage-state.py: |\n", 1)[1].split("  backup-and-verify.sh: |\n", 1)[0]
    return textwrap.dedent(body)


class TestStage(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.state = self.tmp / "data" / "state"
        self.state.mkdir(parents=True)
        self.script = self.tmp / "stage.py"
        self.script.write_text(stage_script())
        self.db = self.state / "user_state.sqlite"
        conn = sqlite3.connect(self.db)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE t(x)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()
        conn.close()

    def run_stage(self) -> None:
        env = dict(os.environ, HESTIA_DATA_DIR=str(self.tmp / "data"),
                   HESTIA_STAGE_DIR=str(self.tmp / "scratch" / "stage"),
                   HESTIA_TARGET_DIGEST="sha256:" + "a" * 64)
        (self.tmp / "scratch").mkdir(exist_ok=True)
        res = subprocess.run([sys.executable, str(self.script)], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def staged_rows(self) -> int:
        stage = self.tmp / "scratch" / "stage"
        self.assertEqual(sorted(p.name for p in stage.iterdir()), ["SHA256SUMS", "manifest.json", "user_state.sqlite"])
        conn = sqlite3.connect(stage / "user_state.sqlite")
        try:
            return conn.execute("SELECT count(*) FROM t").fetchone()[0]
        finally:
            conn.close()

    def test_idle_wal_db_in_read_only_dir(self) -> None:
        self.state.chmod(0o555)
        self.addCleanup(self.state.chmod, 0o755)
        self.run_stage()
        self.assertEqual(self.staged_rows(), 1)
        self.assertEqual([p.name for p in self.state.iterdir()], ["user_state.sqlite"])

    def test_wal_without_shm_keeps_uncheckpointed_rows(self) -> None:
        other = self.tmp / "other.sqlite"
        shutil.copyfile(self.db, other)
        conn = sqlite3.connect(other)
        self.addCleanup(conn.close)
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("INSERT INTO t VALUES (2)")
        conn.commit()
        shutil.copyfile(other, self.db)
        shutil.copyfile(f"{other}-wal", f"{self.db}-wal")
        self.run_stage()
        self.assertEqual(self.staged_rows(), 2)

    def test_open_wal_db(self) -> None:
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        conn.execute("INSERT INTO t VALUES (2)")
        conn.commit()
        self.run_stage()
        self.assertEqual(self.staged_rows(), 2)


    A, B = "1" * 64, "2" * 64

    def call(self, *args, **extra):
        env = dict(os.environ, HESTIA_DATA_DIR=str(self.tmp / "data"),
                   HESTIA_STAGE_DIR=str(self.tmp / "scratch" / "stage"),
                   HESTIA_TARGET_DIGEST="sha256:" + "a" * 64, HESTIA_FENCE_WAIT="0", **extra)
        (self.tmp / "scratch").mkdir(exist_ok=True)
        return subprocess.run([sys.executable, str(self.script), *args], env=env, capture_output=True, text=True)

    @property
    def stage(self):
        return self.tmp / "scratch" / "stage"

    def sql(self, path, *stmts):
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA journal_mode=WAL")
        for s in stmts:
            conn.execute(s)
        conn.commit()
        return conn

    def member(self, owner, bound=None):
        d = self.state / "members" / owner
        d.mkdir(parents=True)
        (self.state / "member-index").mkdir(exist_ok=True)
        (self.state / "member-index" / owner).touch()
        db = d / "user_state.sqlite"
        self.sql(db, "CREATE TABLE member_binding(owner TEXT PRIMARY KEY)",
                 f"INSERT INTO member_binding VALUES ('{bound or owner}')", "CREATE TABLE t(x)").close()
        return db

    def assign(self, owner, shared=False):
        if shared:
            self.sql(self.db, "CREATE TABLE owner_assignment(owner TEXT PRIMARY KEY, scope TEXT NOT NULL)",
                     f"INSERT INTO owner_assignment VALUES ('{owner}', 'household')").close()
        else:
            self.sql(self.db, "CREATE TABLE owner_assignment(owner TEXT PRIMARY KEY)",
                     f"INSERT INTO owner_assignment VALUES ('{owner}')").close()

    def archive(self):
        (self.tmp / "data" / "backups").mkdir(exist_ok=True)
        with tarfile.open(self.tmp / "data" / "backups" / "before-assignment.tar", "w") as tar:
            tar.addfile(tarfile.TarInfo("inventory.json"), io.BytesIO())

    def fails(self, text, *args, **extra):
        res = self.call(*args, **extra)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(text, res.stderr)

    def test_members_backed_up_and_verified(self):
        self.assign(self.A)
        self.archive()
        self.member(self.A)
        live = self.sql(self.member(self.B), "PRAGMA wal_autocheckpoint=0", "INSERT INTO t VALUES (7)")
        self.addCleanup(live.close)
        res = self.call(HESTIA_EXPECT_LAYOUT="members")
        self.assertEqual(res.returncode, 0, res.stderr)
        m = json.loads((self.stage / "manifest.json").read_text())
        self.assertEqual(m["members"], [self.A, self.B])
        self.assertEqual(m["assignment"], {"scope": "private", "owner": self.A})
        self.assertEqual(m["files"][f"members/{self.B}/user_state.sqlite"]["tables"]["t"], 1)
        self.assertIn("before-assignment.tar", m["files"])
        self.assertIn(f"members/{self.B}/user_state.sqlite", (self.stage / "SHA256SUMS").read_text())
        restored = self.tmp / "restored"
        shutil.copytree(self.stage, restored)
        (self.tmp / "id").write_text("abcd1234")
        res = self.call("verify", str(restored), HESTIA_SNAPSHOT_ID_FILE=str(self.tmp / "id"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("snapshot=abcd1234", res.stdout)
        (restored / "members" / self.B / "user_state.sqlite").unlink()
        self.fails("file set mismatch", "verify", str(restored))

    def test_household_assignment(self):
        self.assign(self.A, shared=True)
        db = self.member(self.A)
        self.fails("household binding mismatch")
        self.sql(db, "CREATE TABLE household_binding(workspace TEXT PRIMARY KEY)",
                 f"INSERT INTO household_binding VALUES ('{self.A}')").close()
        self.run_stage()

    def test_known_disposable_files_allowed(self):
        for n in ("detail_cache.sqlite", "live_listings.attempt.json"):
            (self.state / n).write_text("x")
        (self.state / "scraper" / "work").mkdir(parents=True)
        self.run_stage()

    def test_unexpected_layout_fails(self):
        (self.state / "new_state.sqlite").write_text("x")
        self.fails("unexpected entry in state")
        (self.state / "new_state.sqlite").unlink()
        (self.tmp / "data" / "other").mkdir()
        self.fails("unexpected entry in data volume")

    def test_missing_member_db_fails(self):
        self.member(self.A)
        shutil.rmtree(self.state / "members" / self.A)
        self.fails("disagree")

    def test_extra_member_file_fails(self):
        self.member(self.A).with_name("notes.db").write_text("x")
        self.fails("unexpected entry in member state")

    def test_wrong_binding_fails(self):
        self.member(self.A, bound=self.B)
        self.fails("member binding mismatch")

    def test_assignment_without_member_fails(self):
        self.assign(self.A)
        self.fails("no member DB")

    def test_interrupted_assignment_fails(self):
        self.archive()
        self.fails("interrupted assignment")

    def test_expected_layout_enforced(self):
        self.fails("expected members", HESTIA_EXPECT_LAYOUT="members")
        self.member(self.A)
        self.fails("expected legacy", HESTIA_EXPECT_LAYOUT="legacy")

    def test_busy_state_fails(self):
        fd = os.open(self.state, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_SH)
        self.fails("busy")


class TestCoverage(unittest.TestCase):
    def test_nightly_must_be_member_aware(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import verify_hestia_pins as vhp
        text = (ROOT / "apps" / "property" / "property.yaml").read_text(encoding="utf-8")
        vhp.verify_backup_coverage(text)
        with self.assertRaises(vhp.VerificationError):
            vhp.verify_backup_coverage(text.replace('"app.recovery", "nightly"', '"other"'))
        oidc = text.replace("            - name: HESTIA_AUTH\n              value: oidc\n", "")
        with self.assertRaises(vhp.VerificationError):
            vhp.verify_backup_coverage(oidc)


if __name__ == "__main__":
    unittest.main()
