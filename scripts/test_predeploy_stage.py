"""Tests for the SQLite staging script embedded in apps/property-predeploy/configmap.yaml."""
from __future__ import annotations

import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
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


if __name__ == "__main__":
    unittest.main()
