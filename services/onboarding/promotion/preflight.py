"""Check a verified, offline, restored household copy before the first cutover."""

import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path

GUARD = """CREATE TRIGGER require_workspace_profile_writer
    BEFORE INSERT ON profile_history
    WHEN json_extract(NEW.body, '$.profile_format') IS NOT 2
    BEGIN SELECT RAISE(ABORT, 'Incompatible profile writer. Restore the workspace release.');
    END"""


def check(root):
    state = root / "state"
    db = state / "user_state.sqlite"
    if os.environ.get("HESTIA_AUTH", "off") != "off":
        raise ValueError("Require offline household mode")
    if (
        any(p.is_symlink() for p in (root, state, db, root / "backups"))
        or not db.is_file()
    ):
        raise ValueError("Require a standalone restored database")
    for path in (
        state / "members",
        state / "member-index",
        root / "backups/before-assignment.tar",
    ):
        if path.is_symlink() or path.exists():
            raise ValueError("Reconcile prior assignment or member state")
    if db.stat().st_nlink != 1 or any(state.glob(db.name + "-*")):
        raise ValueError("Use a closed, verified restore without SQLite sidecars")
    with closing(
        sqlite3.connect(db.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as con:
        con.execute("PRAGMA trusted_schema=OFF")
        if (
            con.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or con.execute("PRAGMA foreign_key_check").fetchone()
        ):
            raise ValueError("Invalid household database")
        if con.execute("""SELECT 1 FROM sqlite_schema WHERE name IN
            ('owner_assignment','member_binding','browser_import','scoped_backup')""").fetchone():
            raise ValueError("Already assigned or scoped")
        trigger = con.execute("""SELECT sql FROM sqlite_schema WHERE type='trigger'
            AND name='require_workspace_profile_writer' AND tbl_name='profile_history'""").fetchone()
        if not trigger or trigger[0].split() != GUARD.split():
            raise ValueError("Missing or changed format-2 writer guard")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("restored", type=Path)
    check(parser.parse_args().restored)
    print(
        "Offline household structure verified. Ownership and recovery approval still required."
    )
