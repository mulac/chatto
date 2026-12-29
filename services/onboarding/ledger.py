"""Offline invitation ledger provisioning and disaster recovery."""

import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import UUID, uuid4

DATABASE = Path("/state/invitations.sqlite")
SCHEMA = """CREATE TABLE IF NOT EXISTS invitations (
    id TEXT PRIMARY KEY, policy TEXT NOT NULL, digest TEXT UNIQUE, expires INTEGER,
    state TEXT, subject TEXT, resource TEXT NOT NULL)"""


def verify(db):
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("Damaged ledger")
    if db.execute("SELECT count(*) FROM ledger").fetchone() != (1,):
        raise ValueError("Missing ledger identity")
    db.execute("SELECT resource FROM invitations LIMIT 0")


def create(path, source=None):
    # Only fresh destinations. Never install an unmodified historical database.
    with path.open("xb"):
        path.chmod(0o600)
    identity = str(uuid4())
    with closing(sqlite3.connect(path)) as db, db:
        if source is None:
            db.execute(SCHEMA)
            db.execute("CREATE TABLE ledger(id TEXT PRIMARY KEY)")
        else:
            with closing(
                sqlite3.connect(
                    source.resolve(strict=True).as_uri() + "?mode=ro", uri=True
                )
            ) as prior:
                verify(prior)
                prior.backup(db)
            verify(db)
            # A backup cannot attest which active links were spent after its cutoff.
            db.execute("UPDATE invitations SET state='revoked' WHERE state='active'")
            db.execute("DELETE FROM ledger")
        db.execute("INSERT INTO ledger VALUES (?)", (identity,))
        verify(db)
    return identity


def snapshot(source, dest):
    with dest.open("xb"):
        dest.chmod(0o600)
    with (
        closing(
            sqlite3.connect(source.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
        ) as db,
        closing(sqlite3.connect(dest)) as copy,
    ):
        db.backup(copy)
        verify(copy)


def retire(path, invitation):
    """Terminal action after an operator reconciles Pocket ID with writers stopped."""
    with (
        closing(
            sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=rw", uri=True)
        ) as db,
        db,
    ):
        verify(db)
        if not db.execute(
            "UPDATE invitations SET state='revoked' WHERE id=? AND state='pending'",
            (str(invitation),),
        ).rowcount:
            raise ValueError("No pending claim to retire")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("initialize")
    sub.add_parser("backup").add_argument("archive", type=Path)
    restore = sub.add_parser("recover")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--provider-reconciled", action="store_true", required=True)
    resolved = sub.add_parser("retire")
    resolved.add_argument("invitation", type=UUID)
    resolved.add_argument("--provider-reconciled", action="store_true", required=True)
    args = parser.parse_args()
    if args.operation == "retire":
        retire(DATABASE, args.invitation)
        return
    if args.operation == "backup":
        snapshot(DATABASE, args.archive)
    else:
        print(create(DATABASE, getattr(args, "archive", None)))


if __name__ == "__main__":
    main()
