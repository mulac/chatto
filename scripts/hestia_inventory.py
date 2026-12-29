"""Compute an aggregate policy from a trusted PRIVATE roster on stdin, never the PVC."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps/property-predeploy"))
from gate import roster, require
from app.household import key
from app.members import owner_key


def policy(data):
    require(set(data) == {"issuer", "client", "subjects"})
    issuer, client, subjects = data["issuer"], data["client"], data["subjects"]
    require(isinstance(subjects, list) and len(set(subjects)) == len(subjects))
    require(
        all(
            isinstance(v, str) and v.strip() == v and v
            for v in [issuer, client, *subjects]
        )
    )
    shared = key(issuer, client)
    people = [owner_key(issuer, client, sub) for sub in subjects]
    return {"inventorySha256": roster(shared, [shared, *people])}


if __name__ == "__main__":
    try:
        print(json.dumps(policy(json.load(sys.stdin))))
    except Exception:
        sys.exit("Invalid private store roster")
