"""Private read-only preflight with the matching Hestia checkout on PYTHONPATH."""

import json
import sys
from pathlib import Path

from app import releases


def require(ok):
    if not ok:
        raise ValueError("Snapshot preflight mismatch")


def check(root, policy):
    root = root.resolve(strict=True)
    require(set(policy) == {"v7"})
    v7 = policy["v7"]
    require(set(v7) == {"files", "manifest"} and len(v7["files"]) == 9)
    expected = dict(v7["files"])
    require("manifest.json" not in expected and releases.RECEIPT not in expected)
    expected["manifest.json"] = v7["manifest"]
    require(set(releases.inventory(root)) == set(expected))
    entries = list(root.iterdir())
    require(
        {p.name for p in entries} == set(expected)
        and all(p.is_file() and not p.is_symlink() for p in entries)
    )
    release = releases.version(expected)
    require(releases.checksums(root) == expected)
    manifest = json.loads((root / "manifest.json").read_bytes())
    require(manifest["sha256"] == v7["files"])
    require(releases.validate(root, release) == expected)
    require({p.name for p in root.iterdir()} == set(expected))
    return dict(
        release=release,
        dataFiles=9,
        payloadBytes=sum(p.stat().st_size for p in entries),
        receiptBytes=len(json.dumps(expected, sort_keys=True).encode()),
    )


if __name__ == "__main__":
    try:
        source, catalogue = sys.argv[1:]
        print(json.dumps(check(Path(source), json.loads(Path(catalogue).read_bytes()))))
    except Exception:
        sys.exit("Stop. Source, approved catalogue or candidate validation failed.")
