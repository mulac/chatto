"""Rehearse the actual publisher's remote verification on a synthetic bundle only."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import duckdb
import pytest
from app import releases
from check_snapshot import check
from tests.test_transition_release import bundle
from tests.test_transition_coastal_gb_heatmap import _write_gb_coastal_snapshot


def drill(tmp):
    base, regional, old, new = (
        tmp / name for name in ("base", "regional", "original", "snap-copy")
    )
    bundle(base)
    regional.mkdir()
    _write_gb_coastal_snapshot(regional)
    with duckdb.connect() as db:
        for name in ("uk_towns", "uk_enrichments", "iod_postcode"):
            db.execute(
                "COPY (SELECT 'fixture' AS name) TO ? (FORMAT PARQUET)",
                [str(regional / (name + ".parquet"))],
            )
    files = releases.assemble(base, regional, old)
    data = dict(files)
    manifest = data.pop("manifest.json")
    policy = {"v7": dict(files=data, manifest=manifest)}
    plan = check(old, policy)
    with pytest.raises(ValueError):
        check(old, {"v7": dict(files=data, manifest="0" * 64)})
    (old / "unexpected").touch()
    with pytest.raises(ValueError):
        check(old, policy)
    (old / "unexpected").unlink()
    output = subprocess.check_output(
        [sys.executable, "-m", "app.releases", str(old), "--inventory"], text=True
    ).splitlines()
    assert output[0] == plan["release"] and set(output[1:]) == set(files)
    (tmp / "current").symlink_to(old)
    new.mkdir()
    for name in output[1:]:
        shutil.copyfile(old / name, new / name)
    script = Path("deploy/publish-snapshot.sh").read_text()
    verify = script.split("remote python -c '", 1)[1].split('\' "$DEST"', 1)[0]
    cmd = [sys.executable, "-c", verify, new, *output]
    item = new / "uk_towns.parquet"
    item.write_bytes(b"tamper")
    assert (
        subprocess.run(cmd, capture_output=True).returncode
        and not (new / releases.RECEIPT).exists()
    )
    shutil.copyfile(old / item.name, item)
    subprocess.run(cmd, check=True)
    releases.verify_receipt(new)
    assert (
        releases.validate(new, plan["release"]) == files
        and releases.snapshot_version(new) == plan["release"]
    )
    assert (new / releases.RECEIPT).stat().st_size == plan["receiptBytes"]
    assert (tmp / "current").resolve() == old and check(old, policy) == plan
    print(
        "Verified publisher seal on a fresh synthetic copy, 9 data hashes and manifest unchanged"
    )


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        drill(Path(folder))
