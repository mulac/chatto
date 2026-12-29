#!/usr/bin/env python3
"""Atomically bump all Hestia image pins and the Flux pre-deploy Job target digest.

Usage:
    python3 scripts/bump_hestia.py sha-<40hex> sha256:<64hex>
"""
from __future__ import annotations

import pathlib
import re
import sys

TAG_RE = re.compile(r"^sha-[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PROP_IMG_RE = re.compile(r"ghcr\.io/mulac/hestia:sha-[0-9a-f]{40}@sha256:[0-9a-f]{64}")


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not TAG_RE.match(argv[1]) or not DIGEST_RE.match(argv[2]):
        print("Usage: python3 scripts/bump_hestia.py sha-<40hex> sha256:<64hex>", file=sys.stderr)
        return 2
    tag, digest = argv[1], argv[2]
    short = digest.split(":", 1)[1][:12]
    new_ref = f"ghcr.io/mulac/hestia:{tag}@{digest}"

    root = pathlib.Path(__file__).resolve().parent.parent
    prop_path = root / "apps" / "property" / "property.yaml"
    prop_text = prop_path.read_text(encoding="utf-8")
    new_prop, n = PROP_IMG_RE.subn(new_ref, prop_text)
    if n != 3:
        print(f"ERROR: expected 3 Hestia image pins in {prop_path}, found {n}", file=sys.stderr)
        return 1
    prop_path.write_text(new_prop, encoding="utf-8")

    job_path = root / "apps" / "property-predeploy" / "job.yaml"
    job_text = job_path.read_text(encoding="utf-8")
    job_text = re.sub(
        r"(hestia\.mulac/release:\s*)property-predeploy-[0-9a-f]{12}",
        rf"\g<1>property-predeploy-{short}",
        job_text,
    )
    job_text = re.sub(
        r"(hestia\.mulac/target-digest:\s*)sha256:[0-9a-f]{64}",
        rf"\g<1>{digest}",
        job_text,
    )
    job_text = re.sub(
        r'(name:\s*HESTIA_TARGET_DIGEST\s*\n\s*value:\s*")sha256:[0-9a-f]{64}(")',
        rf"\g<1>{digest}\g<2>",
        job_text,
    )
    job_path.write_text(job_text, encoding="utf-8")
    print(f"Updated 3 pins in apps/property/property.yaml and pre-deploy target to {short} ({digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
