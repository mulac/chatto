#!/usr/bin/env python3
"""Atomically bump all Hestia image pins and the Flux pre-deploy Job target digest.

A bump also retires the temporary web-assets override and the separate sweep pin.

Usage:
    python3 scripts/bump_hestia.py sha-<40hex> sha256:<64hex>
"""
from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from verify_hestia_pins import VerificationError, parse_property_pins  # noqa: E402

TAG_RE = re.compile(r"^sha-[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PROP_IMG_RE = re.compile(r"ghcr\.io/mulac/hestia:sha-[0-9a-f]{40}@sha256:[0-9a-f]{64}")

WEB_ASSETS_BLOCKS = (
    re.compile(r"      # Static web release from Hestia .*?\n      initContainers:\n        - name: web-assets\n.*?(?=      containers:\n)", re.S),
    re.compile(r"            - name: web-assets\n              mountPath: /app/frontend/dist\n              readOnly: true\n"),
    re.compile(r"        - name: web-bundle\n          configMap:\n            name: \S+\n        - name: web-assets\n          emptyDir:\n            sizeLimit: \S+\n"),
)


def bump_manifest(text: str, new_ref: str) -> str:
    """Move every Hestia pin to new_ref and drop the temporary frontend override."""
    current, _tag, _digest = parse_property_pins(text)
    if current == new_ref:
        return text
    if "- name: web-assets" in text:
        for block in WEB_ASSETS_BLOCKS:
            text, n = block.subn("", text)
            if n != 1:
                raise VerificationError("Could not remove the temporary web-assets override")
    text = PROP_IMG_RE.sub(new_ref, text)
    if parse_property_pins(text)[0] != new_ref:
        raise VerificationError("Bump did not apply")
    return text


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
    try:
        new_prop = bump_manifest(prop_text, new_ref)
    except VerificationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    prop_path.write_text(new_prop, encoding="utf-8")

    job_path = root / "apps" / "property-predeploy" / "job.yaml"
    job_text = job_path.read_text(encoding="utf-8")
    job_text = re.sub(
        r"(hestia\.mulac/release:\s*)property-predeploy-[0-9a-f]{12}(?:-[a-z0-9]+)?",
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
