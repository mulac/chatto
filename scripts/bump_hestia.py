"""Prepare one reviewed Git diff from a successful Hestia main run. Never deploy."""

import hashlib
import json
import pathlib
import re
import secrets
import sys

import hestia_release as r
import verify_hestia_pins as pins


def remove_web_override(text):
    # Preserve unrelated YAML and comments byte-for-byte. Fail closed if the
    # reviewed #180 source or either intermediate result has drifted.
    r.require(hashlib.sha256(text.encode()).hexdigest() == r.BOOTSTRAP_FILE)
    # Normalize in memory only. The only output is the full candidate.
    text = text.replace(r.INTERIM_REF, r.BASE_REF)
    r.require(hashlib.sha256(text.encode()).hexdigest()
              == "29849775e200d605c3959c1819c3a2c8d633e927f4c78d947cbf044b6f3156a6")
    for start, end in (
        ("      # Static web release from Hestia ", "      containers:"),
        ("            - name: web-assets", "            - name: data"),
        ("        - name: web-bundle", "        - name: data"),
    ):
        i = text.index(start)
        text = text[:i] + text[text.index(end, i):]
    r.require(hashlib.sha256(text.encode()).hexdigest()
              == "db6a78258e894cb29044e2f5f7d1cb0c5938d9184937514a6a1364930bb883c3")
    return text


def prepare(root, lock):
    r.validate(lock)
    prop = root / "apps/property/property.yaml"
    job = root / "apps/property-predeploy/job.yaml"
    old = prop.read_text()
    ref, _, digest = pins.parse_property_pins(old)
    if digest == r.OLD:
        old = remove_web_override(old)
    image = f"ghcr.io/{r.REPO}:sha-{lock['sha']}@{lock['index']}"
    text = old.replace(ref, image)
    backup = r.containers(text)[r.BACKUP]
    if backup["command"] == ["python", "-c"]:
        r.require(ref.endswith(r.OLD))
        start = text.index('              command: ["python", "-c"]')
        end = text.index("              volumeMounts:", start)
        text = (
            text[:start]
            + '              command: ["python", "-m", "app.recovery", "nightly"]\n'
            + text[end:]
        )
    rendered = r.property_render(root, text)
    apps = r.containers(rendered)
    mode = r.auth(apps[r.API])
    r.require(r.auth(apps[r.BACKUP]) == mode)
    short = lock["index"][7:19]
    nonce = secrets.token_hex(6)
    data = job.read_text()

    def edit(pattern, replacement, count):
        nonlocal data
        data, n = re.subn(pattern, lambda m: m[1] + replacement, data, flags=re.M)
        r.require(n == count)

    edit(r"^(    hestia.mulac/target-digest: ).+$", lock["index"], 1)
    edit(r"^(          image: )(?:python:|ghcr.io/mulac/hestia:).+$", image, 2)
    for name, value in {
        "GATE_MODE": mode,
        "HESTIA_AUTH": mode,
        "EXPECTED_COMMIT": lock["sha"],
        "EXPECTED_RELEASE": lock["version"],
        "HESTIA_TARGET_DIGEST": lock["index"],
    }.items():
        edit(
            r"(            - name: " + name + r"\n              value: ).+$",
            json.dumps(value, ensure_ascii=True),
            3 if name == "HESTIA_TARGET_DIGEST" else 2,
        )
    release = f"property-predeploy-{short}-{mode}-{nonce}-{pins.cutover(root, lock, text, data, nonce)}"
    edit(r"^(    hestia.mulac/release: ).+$", release, 1)
    pins.check_job(rendered, data, lock)
    return {
        prop: text,
        job: data,
        root / "scripts/hestia-release.json": json.dumps(lock, indent=2, sort_keys=True)
        + "\n",
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts/bump_hestia.py HESTIA_MAIN_RUN_ID")
    files = prepare(pathlib.Path(__file__).resolve().parents[1], r.proof(sys.argv[1]))
    for path, content in files.items():
        path.write_text(content)
    print(
        "Review all three files together. Require registry CI and independent run verification."
    )
