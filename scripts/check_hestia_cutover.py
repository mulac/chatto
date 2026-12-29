"""Authorized lab only. Read the named Job and Flux statuses before reopening writers."""

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

import verify_hestia_pins as pins
from hestia_release import require


def ready(obj, kind):
    meta, status = obj["metadata"], obj["status"]
    require(not meta.get("deletionTimestamp"))
    (condition,) = [c for c in status["conditions"] if c["type"] == kind]
    require(condition["status"] == "True")


def validate(job, flux, expected, since, commit):
    meta = job["metadata"]
    status = job["status"]
    require(re.fullmatch("[a-f0-9]{40}", commit) and since.endswith("Z"))
    require(
        meta["namespace"] == "property"
        and meta["name"] == expected["metadata"]["name"]
        and meta["uid"]
    )
    for key in ("hestia.mulac/release", "hestia.mulac/target-digest"):
        require(meta["annotations"][key] == expected["metadata"]["annotations"][key])
    ready(job, "Complete")
    require(
        status["succeeded"] == 1
        and not status.get("failed")
        and not status.get("active")
    )
    require(
        datetime.fromisoformat(since)
        < datetime.fromisoformat(meta["creationTimestamp"])
        <= datetime.fromisoformat(status["startTime"])
        <= datetime.fromisoformat(status["completionTime"])
        <= datetime.now(timezone.utc)
    )
    for field in ("initContainers", "containers"):
        actual = job["spec"]["template"]["spec"][field]
        desired = expected["spec"]["template"]["spec"][field]
        require(
            [(c["name"], c["image"], c["command"], c["env"]) for c in actual]
            == [(c["name"], c["image"], c["command"], c["env"]) for c in desired]
        )
    require(
        len(flux) == 2
        and {v["metadata"]["name"] for v in flux} == {"property", "property-predeploy"}
    )
    for obj in flux:
        ready(obj, "Ready")
        status = obj["status"]
        require(
            obj["metadata"]["namespace"] == "flux-system"
            and not obj["spec"].get("suspend")
            and status["observedGeneration"] == obj["metadata"]["generation"]
            and status["lastAppliedRevision"]
            == status["lastAttemptedRevision"]
            == "main@sha1:" + commit
        )


def get(namespace, kind, name):
    return json.loads(
        subprocess.check_output(
            ["kubectl", "-n", namespace, "get", kind, name, "-o", "json"],
            stderr=subprocess.DEVNULL,
        )
    )


def main(commit, since):
    root = Path(__file__).resolve().parents[1]
    require(
        subprocess.check_output(
            ["git", "-C", root, "rev-parse", "HEAD"], text=True
        ).strip()
        == commit
    )
    require(
        not subprocess.check_output(
            ["git", "-C", root, "status", "--porcelain", "--untracked-files=no"]
        )
    )
    lock = json.loads((root / "scripts/hestia-release.json").read_text())
    pins.verify_predeploy_alignment(root, lock["index"])
    pins.trusted_release(lock)
    (expected,) = [
        d
        for d in yaml.safe_load_all(pins.r.render(root / "apps/property-predeploy"))
        if d["kind"] == "Job"
    ]
    job = get("property", "job", expected["metadata"]["name"])
    flux = [
        get("flux-system", "kustomizations.kustomize.toolkit.fluxcd.io", name)
        for name in ("property-predeploy", "property")
    ]
    validate(job, flux, expected, since, commit)
    print(
        "Verified",
        commit,
        job["metadata"]["name"],
        job["metadata"]["uid"],
        job["status"]["completionTime"],
    )


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception:
        sys.exit("Cutover proof failed. Keep writers fenced.")
