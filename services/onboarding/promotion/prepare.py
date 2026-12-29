"""Generate a review-only patch. Never contact a registry, cluster or working tree writer."""

import argparse
import difflib
import hashlib
import re
import subprocess
import sys
from pathlib import Path

import yaml

PATH = "apps/property/property.yaml"
BASE = "db4edb24aeb7f7d16450264d4042244ad911519ebc02d9947c7d5256c296d444"
SOURCE = "2c9d48fec865a9a6217f1677fa9bd8c7df1b7df2ec205edd65fe47b6facabc85"
OLD = {
    "5fd23a1653f60a40a5a4f4e9cb2a0dc727dcc18eb9c85ce8217387d90b726261",
    "596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def",
    "44c4689510acc1a397184b4d1c1580c1179f8d3d84027f6de376be5adcb22146",
}
NIGHTLY = ["python", "-m", "app.recovery", "nightly"]


def source(repo, sha):
    if not re.fullmatch("[a-f0-9]{40}", sha):
        raise ValueError("Require the full release commit")
    tree = subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "-C",
            repo,
            "ls-tree",
            "--full-tree",
            "-rz",
            sha,
        ]
    )
    # Permit the separately reviewed CI migration. Require all other tracked
    # entries (including Dockerfile, dependencies and deploy) to match.
    entries = [
        e for e in tree.split(b"\0") if not e.endswith(b"\t.github/workflows/ci.yml")
    ]
    if hashlib.sha256(b"\0".join(entries)).hexdigest() != SOURCE:
        raise ValueError("Review the changed release tree before promotion")


def workloads(text):
    result = {}
    for doc in yaml.safe_load_all(text):
        if not doc or doc["kind"] not in {"Job", "CronJob", "Deployment"}:
            continue
        if doc["metadata"]["namespace"] != "property":
            raise ValueError("Wrong namespace")
        name = doc["metadata"]["name"]
        spec = doc["spec"]
        if doc["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        pod = spec["template"]["spec"]
        if name in result or pod.get("initContainers"):
            raise ValueError("Unexpected workload")
        (container,) = pod["containers"]
        result[name] = container
    return result


def prepare(manifest, artifact, repo, sha, digest):
    original = manifest.read_bytes()
    if hashlib.sha256(original).hexdigest() != BASE:
        raise ValueError("Require unchanged post-164 property manifest")
    source(repo, sha)
    if not re.fullmatch("sha256:[a-f0-9]{64}", digest) or digest[7:] in OLD:
        raise ValueError("Require a new immutable index")
    image = f"ghcr.io/mulac/hestia:sha-{sha}@{digest}"
    app = workloads((artifact / "app/all.yaml").read_text())
    jobs = workloads((artifact / "predeploy/all.yaml").read_text())
    ((name, job),) = jobs.items()
    if (
        not re.fullmatch(r"property-predeploy-1-0-[0-9]+", name)
        or [v.get("value") for v in job["env"] if v["name"] == "HESTIA_RELEASE_ID"]
        != [name.removeprefix("property-predeploy-").replace("-", ".")]
        or job["command"] != ["python", "/app/deploy/prerelease.py"]
        or job.get("args")
        or set(app)
        != {"property-api", "property-state-backup", "property-listing-sweep"}
        or any(c["image"] != image for c in [job, *app.values()])
        or any(
            c.get("envFrom")
            or any(v["name"] == "HESTIA_AUTH" for v in c.get("env", []))
            for c in [job, *app.values()]
        )
    ):
        raise ValueError("Require one pinned auth-off release and predeploy job")

    before = original.decode()
    current = workloads(before)
    (old,) = {c["image"] for c in current.values()}
    after = before.replace(old, image)
    start = after.index('              command: ["python", "-c"]')
    end = after.index("              volumeMounts:", start)
    after = (
        after[:start]
        + '              command: ["python", "-m", "app.recovery", "nightly"]\n'
        + after[end:]
    )
    for container in current.values():
        container["image"] = image
    backup = current["property-state-backup"]
    del backup["args"]
    backup["command"] = NIGHTLY
    if workloads(after) != current or backup != app["property-state-backup"]:
        raise ValueError("Backup container differs from approved release")
    return "".join(
        difflib.unified_diff(
            before.splitlines(True), after.splitlines(True), "a/" + PATH, "b/" + PATH
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="verified Flux artifact root")
    parser.add_argument("repo", type=Path, help="trusted local Hestia checkout")
    parser.add_argument("sha", help="verified main commit from release provenance")
    parser.add_argument("digest", help="independently verified multi-arch index digest")
    args = parser.parse_args()
    sys.stdout.write(
        prepare(Path(PATH), args.artifact, args.repo, args.sha, args.digest)
    )
