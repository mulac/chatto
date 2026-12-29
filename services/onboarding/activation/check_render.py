"""Run directly with a reviewed Hestia checkout and kustomize. Never publish the fixture."""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from plan import API, BACKUP, NIGHTLY, containers


def build(root):
    return subprocess.check_output(["kustomize", "build", root])


def check(repo, dest, invitations):
    sha = subprocess.check_output(
        ["git", "-C", repo, "rev-parse", "HEAD"], text=True
    ).strip()
    digest = "sha256:" + "9" * 64
    image = f"ghcr.io/mulac/hestia:sha-{sha}@{digest}"
    version = "1.0.9999"
    pins = dest / "pins"
    subprocess.run(
        [repo / "deploy/pin-image.sh", sha, digest, version, pins], check=True
    )
    for part in ("app", "predeploy"):
        (dest / part).mkdir()
        (dest / part / "all.yaml").write_bytes(build(pins / part))
    docs = list(
        yaml.safe_load_all(build(Path(__file__).resolve().parents[3] / "apps/property"))
    )
    apps = containers(docs)
    for container in apps.values():
        container["image"] = image
    apps[BACKUP].pop("args", None)
    apps[BACKUP]["command"] = NIGHTLY
    base = dest / "base.yaml"
    base.write_text(yaml.safe_dump_all(docs))
    plan = json.loads(
        subprocess.check_output(
            [
                sys.executable,
                Path(__file__).with_name("plan.py"),
                base,
                dest,
                image,
                version,
                *(["--with-invitations"] if invitations else []),
            ]
        )
    )
    config = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "resources": ["base.yaml"],
        "patches": [{"patch": yaml.safe_dump(p)} for p in plan["propertyPatches"]],
    }
    (dest / "kustomization.yaml").write_text(yaml.safe_dump(config))
    rendered = build(dest)
    subprocess.run(["kubeconform", "-strict", "-summary"], input=rendered, check=True)
    result = list(yaml.safe_load_all(rendered))
    final = containers_before_auth(result, invitations)
    assert final == docs


def containers_before_auth(docs, invitations):
    for obj in docs:
        if obj["kind"] == "Deployment" and obj["metadata"]["name"] == API:
            spec = obj["spec"]["template"]["spec"]
            if invitations:
                assert spec["volumes"].pop(0)["name"] == "invite-client"
            app = spec["containers"][0]
            if invitations:
                assert app["volumeMounts"].pop(0)["name"] == "invite-client"
            assert app["env"][0] == {"name": "HESTIA_AUTH", "value": "oidc"}
            assert {"name": "HESTIA_WORKSPACE", "value": "household"} in app["env"]
            del app["env"][: 11 if invitations else 6]
        elif obj["kind"] == "CronJob" and obj["metadata"]["name"] == BACKUP:
            backup = obj["spec"]["jobTemplate"]["spec"]["template"]["spec"][
                "containers"
            ][0]
            assert backup.pop("env") == [{"name": "HESTIA_AUTH", "value": "oidc"}]
    return docs


if __name__ == "__main__":
    for invitations in (False, True):
        with TemporaryDirectory() as tmp:
            check(Path(sys.argv[1]).resolve(), Path(tmp), invitations)
