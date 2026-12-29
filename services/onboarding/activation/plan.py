"""Offline review output only. No cluster access, secret values or file writes."""

import argparse
import json
import re
from pathlib import Path

ISSUER = "https://id.tail1bf2c0.ts.net"
ORIGIN = "https://property.tail1bf2c0.ts.net"
API = "property-api"
BACKUP = "property-state-backup"
SWEEP = "property-listing-sweep"
NIGHTLY = ["python", "-m", "app.recovery", "nightly"]


def secret(name, source, key):
    return {"name": name, "valueFrom": {"secretKeyRef": {"name": source, "key": key}}}


def env(**settings):
    return [{"name": k, "value": v} for k, v in settings.items()]


def join(role):
    # Operator-owned pod templates, one per role. No default grant credential.
    common = env(
        JOIN_ROLE=role,
        JOIN_APP="hestia",
        JOIN_ISSUER=ISSUER,
        JOIN_DESTINATION=ORIGIN,
        JOIN_GROUP_NAME="Hestia-users",
        JOIN_DATABASE="/state/invitations.sqlite",
    )
    for key in (
        "GROUP_ID",
        "LEDGER_ID",
        "SHARED_LOCAL_LEDGER",
        "EXCLUSIVE_GROUP_WRITER",
        "ENABLED",
    ):
        common.append(secret("JOIN_" + key, "hestia-join-policy", key))
    if role == "public":
        return (
            common
            + env(JOIN_BRAND="/brands/hestia")
            + [
                secret("JOIN_FIRST_NAME_ONLY", "hestia-join-policy", "FIRST_NAME_ONLY"),
                secret("JOIN_POCKET_KEY", "hestia-signup", "api-key"),
            ]
        )
    if role == "admin":
        return common + [secret("JOIN_OPERATOR_KEY", "hestia-operator", "bearer")]
    raise ValueError("Unknown role")


def containers(docs):
    result = {}
    for doc in docs:
        if not doc or doc["kind"] not in {"Deployment", "CronJob", "Job"}:
            continue
        name = doc["metadata"]["name"]
        spec = doc["spec"]
        if doc["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        pod = spec["template"]["spec"]
        if doc["metadata"]["namespace"] != "property" or name in result:
            raise ValueError("Unexpected namespace or duplicate workload")
        if name == API and (
            spec.get("replicas") != 1 or spec["strategy"]["type"] != "Recreate"
        ):
            raise ValueError("Require one Recreate API")
        if pod.get("initContainers"):
            (sidecar,) = pod["initContainers"]
            if (
                name != SWEEP
                or sidecar["name"] != "mullvad"
                or sidecar["restartPolicy"] != "Always"
                or not sidecar["image"].startswith("tailscale/tailscale:")
            ):
                raise ValueError("Unexpected init container")
        (container,) = pod["containers"]
        if container.get("envFrom") or any(
            e["name"].startswith(
                (
                    "HESTIA_AUTH",
                    "HESTIA_WORKSPACE",
                    "HESTIA_CLIENT_",
                    "HESTIA_INVITE_",
                    "HESTIA_ORIGIN",
                    "HESTIA_ISSUER",
                    "JOIN_",
                )
            )
            for e in container.get("env", [])
        ):
            raise ValueError("Expected unactivated workloads")
        result[name] = container
    return result


def patches(live, release, jobs, image, version, *, invitations=False):
    # Compare to independent outputs of trusted release CI. This cannot certify provenance.
    if not re.fullmatch(
        r"ghcr.io/mulac/hestia:sha-[a-f0-9]{40}@sha256:[a-f0-9]{64}", image
    ):
        raise ValueError("Expected immutable Hestia reference")
    if image.endswith(
        (
            "99f252c40953d8ff3effc566313dfe8316befda513592cd9d6b56108ddc4e863",
            "596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def",
            "44c4689510acc1a397184b4d1c1580c1179f8d3d84027f6de376be5adcb22146",
            "5fd23a1653f60a40a5a4f4e9cb2a0dc727dcc18eb9c85ce8217387d90b726261",
        )
    ):
        raise ValueError("Superseded index")
    if (
        not re.fullmatch(r"1\.0\.[1-9][0-9]*", version)
        or int(version.split(".")[-1]) <= 238
    ):
        raise ValueError("Require the next combined release")
    job_name = "property-predeploy-" + version.replace(".", "-")
    if (
        set(live) != {API, BACKUP, SWEEP}
        or set(release) != set(live)
        or set(jobs) != {job_name}
    ):
        raise ValueError("Unexpected release workloads")
    job = jobs[job_name]
    if (
        any(c["image"] != image for c in [*live.values(), *release.values(), job])
        or job["command"] != ["python", "/app/deploy/prerelease.py"]
        or job.get("args")
        or [v.get("value") for v in job["env"] if v["name"] == "HESTIA_RELEASE_ID"]
        != [version]
        or live[BACKUP] != release[BACKUP]
        or live[BACKUP].get("command") != NIGHTLY
        or live[BACKUP].get("args")
        or live[API]["name"] != API
        or live[BACKUP]["name"] != "backup"
    ):
        raise ValueError("Require matching release, predeploy and member-aware nightly")
    mount = "/run/hestia-mtls"
    settings = env(
        HESTIA_AUTH="oidc",
        HESTIA_ORIGIN=ORIGIN,
        HESTIA_ISSUER=ISSUER,
        HESTIA_WORKSPACE="household",
    ) + [
        secret("HESTIA_CLIENT_ID", "hestia-oidc", "client-id"),
        secret("HESTIA_CLIENT_SECRET", "hestia-oidc", "client-secret"),
    ]
    api = {"containers": [{"name": API, "env": settings}]}
    if invitations:
        settings.extend(
            env(
                HESTIA_INVITE_BROKER="https://hestia-invite.auth.svc.cluster.local",
                HESTIA_INVITE_CA=mount + "/ca.crt",
                HESTIA_INVITE_CERT=mount + "/tls.crt",
                HESTIA_INVITE_KEY=mount + "/tls.key",
            )
        )
        settings.append(
            secret("HESTIA_INVITE_ADMINS", "hestia-invite-admins", "subjects")
        )
        volume = "invite-client"
        api["containers"][0]["volumeMounts"] = [
            {"name": volume, "mountPath": mount, "readOnly": True}
        ]
        api["volumes"] = [
            {
                "name": volume,
                "secret": {
                    "secretName": "hestia-invite-client",
                    "defaultMode": 0o440,
                    "items": [
                        {"key": key, "path": key}
                        for key in ("ca.crt", "tls.crt", "tls.key")
                    ],
                },
            }
        ]
    # In OIDC mode an empty member inventory must also fail the nightly job.
    backup = {"containers": [{"name": "backup", "env": env(HESTIA_AUTH="oidc")}]}
    return [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"namespace": "property", "name": API},
            "spec": {"template": {"spec": api}},
        },
        {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"namespace": "property", "name": BACKUP},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": backup}}}},
        },
    ]


def read(path):
    import yaml

    return containers(yaml.safe_load_all(path.read_text()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("rendered_property", type=Path)
    cli.add_argument("verified_artifact", type=Path)
    cli.add_argument("image")
    cli.add_argument("version")
    cli.add_argument("--with-invitations", action="store_true")
    args = cli.parse_args()
    changes = patches(
        read(args.rendered_property),
        read(args.verified_artifact / "app/all.yaml"),
        read(args.verified_artifact / "predeploy/all.yaml"),
        args.image,
        args.version,
        invitations=args.with_invitations,
    )
    print(
        json.dumps(
            {
                "propertyPatches": changes,
                "joinEnv": {role: join(role) for role in ("public", "admin")},
            },
            indent=2,
        )
    )
