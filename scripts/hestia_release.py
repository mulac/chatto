"""Release evidence from an authorized operator's existing read-only gh session."""

import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import yaml

REPO = "mulac/hestia"
SOURCE = "https://github.com/" + REPO
OLD = "sha256:596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def"
BASE_SHA = "ad1a2fc184f22ebd0e6ae0fda6d322e787137be6"
NIGHTLY = ["python", "-m", "app.recovery", "nightly"]
API = "property-api"
BACKUP = "property-state-backup"
SWEEP = "property-listing-sweep"
# Only the #180 sweep may use this image. Its run published no Flux artifact.
INTERIM = dict(
    sha="36b5b86678b358c7fbb87c25b57c0fd343da6c28",
    index="sha256:c9a6a728614ef3a6fcdd6e995b0fdeaf4f67059da12f1f7ab173a750d919840e",
    version="1.0.255",
    builder=SOURCE+"/actions/runs/52445381381/attempts/1",
)
INTERIM_REF=f"ghcr.io/{REPO}:sha-{INTERIM['sha']}@{INTERIM['index']}"
BASE_REF=f"ghcr.io/{REPO}:sha-{BASE_SHA}@{OLD}"
BOOTSTRAP_FILE="c55af33c318a28a2463d057fd73f59479984b97ac26afde27576a424c2780f3f"
BOOTSTRAP_SWEEP="89d8bf67d00264403b15fdddb72d0fb9ba91f8d2889b80846d439dae6e98b0f0"
DIGEST = r"sha256:[0-9a-f]{64}"


def require(ok):
    if not ok:
        raise ValueError("Hestia release evidence mismatch")


def proof(number):
    def api(path):
        return subprocess.check_output(
            ["gh", "api", f"repos/{REPO}/{path}"], stderr=subprocess.DEVNULL
        )

    require(re.fullmatch("[1-9][0-9]*", number))
    run = json.loads(api("actions/runs/" + number))
    require(
        run["head_repository"]["full_name"] == REPO
        and run["event"] == "push"
        and run["head_branch"] == "main"
        and run["path"] == ".github/workflows/ci.yml"
        and run["conclusion"] == "success"
        and str(run["id"]) == number
    )
    latest = json.loads(api("commits/main"))["sha"]
    for number_required in (76, 77):
        baseline = json.loads(api(f"pulls/{number_required}"))
        require(baseline["merged"] is True and latest == run["head_sha"])
        floor = baseline["merge_commit_sha"]
        require(
            json.loads(api(f"compare/{floor}...{latest}"))["status"]
            in ("identical", "ahead")
        )
    jobs = json.loads(api(f"actions/runs/{number}/jobs"))["jobs"]
    require(
        {j["name"] for j in jobs}
        == {"test", "frontend", "manifests", "image", "publish"}
        and all(
            j["conclusion"] == "success" and j["head_sha"] == run["head_sha"]
            for j in jobs
        )
    )
    (job,) = [j for j in jobs if j["name"] == "publish"]
    log = api(f"actions/jobs/{job['id']}/logs").decode()
    (index,) = set(re.findall(r'"containerimage.digest": "(' + DIGEST + r')"', log))
    (flux,) = set(
        re.findall(
            r"artifact successfully pushed to ghcr.io/mulac/hestia-deploy@("
            + DIGEST
            + r")",
            log,
        )
    )
    result = dict(
        sha=run["head_sha"],
        version=f"1.0.{run['run_number']}",
        index=index,
        flux=flux,
        builder=f"{SOURCE}/actions/runs/{number}/attempts/{run['run_attempt']}",
    )
    validate(result)
    require(result["builder"] in log and f"sha-{result['sha']}" in log)
    return result


def validate(lock):
    require(
        re.fullmatch("[0-9a-f]{40}", lock["sha"])
        and re.fullmatch(DIGEST, lock["index"])
        and lock["index"] not in (OLD, INTERIM["index"])
        and lock["sha"] != INTERIM["sha"]
        and re.fullmatch(DIGEST, lock["flux"])
        and re.fullmatch(r"1\.0\.[1-9][0-9]*", lock["version"])
        and int(lock["version"][4:]) > 238
        and re.fullmatch(
            re.escape(SOURCE) + r"/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*",
            lock["builder"],
        )
    )


def provenance(stmt, lock):
    # BuildKit minimal registry predicates can omit build arguments. Image config
    # and the independent SHA/tag/digest pair must therefore match too.
    pred = stmt["predicate"]
    # BuildKit emits distinct build types for SLSA v1 registry attestations
    # and v0.2 build metadata. Bind each type to its own schema.
    if "buildDefinition" in pred:
        require(stmt["predicateType"] == "https://slsa.dev/provenance/v1")
        require(pred["runDetails"]["builder"]["id"] == lock["builder"])
        require(pred["buildDefinition"]["buildType"] ==
                "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md")
    else:
        require(stmt["predicateType"] == "https://slsa.dev/provenance/v0.2")
        require(pred["builder"]["id"] == lock["builder"])
        require(pred["buildType"] == "https://mobyproject.org/buildkit@v1")

    vcs = set()

    def walk(obj, parent=None):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key == "configSource" and value and value != {"path": "Dockerfile"}:
                    require(
                        value["uri"]
                        .removeprefix("git+")
                        .split("#")[0]
                        .removesuffix(".git")
                        == SOURCE
                        and value["digest"] == {"sha1": lock["sha"]}
                    )
                    vcs.update(("source", "revision"))
                # BuildKit uses a boolean in the v0.2/v1 completeness
                # metadata, distinct from the actual dependency lists.
                if isinstance(value, bool) and (parent, key) in (
                    ("completeness", "materials"),
                    ("buildkit_completeness", "resolvedDependencies"),
                ):
                    continue
                if key in ("resolvedDependencies", "materials"):
                    require(isinstance(value, list))
                    for dep in value:
                        uri = dep["uri"]
                        if uri.startswith("pkg:docker/"):
                            require(
                                re.fullmatch(r"[0-9a-f]{64}", dep["digest"]["sha256"])
                            )
                        else:
                            source = uri.removeprefix("git+").split("#")[0]
                            require(
                                source.removesuffix(".git") == SOURCE
                                and dep.get("digest") == {"sha1": lock["sha"]}
                            )
                            vcs.update(("source", "revision"))
                            if "#" in uri:
                                require(
                                    uri.split("#", 1)[1]
                                    in ("refs/heads/main", "main", lock["sha"])
                                )
                if key in ("vcs:revision", "build-arg:HESTIA_GIT_SHA"):
                    require(value == lock["sha"])
                if key == "vcs:source":
                    require(value.removesuffix(".git") == SOURCE)
                    vcs.add("source")
                if key == "vcs:revision":
                    vcs.add("revision")
                if key == "vcs":
                    require(
                        value["source"].removesuffix(".git") == SOURCE
                        and value["revision"] == lock["sha"]
                    )
                    vcs.update(("source", "revision"))
                if key == "build-arg:HESTIA_VERSION":
                    require(value == lock["version"])
                walk(value, key)
        elif isinstance(obj, list):
            for value in obj:
                walk(value)

    walk(pred)
    require(vcs == {"source", "revision"})


def containers(text):
    result = {}
    for doc in yaml.safe_load_all(text):
        if not doc or doc["kind"] not in ("Job", "Deployment", "CronJob"):
            continue
        name = doc["metadata"]["name"]
        require(name not in result and doc["metadata"]["namespace"] == "property")
        spec = doc["spec"]
        if doc["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        (result[name],) = spec["template"]["spec"]["containers"]
    return result


def auth(container):
    require(not container.get("envFrom"))
    values = [
        v.get("value") for v in container.get("env", []) if v["name"] == "HESTIA_AUTH"
    ]
    require(values in ([], ["off"], ["oidc"]))
    return values[0] if values else "off"


# Temporary #179 compatibility. Pin the whole API Deployment, including the
# archive digest, ConfigMap, command, image, mounts and security contexts.
# SHA256 of json.dumps(deployment, sort_keys=True) from Chatto f9a6294.
WEB_DEPLOYMENT = "e1b2e0fb924fa8912fe6e7b51016e967e0b95de14c5cdd4853a64c5d8c2fa329"


def check_frontend(deployment, legacy):
    if legacy:
        canonical = json.dumps(deployment, sort_keys=True).encode()
        require(hashlib.sha256(canonical).hexdigest() == WEB_DEPLOYMENT)
        return
    pod = deployment["spec"]["template"]["spec"]
    require(not pod.get("initContainers"))
    require(not any(v["name"] in {"web-assets", "web-bundle"} or
                    v.get("configMap", {}).get("name", "").startswith("hestia-web-")
                    for v in pod.get("volumes", [])))
    for container in pod["containers"]:
        for mount in container.get("volumeMounts", []):
            path = mount["mountPath"].rstrip("/")
            require(mount["name"] not in {"web-assets", "web-bundle"}
                    and not ("/app/frontend/dist/").startswith(path + "/")
                    and not path.startswith("/app/frontend/dist/"))


def resources(text, required, *, local=False):
    docs = list(yaml.safe_load_all(text))
    actual = {(doc["kind"], doc["metadata"]["name"]) for doc in docs}
    require(
        len(docs) == len(required)
        and actual == required
        and all(
            d["metadata"].get("namespace")
            == (None if d["kind"] == "Namespace" else "property")
            and d["apiVersion"]
            == {
                "Namespace": "v1",
                "PersistentVolumeClaim": "v1",
                "ConfigMap": "v1",
                "Deployment": "apps/v1",
                "NetworkPolicy": "networking.k8s.io/v1",
                "Service": "v1",
                "Ingress": "networking.k8s.io/v1",
                "CronJob": "batch/v1",
                "Job": "batch/v1",
            }[d["kind"]]
            for d in docs
        )
    )
    for d in docs:
        if d["kind"] in ("Deployment", "CronJob", "Job"):
            spec = d["spec"]
            if d["kind"] == "CronJob":
                spec = spec["jobTemplate"]["spec"]
            initial = spec["template"]["spec"].get("initContainers", [])
            if d["kind"] == "Deployment" and d["metadata"]["name"] == API:
                check_frontend(d, local and bool(initial))
            elif (
                initial
                and local
                and d["kind"] == "CronJob"
                and d["metadata"]["name"] == SWEEP
            ):
                (sidecar,) = initial
                require(
                    sidecar["name"] == "mullvad"
                    and sidecar["restartPolicy"] == "Always"
                    and sidecar["image"].startswith("tailscale/tailscale:")
                )
            elif not (local and d["kind"] == "Job"):
                require(not initial)


APP_RESOURCES = {
    ("Service", API),
    ("Deployment", API),
    ("Ingress", API),
    ("CronJob", BACKUP),
    ("CronJob", SWEEP),
    ("NetworkPolicy", "property-api-from-tailscale"),
    ("NetworkPolicy", "property-backup-deny-ingress"),
    ("NetworkPolicy", "property-listing-sweep-deny-ingress"),
}


def payload(content, lock, backup):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r|gz") as bundle:
        for entry in bundle:
            name = entry.name.removeprefix("./")
            if entry.isdir() and name.rstrip("/") in ("", ".", "app", "predeploy"):
                continue
            require(
                entry.isfile()
                and entry.size <= 1048576
                and name not in files
                and name
                in {
                    f"{part}/{file}"
                    for part in ("app", "predeploy")
                    for file in ("all.yaml", "kustomization.yaml")
                }
            )
            files[name] = bundle.extractfile(entry).read()
    for part in ("app", "predeploy"):
        require(
            yaml.safe_load(files[f"{part}/kustomization.yaml"])
            == dict(
                apiVersion="kustomize.config.k8s.io/v1beta1",
                kind="Kustomization",
                resources=["all.yaml"],
            )
        )
    apps = containers(files["app/all.yaml"])
    jobs = containers(files["predeploy/all.yaml"])
    name = "property-predeploy-" + lock["version"].replace(".", "-")
    resources(files["app/all.yaml"], APP_RESOURCES)
    resources(
        files["predeploy/all.yaml"],
        {("Job", name), ("NetworkPolicy", "property-predeploy-deny-ingress")},
    )
    require(set(apps) == {API, BACKUP, SWEEP} and set(jobs) == {name})
    job = jobs[name]
    image = f"ghcr.io/{REPO}:sha-{lock['sha']}@{lock['index']}"
    require(
        all(c["image"] == image and auth(c) == "off" for c in [*apps.values(), job])
        and job["command"] == ["python", "/app/deploy/prerelease.py"]
        and not job.get("args")
        and [v.get("value") for v in job["env"] if v["name"] == "HESTIA_RELEASE_ID"]
        == [lock["version"]]
    )
    expected = dict(apps[BACKUP])
    if auth(backup) == "oidc":
        require("env" not in expected)
        expected["env"] = [{"name": "HESTIA_AUTH", "value": "oidc"}]
    require(
        expected == backup
        and expected["command"] == NIGHTLY
        and not expected.get("args")
    )


def render(folder):
    tool = (
        ["kustomize", "build"]
        if shutil.which("kustomize")
        else ["kubectl", "kustomize"]
    )
    return subprocess.check_output(tool + [folder], text=True)


def property_render(root, text):
    """Render only local property inputs, including separately reviewed OIDC patches."""
    folder = root / "apps/property"
    config = yaml.safe_load((folder / "kustomization.yaml").read_text())
    require(
        set(config) <= {"apiVersion", "kind", "resources", "patches"}
        and config["resources"] == ["property.yaml"]
    )
    paths = [item["path"] for item in config.get("patches", [])]
    require(
        not paths
        or (
            len(paths) == 2
            and set(paths)
            == {
                "oidc-activation/api-oidc-patch.yaml",
                "oidc-activation/nightly-backup-oidc-patch.yaml",
            }
        )
    )
    if not paths:
        return text
    require(all(set(item) == {"path"} for item in config["patches"]))
    with tempfile.TemporaryDirectory() as work:
        d = Path(work)
        (d / "property.yaml").write_text(text)
        (d / "kustomization.yaml").write_text(yaml.safe_dump(config))
        (d / "oidc-activation").mkdir()
        for path in paths:
            shutil.copyfile(folder / path, d / path)
        tool = (
            ["kustomize", "build"]
            if shutil.which("kustomize")
            else ["kubectl", "kustomize"]
        )
        result = subprocess.check_output(tool + [d], text=True)
    apps = containers(result)
    require(auth(apps[API]) == auth(apps[BACKUP]) == "oidc")
    return result
