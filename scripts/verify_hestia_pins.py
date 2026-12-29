#!/usr/bin/env python3
"""Verify Hestia image pins, Flux pre-deploy gate alignment, and GHCR digests/provenance.

Requires PyYAML for structural checks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import sys
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any

import hestia_release as r
import yaml

IMAGE_RE = re.compile(
    r"^\s*image:\s*(ghcr\.io/mulac/hestia:(sha-([0-9a-f]{40}))@(sha256:([0-9a-f]{64})))\s*$"
)
ACCEPT_MANIFEST = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
REQUIRED_PLATFORMS = {("linux", "amd64"), ("linux", "arm64")}
PACKAGE_SETTINGS_URL = (
    "https://github.com/users/mulac/packages/container/hestia/settings"
)


class VerificationError(RuntimeError):
    pass


def parse_property_pins(property_yaml: str) -> tuple[str, str, str]:
    """Check all three application pins plus the exact legacy-only web init."""
    matches = []
    for line in property_yaml.splitlines():
        m = IMAGE_RE.match(line)
        if m:
            matches.append((m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)))
    legacy = bool(matches) and matches[0][3] == r.OLD
    expected = 4 if legacy else 3
    if len(matches) != expected:
        raise VerificationError(f"Expected {expected} matching Hestia pins, found {len(matches)}")
    refs = {m[0] for m in matches}
    if legacy:
        if refs != {r.BASE_REF,r.INTERIM_REF} or sum(m[0]==r.INTERIM_REF for m in matches)!=1:
            raise VerificationError("Expected exact #180 bootstrap pins")
        (sweep,) = [d for d in yaml.safe_load_all(property_yaml)
                    if d and d["kind"]=="CronJob" and d["metadata"]["name"]==r.SWEEP]
        r.require(hashlib.sha256(json.dumps(sweep,sort_keys=True).encode()).hexdigest()==r.BOOTSTRAP_SWEEP)
    elif len(refs) != 1 or r.INTERIM_REF in refs:
        raise VerificationError(
            f"Hestia image pins in apps/property/property.yaml do not all match: {sorted(refs)}"
        )
    full_ref, tag, _commit, digest, _hex = matches[0]
    (deployment,) = [
        d for d in yaml.safe_load_all(property_yaml)
        if d and d["kind"] == "Deployment" and d["metadata"]["name"] == r.API
    ]
    r.check_frontend(deployment, legacy)
    return full_ref, tag, digest


def cutover(root, lock, property_text, job_text, nonce):
    # Bind desired state, independent inventory, transport and verification code.
    # Normalize only the self-referential name. A retry still needs a fresh nonce.
    gate = root / "apps/property-predeploy"
    job = yaml.safe_load(job_text)
    del job["metadata"]["annotations"]["hestia.mulac/release"]
    inputs = [
        lock,
        nonce,
        job,
        property_text,
        (root / "apps/property/kustomization.yaml").read_text(),
    ]
    inputs.extend(
        p.read_text()
        for p in sorted((root / "apps/property/oidc-activation").glob("*.yaml"))
    )
    inputs.extend(
        (gate / name).read_text()
        for name in (
            "gate.py",
            "policy.json",
            "configmap.yaml",
            "networkpolicy.yaml",
            "kustomization.yaml",
        )
    )
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()[:13]


def check_job(prop, job_text, lock):
    ref, tag, digest = parse_property_pins(prop)
    apps = r.containers(prop)
    r.require(
        set(apps) == {r.API, r.BACKUP, r.SWEEP}
        and all(c["image"] == (r.INTERIM_REF if digest==r.OLD and name==r.SWEEP else ref) for name,c in apps.items())
    )
    backup = apps[r.BACKUP]
    mode = r.auth(apps[r.API])
    r.require(r.auth(backup) == mode and r.auth(apps[r.SWEEP]) == "off")
    workspace = [
        v.get("value")
        for v in apps[r.API].get("env", [])
        if v["name"] == "HESTIA_WORKSPACE"
    ]
    r.require(workspace == (["household"] if mode == "oidc" else []))
    job = yaml.safe_load(job_text)
    notes = job["metadata"]["annotations"]
    name = "property-predeploy-" + digest[7:19]
    if digest == r.OLD:
        r.require(lock is None and mode == "off" and tag == "sha-" + r.BASE_SHA)
        expected = "legacy"
        version = "1.0.219"
        r.require(notes["hestia.mulac/release"] == name)
    else:
        r.validate(lock)
        r.require(tag == "sha-" + lock["sha"] and digest == lock["index"])
        expected = mode
        version = lock["version"]
        r.require(
            re.fullmatch(
                name + "-" + mode + "-[0-9a-f]{12}-[0-9a-f]{13}",
                notes["hestia.mulac/release"],
            )
        )
        r.require(backup["command"] == r.NIGHTLY and not backup.get("args"))
    r.require(notes["hestia.mulac/target-digest"] == digest)
    pod = job["spec"]["template"]["spec"]
    stage, restic = pod["initContainers"]
    (verify,) = pod["containers"]
    for c in (stage, restic, verify):
        env = {e["name"]: e.get("value") for e in c["env"]}
        r.require(len(env) == len(c["env"]) and env["HESTIA_TARGET_DIGEST"] == digest)
        if c is restic:
            r.require(
                c["name"] == "backup-and-verify"
                and c["command"] == ["/bin/sh", "/scripts/backup-and-verify.sh"]
            )
            continue
        r.require(
            c["command"]
            == ["python3", "/recovery/gate.py", "stage" if c is stage else "verify"]
        )
        r.require(
            c["image"]
            == (
                "python:3.13.5-slim-bookworm@sha256:4c2cf9917bd1cbacc5e9b07320025bdb7cdf2df7b0ceaccb55e9dd7e30987419"
                if digest == r.OLD
                else ref
            )
        )
        r.require(
            env["GATE_MODE"] == expected
            and env["HESTIA_AUTH"] == mode
            and env["EXPECTED_COMMIT"] == tag[4:]
            and env["EXPECTED_RELEASE"] == version
        )
        r.require(
            not c.get("envFrom")
            and {m["name"] for m in c["volumeMounts"]}
            == {"data", "scratch", "recovery-code"}
            and [m.get("readOnly") for m in c["volumeMounts"] if m["name"] == "data"]
            == [True]
        )
    return backup


def verify_predeploy_alignment(root, expected_digest):
    path = root / "apps/property-predeploy/job.yaml"
    job = path.read_text()
    if "hestia.mulac/target-digest: " + expected_digest not in job:
        raise VerificationError("Wrong target digest")
    if expected_digest == r.OLD:
        r.require(hashlib.sha256((root/"apps/property/property.yaml").read_bytes()).hexdigest()==r.BOOTSTRAP_FILE)
    lock_file = root / "scripts/hestia-release.json"
    lock = json.loads(lock_file.read_text()) if lock_file.exists() else None
    backup = check_job(
        r.property_render(root, (root / "apps/property/property.yaml").read_text()),
        job,
        lock,
    )

    def spec(name):
        return yaml.safe_load((root / f"cluster/platform/{name}.yaml").read_text())[
            "spec"
        ]

    app, pre = spec("property"), spec("property-predeploy")
    # Preserve Flux native same-source revision check. A readyExpr replaces it.
    r.require(
        {"name": "property-predeploy"} in app["dependsOn"]
        and app["wait"] is True
        and pre["wait"] is True
        and app["sourceRef"]
        == pre["sourceRef"]
        == {"kind": "GitRepository", "name": "flux-system"}
        and pre["path"] == "./apps/property-predeploy"
        and app["path"] == "./apps/property"
        and not any(k.get("suspend") for k in (app, pre))
    )
    # Verify what the controller actually sees, not just detached YAML files.
    rendered = list(yaml.safe_load_all(r.render(root / "cluster/platform")))
    for name in ("property", "property-predeploy"):
        (registered,) = [
            d
            for d in rendered
            if d["kind"] == "Kustomization" and d["metadata"]["name"] == name
        ]
        r.require(
            registered["metadata"]["namespace"] == "flux-system"
            and registered["spec"] == spec(name)
        )
    gate = root / "apps/property-predeploy"
    recovery_render = r.render(gate)
    parts = list(yaml.safe_load_all(recovery_render))
    (actual,) = [d for d in parts if d["kind"] == "Job"]
    expected = yaml.safe_load(job)
    release = expected["metadata"]["annotations"]["hestia.mulac/release"]
    r.require(
        actual["metadata"]["name"] == release
        and actual["metadata"]["namespace"] == "property"
    )
    (code,) = [
        v["configMap"]["name"]
        for v in actual["spec"]["template"]["spec"]["volumes"]
        if v["name"] == "recovery-code"
    ]
    if lock:
        _, nonce, fingerprint = release.rsplit("-", 2)
        r.require(
            fingerprint
            == cutover(
                root,
                lock,
                (root / "apps/property/property.yaml").read_text(),
                job,
                nonce,
            )
        )
    r.resources(
        recovery_render,
        {
            ("Job", release),
            ("ConfigMap", code),
            ("ConfigMap", "property-predeploy-scripts"),
            ("NetworkPolicy", "property-predeploy-deny-ingress"),
        },
        local=True,
    )
    (mounted,) = [
        d["data"]
        for d in parts
        if d["kind"] == "ConfigMap" and d["metadata"]["name"] == code
    ]
    r.require(mounted["gate.py"] == (gate / "gate.py").read_text())
    def unique_keys(pairs):
        obj = dict(pairs)
        r.require(len(obj) == len(pairs))
        return obj

    policy = json.loads(mounted["policy.json"], object_pairs_hook=unique_keys)
    r.require(isinstance(policy, dict))
    mode = r.auth(backup)
    r.require(set(policy) <= {"inventorySha256", "v7"})
    if mode == "oidc":
        r.require(
            set(policy) == {"inventorySha256"}
            and re.fullmatch("[a-f0-9]{64}", policy["inventorySha256"])
        )
    else:
        r.require("inventorySha256" not in policy)
        if "v7" in policy:
            v7 = policy["v7"]
            r.require(lock and mode == "off" and isinstance(v7, dict))
            if set(v7) == {"manifest"}:
                r.require(v7["manifest"] == "b3187c68660b52d5f15bbc1e8fe48041a8cd12537b6e4fff049e42265eae952b")
            else:
                r.require(
                    set(v7) == {"files", "manifest"}
                    and isinstance(v7["files"], dict)
                    and len(v7["files"]) == 9
                    and all(
                        re.fullmatch("[a-f0-9]{64}", d)
                        for d in [v7["manifest"], *v7["files"].values()]
                    )
                )
    app_render = r.render(root / "apps/property")
    r.resources(
        app_render,
        r.APP_RESOURCES
        | {
            ("Namespace", "property"),
            ("PersistentVolumeClaim", "property-data"),
            ("ConfigMap", "property-listing-sweep-mullvad"),
        },
        local=True,
    )
    check_job(app_render, yaml.safe_dump(actual), lock)
    return lock, backup


def checked(body, digest):
    r.require("sha256:" + hashlib.sha256(body).hexdigest() == digest)
    return body


def verify_flux(lock, backup, token):
    repo = "mulac/hestia-deploy"
    bearer = fetch_ghcr_bearer(token, repository=repo)

    def get(path, digest):
        try:
            _, _, body = http_request_with_retry(
                "https://ghcr.io/v2/" + repo + "/" + path,
                headers={
                    "Authorization": "Bearer " + bearer,
                    "Accept": ACCEPT_MANIFEST if path.startswith("manifests") else "*/*",
                },
            )
        except urllib.error.HTTPError as exc:
            # Never log the signed blob redirect, response or request headers.
            target = "manifest " + path.split("/", 1)[1] if path.startswith("manifests/") else "layer"
            raise VerificationError(f"GHCR {repo} {target} read failed (HTTP {exc.code})") from None
        return checked(body, digest)

    for tag in (lock["version"], "sha-" + lock["sha"]):
        manifest = json.loads(get("manifests/" + tag, lock["flux"]))
    ann = manifest["annotations"]
    r.require(
        ann["org.opencontainers.image.source"] == r.SOURCE
        and ann["org.opencontainers.image.revision"] == "main@sha1:" + lock["sha"]
    )
    (layer,) = manifest["layers"]
    r.require(
        layer["mediaType"] == "application/vnd.cncf.flux.content.v1.tar+gzip"
        and re.fullmatch(r.DIGEST, layer["digest"])
        and layer["size"] <= 8 * 1024 * 1024
    )
    r.payload(get("blobs/" + layer["digest"], layer["digest"]), lock, backup)


def http_request_with_retry(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    attempts: int = 5,
) -> tuple[int, dict[str, str], bytes]:
    last_err: Exception | None = None
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(url, method=method)
        for name, value in (headers or {}).items():
            # Never forward an Authorization header to redirected blob storage.
            req.add_unredirected_header(name, value)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                body = b"" if method == "HEAD" else resp.read()
                return resp.status, hdrs, body
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                raise
            last_err = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
        if attempt < attempts:
            time.sleep(min(2 ** (attempt - 1), 10))
    raise VerificationError(
        f"HTTP {method} {url} failed after {attempts} attempts: {last_err}"
    )


def fetch_ghcr_bearer(token: str, repository: str = "mulac/hestia") -> str:
    auth = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repository}:pull"
    try:
        _status, _hdrs, body = http_request_with_retry(
            url, headers={"Authorization": f"Basic {auth}"}
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise VerificationError(
                f"GHCR rejected authentication ({exc.code}) for {repository}. "
                f"Grant mulac/chatto Read access under Actions access at {PACKAGE_SETTINGS_URL}"
            ) from exc
        raise
    data = json.loads(body.decode("utf-8"))
    bearer = data.get("token")
    if not bearer:
        raise VerificationError("GHCR token endpoint returned no bearer token")
    return bearer


def verify_ghcr_image(
    tag: str,
    expected_digest: str,
    token: str,
    repository: str = "mulac/hestia",
    *,
    lock=None,
) -> dict[str, Any]:
    if not token:
        raise VerificationError(
            "GITHUB_TOKEN (or GHCR_READ_TOKEN) is required to verify GHCR digests. "
            f"Ensure packages: read is set and mulac/chatto has Read access at {PACKAGE_SETTINGS_URL}"
        )

    bearer = fetch_ghcr_bearer(token, repository=repository)
    auth_headers = {"Authorization": f"Bearer {bearer}"}

    manifest_url = f"https://ghcr.io/v2/{repository}/manifests/{tag}"
    try:
        _status, hdrs, body = http_request_with_retry(
            manifest_url,
            headers={**auth_headers, "Accept": ACCEPT_MANIFEST},
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise VerificationError(
                f"GHCR denied manifest read ({exc.code}) for {repository}:{tag}. "
                f"Grant mulac/chatto Read access at {PACKAGE_SETTINGS_URL}"
            ) from exc
        if exc.code == 404:
            raise VerificationError(
                f"GHCR tag {repository}:{tag} not found (404)"
            ) from exc
        raise

    header_digest = hdrs.get("docker-content-digest", "")
    computed_digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if header_digest != expected_digest or computed_digest != expected_digest:
        raise VerificationError(
            f"Digest mismatch for {repository}:{tag}: expected {expected_digest}, "
            f"header={header_digest!r}, computed={computed_digest!r}"
        )

    index = json.loads(body.decode("utf-8"))
    manifests = index.get("manifests")
    if lock:
        r.require(len(manifests) == 4)
    if not isinstance(manifests, list) or not manifests:
        raise VerificationError(f"{repository}:{tag} is not a multi-arch OCI index")

    platform_digests: dict[tuple[str, str], str] = {}
    attestations: dict[str, str] = {}

    for entry in manifests:
        digest = entry.get("digest", "")
        r.require(re.fullmatch(r.DIGEST, digest))
        anns = entry.get("annotations") or {}
        if anns.get("vnd.docker.reference.type") == "attestation-manifest":
            ref_digest = anns.get("vnd.docker.reference.digest", "")
            if ref_digest and digest:
                attestations[ref_digest] = digest
            continue
        plat = entry.get("platform") or {}
        key = (plat.get("os", ""), plat.get("architecture", ""))
        if key in REQUIRED_PLATFORMS:
            r.require(key not in platform_digests)
            platform_digests[key] = digest

    missing_platforms = REQUIRED_PLATFORMS - set(platform_digests.keys())
    if missing_platforms:
        raise VerificationError(
            f"{repository}@{expected_digest} missing required platform manifests: {sorted(missing_platforms)}"
        )

    for plat_key, child_digest in sorted(platform_digests.items()):
        child_url = f"https://ghcr.io/v2/{repository}/manifests/{child_digest}"
        try:
            _, _, child = http_request_with_retry(
                child_url,
                method="GET" if lock else "HEAD",
                headers={**auth_headers, "Accept": ACCEPT_MANIFEST},
            )
        except urllib.error.HTTPError as exc:
            raise VerificationError(
                f"Platform manifest {plat_key} ({child_digest}) failed HEAD ({exc.code})"
            ) from exc

        if lock:
            config = json.loads(checked(child, child_digest))["config"]["digest"]
            r.require(re.fullmatch(r.DIGEST, config))
            _, _, body = http_request_with_retry(
                f"https://ghcr.io/v2/{repository}/blobs/{config}", headers=auth_headers
            )
            spec = json.loads(checked(body, config))
            values = spec["config"]["Env"]
            r.require((spec["os"], spec["architecture"]) == plat_key)
            for k, v in (
                ("HESTIA_VERSION", lock["version"]),
                ("HESTIA_GIT_SHA", lock["sha"]),
            ):
                r.require([e for e in values if e.startswith(k + "=")] == [k + "=" + v])
    provenance_verified: list[str] = []
    for plat_key, child_digest in sorted(platform_digests.items()):
        att_digest = attestations.get(child_digest)
        if not att_digest:
            raise VerificationError(
                f"Missing attestation-manifest for {plat_key} ({child_digest})"
            )
        _st, _ah, att_body = http_request_with_retry(
            f"https://ghcr.io/v2/{repository}/manifests/{att_digest}",
            headers={**auth_headers, "Accept": ACCEPT_MANIFEST},
        )
        att_manifest = json.loads(att_body.decode("utf-8"))
        prov_layer = None
        for layer in att_manifest.get("layers") or []:
            pred_type = (layer.get("annotations") or {}).get(
                "in-toto.io/predicate-type", ""
            )
            if pred_type.startswith("https://slsa.dev/provenance/"):
                prov_layer = layer
                break
        if not prov_layer:
            raise VerificationError(
                f"Attestation {att_digest} for {plat_key} has no SLSA provenance layer"
            )
        r.require(re.fullmatch(r.DIGEST, prov_layer["digest"]))
        _st, _bh, blob_body = http_request_with_retry(
            f"https://ghcr.io/v2/{repository}/blobs/{prov_layer['digest']}",
            headers={**auth_headers, "Accept": "*/*"},
        )
        stmt = json.loads(blob_body.decode("utf-8"))
        if lock:
            checked(att_body, att_digest)
            checked(blob_body, prov_layer["digest"])
            r.provenance(stmt, lock)
        expected_hex = child_digest.split(":", 1)[1]
        matched_subject = False
        for subj in stmt.get("subject") or []:
            s_digest = (subj.get("digest") or {}).get("sha256", "")
            s_name = subj.get("name", "")
            if lock:
                from urllib.parse import unquote

                if (
                    unquote(s_name).split("?")[0]
                    != f"pkg:docker/ghcr.io/{repository}@{tag}"
                ):
                    continue
            if s_digest == expected_hex and repository in s_name and tag in s_name:
                matched_subject = True
                break
        if not matched_subject:
            raise VerificationError(
                f"Provenance subject for {plat_key} did not match {repository}@{tag} ({child_digest})"
            )
        provenance_verified.append(f"{plat_key[0]}/{plat_key[1]}")

    return {
        "repository": repository,
        "tag": tag,
        "digest": expected_digest,
        "platforms": sorted(f"{o}/{a}" for o, a in platform_digests),
        "provenance": provenance_verified,
    }


def trusted_release(lock):
    r.validate(lock)
    r.require(r.proof(lock["builder"].split("/")[-3]) == lock)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument(
        "--offline", action="store_true", help="Skip GHCR network checks"
    )
    parser.add_argument(
        "--registry-only",
        action="store_true",
        help="Public CI only. Cannot authorize promotion.",
    )
    args = parser.parse_args(argv)

    prop_path = args.root / "apps" / "property" / "property.yaml"
    full_ref, tag, digest = parse_property_pins(prop_path.read_text(encoding="utf-8"))
    lock, backup = verify_predeploy_alignment(args.root, digest)
    print(f"[ok] manifest pins & pre-deploy gate aligned: {full_ref}")

    if args.offline:
        return 0

    if lock and not args.registry_only:
        trusted_release(lock)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GHCR_READ_TOKEN") or ""
    result = verify_ghcr_image(tag, digest, token, lock=lock)
    if lock:
        verify_flux(lock, backup, token)
    else:
        r.require(digest==r.OLD)
        verify_ghcr_image("sha-"+r.INTERIM["sha"],r.INTERIM["index"],token,lock=r.INTERIM)
        print("[ok] #180 sweep image verified for bootstrap only")
    print(
        f"[ok] GHCR verified: {result['repository']}:{result['tag']} -> {result['digest']} "
        f"(platforms={','.join(result['platforms'])}, provenance={','.join(result['provenance'])})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, urllib.error.URLError, subprocess.CalledProcessError) as exc:
        # Report local checks only. Registry errors can include signed URLs.
        import traceback
        checks = [
            f"{pathlib.Path(frame.filename).name}:{frame.lineno}"
            for frame in traceback.extract_tb(exc.__traceback__)
            if frame.filename in (__file__, r.__file__)
        ]
        sys.exit(f"Hestia gate failed: {type(exc).__name__} at {', '.join(checks)}")
    except VerificationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
