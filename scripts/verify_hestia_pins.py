#!/usr/bin/env python3
"""Verify Hestia image pins, Flux pre-deploy gate alignment, and GHCR digests/provenance.

Uses Python 3 standard library only (zero external downloads in CI).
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
import time
import urllib.error
import urllib.request
from typing import Any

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
PACKAGE_SETTINGS_URL = "https://github.com/users/mulac/packages/container/hestia/settings"


class VerificationError(RuntimeError):
    pass


CONTAINER_RE = re.compile(r"^\s*-\s*name:\s*(\S+)\s*$")
REQUIRED_CONTAINERS = ("property-api", "backup", "sweep")
OPTIONAL_CONTAINERS = ("assign-legacy",)
WEB_ASSETS = "web-assets"
# The one mixed layout that was live when the gate was installed (chatto#179, #180).
# It is tolerated only as this exact combination; any bump retires it.
BOOTSTRAP_REF = (
    "ghcr.io/mulac/hestia:sha-ad1a2fc184f22ebd0e6ae0fda6d322e787137be6"
    "@sha256:596a245f704a7a3de4b817e1c434a4adeb5c2e8caf85922db169e0077a2c1def"
)
BOOTSTRAP_SWEEP_REF = (
    "ghcr.io/mulac/hestia:sha-36b5b86678b358c7fbb87c25b57c0fd343da6c28"
    "@sha256:c9a6a728614ef3a6fcdd6e995b0fdeaf4f67059da12f1f7ab173a750d919840e"
)
BOOTSTRAP_LAYOUT = {
    WEB_ASSETS: BOOTSTRAP_REF,
    "property-api": BOOTSTRAP_REF,
    "backup": BOOTSTRAP_REF,
    "sweep": BOOTSTRAP_SWEEP_REF,
}


def split_ref(ref: str) -> tuple[str, str, str]:
    m = IMAGE_RE.match(f"image: {ref}")
    if not m:
        raise VerificationError(f"Invalid Hestia image reference: {ref}")
    return m.group(1), m.group(2), m.group(4)


def collect_pins(property_yaml: str) -> dict[str, str]:
    """Map each Hestia container name to its digest-pinned image."""
    pins: dict[str, str] = {}
    container = None
    for line in property_yaml.splitlines():
        c = CONTAINER_RE.match(line)
        if c:
            container = c.group(1)
            continue
        if not re.match(r"^\s*-?\s*image:.*ghcr\.io/mulac/hestia", line):
            continue
        m = IMAGE_RE.match(line)
        if not m:
            raise VerificationError(f"Hestia image is not pinned as sha-<commit>@sha256:<digest>: {line.strip()}")
        if container not in (*REQUIRED_CONTAINERS, *OPTIONAL_CONTAINERS, WEB_ASSETS) or container in pins:
            raise VerificationError(f"Unexpected or duplicate Hestia image pin for container {container!r}")
        pins[container] = m.group(1)
    missing = [c for c in REQUIRED_CONTAINERS if c not in pins]
    if missing:
        raise VerificationError(
            f"Missing ghcr.io/mulac/hestia digest-pinned images in apps/property/property.yaml: {missing}"
        )
    return pins


def parse_property_pins(property_yaml: str) -> tuple[str, str, str]:
    """Return (full_ref, tag, digest) after asserting the Hestia pins match."""
    pins = collect_pins(property_yaml)
    if pins == BOOTSTRAP_LAYOUT:
        return split_ref(BOOTSTRAP_REF)
    if re.search(r"^\s*-\s*name:\s*web-(assets|bundle)\s*$", property_yaml, re.M):
        raise VerificationError(
            "The temporary web-assets override is only valid in the bootstrap layout. "
            "Run scripts/bump_hestia.py to retire it."
        )
    refs = set(pins.values())
    if len(refs) != 1:
        raise VerificationError(
            f"Hestia image pins in apps/property/property.yaml do not all match: {sorted(refs)}"
        )
    return split_ref(pins["property-api"])


def verify_predeploy_alignment(root: pathlib.Path, expected_digest: str) -> None:
    short = expected_digest.split(":", 1)[1][:12]
    expected_release = f"property-predeploy-{short}"

    job_path = root / "apps" / "property-predeploy" / "job.yaml"
    if not job_path.is_file():
        raise VerificationError(f"Missing {job_path}")
    job_text = job_path.read_text(encoding="utf-8")

    rel_match = re.search(r"^\s*hestia\.mulac/release:\s*(\S+)\s*$", job_text, re.M)
    if not rel_match or not re.fullmatch(re.escape(expected_release) + r"(-[a-z0-9]{1,16})?", rel_match.group(1)):
        got = rel_match.group(1) if rel_match else "<missing>"
        raise VerificationError(
            f"apps/property-predeploy/job.yaml hestia.mulac/release is {got!r}, expected {expected_release!r}. "
            "Run scripts/bump_hestia.py to update property.yaml and property-predeploy/job.yaml together."
        )

    td_match = re.search(r"^\s*hestia\.mulac/target-digest:\s*(\S+)\s*$", job_text, re.M)
    if not td_match or td_match.group(1) != expected_digest:
        got = td_match.group(1) if td_match else "<missing>"
        raise VerificationError(
            f"apps/property-predeploy/job.yaml hestia.mulac/target-digest is {got!r}, expected {expected_digest!r}."
        )

    env_values = re.findall(
        r"name:\s*HESTIA_TARGET_DIGEST\s*\n\s*value:\s*[\"']?(sha256:[0-9a-f]{64})[\"']?",
        job_text,
    )
    if len(env_values) < 2 or any(v != expected_digest for v in env_values):
        raise VerificationError(
            f"apps/property-predeploy/job.yaml HESTIA_TARGET_DIGEST env values {env_values!r} must all equal {expected_digest!r}."
        )

    ks_prop = (root / "cluster" / "platform" / "property.yaml").read_text(encoding="utf-8")
    if not re.search(r"^\s*-\s*name:\s*property-predeploy\s*$", ks_prop, re.M):
        raise VerificationError(
            "cluster/platform/property.yaml must list property-predeploy in spec.dependsOn"
        )

    ks_pre = (root / "cluster" / "platform" / "property-predeploy.yaml").read_text(encoding="utf-8")
    if not re.search(r"^\s*wait:\s*true\s*$", ks_pre, re.M):
        raise VerificationError(
            "cluster/platform/property-predeploy.yaml must set spec.wait: true"
        )


def verify_backup_coverage(prop_text: str) -> None:
    """The nightly backup must use Hestia's member-aware recovery, in the same auth mode as the API."""
    if collect_pins(prop_text) == BOOTSTRAP_LAYOUT:
        return
    docs = re.split(r"^---\s*$", prop_text, flags=re.M)

    def doc(kind: str, name: str) -> str:
        for d in docs:
            if re.search(rf"^kind:\s*{kind}\s*$", d, re.M) and re.search(rf"^  name:\s*{name}\s*$", d, re.M):
                return d
        raise VerificationError(f"Missing {kind}/{name} in apps/property/property.yaml")

    def auth(d: str) -> str:
        modes = re.findall(r"name:\s*HESTIA_AUTH\s*\n\s*value:\s*[\"']?(\w+)", d)
        if len(modes) > 1 or (modes and modes[0] not in ("off", "oidc")):
            raise VerificationError(f"Invalid HESTIA_AUTH setting: {modes!r}")
        return modes[0] if modes else "off"

    api, backup = doc("Deployment", "property-api"), doc("CronJob", "property-state-backup")
    if not re.search(r'^\s*command:\s*\["python", "-m", "app\.recovery", "nightly"\]\s*$', backup, re.M):
        raise VerificationError("property-state-backup must run the member-aware 'python -m app.recovery nightly'")
    # The one-time assignment init container runs offline, before the API starts.
    api = re.sub(r"^      initContainers:\n.*?(?=^      containers:)", "", api, flags=re.M | re.S)
    if auth(api) != auth(backup):
        raise VerificationError("property-state-backup HESTIA_AUTH must match property-api")
    if re.search(r'^\s*tailscale\.com/funnel:\s*["\']?true', prop_text, re.M) and auth(api) != "oidc":
        raise VerificationError("Funnel on Hestia requires HESTIA_AUTH=oidc")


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
        req = urllib.request.Request(url, method=method, headers=headers or {})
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
    raise VerificationError(f"HTTP {method} {url} failed after {attempts} attempts: {last_err}")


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
    tag: str, expected_digest: str, token: str, repository: str = "mulac/hestia"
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
            raise VerificationError(f"GHCR tag {repository}:{tag} not found (404)") from exc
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
    if not isinstance(manifests, list) or not manifests:
        raise VerificationError(f"{repository}:{tag} is not a multi-arch OCI index")

    platform_digests: dict[tuple[str, str], str] = {}
    attestations: dict[str, str] = {}

    for entry in manifests:
        digest = entry.get("digest", "")
        anns = entry.get("annotations") or {}
        if anns.get("vnd.docker.reference.type") == "attestation-manifest":
            ref_digest = anns.get("vnd.docker.reference.digest", "")
            if ref_digest and digest:
                attestations[ref_digest] = digest
            continue
        plat = entry.get("platform") or {}
        key = (plat.get("os", ""), plat.get("architecture", ""))
        if key in REQUIRED_PLATFORMS:
            platform_digests[key] = digest

    missing_platforms = REQUIRED_PLATFORMS - set(platform_digests.keys())
    if missing_platforms:
        raise VerificationError(
            f"{repository}@{expected_digest} missing required platform manifests: {sorted(missing_platforms)}"
        )

    for plat_key, child_digest in sorted(platform_digests.items()):
        child_url = f"https://ghcr.io/v2/{repository}/manifests/{child_digest}"
        try:
            http_request_with_retry(
                child_url,
                method="HEAD",
                headers={**auth_headers, "Accept": ACCEPT_MANIFEST},
            )
        except urllib.error.HTTPError as exc:
            raise VerificationError(
                f"Platform manifest {plat_key} ({child_digest}) failed HEAD ({exc.code})"
            ) from exc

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
            pred_type = (layer.get("annotations") or {}).get("in-toto.io/predicate-type", "")
            if pred_type.startswith("https://slsa.dev/provenance/"):
                prov_layer = layer
                break
        if not prov_layer:
            raise VerificationError(
                f"Attestation {att_digest} for {plat_key} has no SLSA provenance layer"
            )
        _st, _bh, blob_body = http_request_with_retry(
            f"https://ghcr.io/v2/{repository}/blobs/{prov_layer['digest']}",
            headers={**auth_headers, "Accept": "*/*"},
        )
        stmt = json.loads(blob_body.decode("utf-8"))
        expected_hex = child_digest.split(":", 1)[1]
        matched_subject = False
        for subj in stmt.get("subject") or []:
            s_digest = (subj.get("digest") or {}).get("sha256", "")
            s_name = subj.get("name", "")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--offline", action="store_true", help="Skip GHCR network checks")
    args = parser.parse_args(argv)

    prop_path = args.root / "apps" / "property" / "property.yaml"
    prop_text = prop_path.read_text(encoding="utf-8")
    full_ref, tag, digest = parse_property_pins(prop_text)
    verify_predeploy_alignment(args.root, digest)
    verify_backup_coverage(prop_text)
    print(f"[ok] manifest pins & pre-deploy gate aligned: {full_ref}")

    if args.offline:
        return 0

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GHCR_READ_TOKEN") or ""
    for ref in sorted(set(collect_pins(prop_text).values())):
        _ref, tag, digest = split_ref(ref)
        result = verify_ghcr_image(tag, digest, token)
        print(
            f"[ok] GHCR verified: {result['repository']}:{result['tag']} -> {result['digest']} "
            f"(platforms={','.join(result['platforms'])}, provenance={','.join(result['provenance'])})"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
