#!/usr/bin/env python3
"""Render Flux/Helm manifests, validate them, and write a gotchas report.

Intended to run inside the pinned tools container (see ci/src/ci/main.py).
Subcommands: render, conform, policy, report, all.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

import yaml

from constants import (
    ACCEPTED_ANNOTATION,
    CRDS_CATALOG_SHA,
    KUBERNETES_VERSION,
    THIS_REPO_SOURCE,
)

FLUX_KS_API_PREFIX = "kustomize.toolkit.fluxcd.io"
HELM_RELEASE_API_PREFIX = "helm.toolkit.fluxcd.io"
SOURCE_API_PREFIX = "source.toolkit.fluxcd.io"

PIN_KEYS = (
    "kubernetes.io/hostname",
    "kubernetes.io/arch",
    "beta.kubernetes.io/arch",
)

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}


def load_docs(path: Path) -> list[tuple[Path, dict[str, Any]]]:
    text = path.read_text(encoding="utf-8")
    out: list[tuple[Path, dict[str, Any]]] = []
    for doc in yaml.safe_load_all(text):
        if isinstance(doc, dict) and doc.get("kind"):
            out.append((path, doc))
    return out


def walk_yaml(root: Path) -> list[tuple[Path, dict[str, Any]]]:
    docs: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(root.rglob("*.yaml")):
        if any(part in {".git", "ci", "sdk"} for part in path.parts):
            continue
        try:
            docs.extend(load_docs(path))
        except yaml.YAMLError as exc:
            raise SystemExit(f"YAML parse error in {path}: {exc}") from exc
    return docs


def ref_key(kind: str, namespace: str | None, name: str) -> str:
    ns = namespace or "flux-system"
    return f"{kind}/{ns}/{name}"


def source_ref_key(spec: dict[str, Any], default_ns: str) -> str | None:
    ref = spec.get("sourceRef") or {}
    if not ref.get("name"):
        return None
    return ref_key(ref.get("kind") or "GitRepository", ref.get("namespace") or default_ns, ref["name"])


def accepted_reason(obj: dict[str, Any]) -> str | None:
    anns = (obj.get("metadata") or {}).get("annotations") or {}
    value = anns.get(ACCEPTED_ANNOTATION)
    if value is None or value == "":
        return None
    return str(value)


def meta_name(obj: dict[str, Any]) -> tuple[str, str, str]:
    meta = obj.get("metadata") or {}
    return (
        str(obj.get("kind") or "Unknown"),
        str(meta.get("namespace") or ""),
        str(meta.get("name") or ""),
    )


def pod_spec(obj: dict[str, Any]) -> dict[str, Any]:
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = (spec.get("jobTemplate") or {}).get("spec") or {}
        return (job.get("template") or {}).get("spec") or {}
    if kind in WORKLOAD_KINDS:
        return (spec.get("template") or {}).get("spec") or {}
    return {}


def all_containers(spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        containers.extend(spec.get(key) or [])
    return containers


def discover_flux_kustomizations(repo: Path) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for path, obj in walk_yaml(repo):
        api = str(obj.get("apiVersion") or "")
        if obj.get("kind") != "Kustomization" or not api.startswith(FLUX_KS_API_PREFIX):
            continue
        kind, ns, name = meta_name(obj)
        spec = obj.get("spec") or {}
        found.append(
            {
                "file": str(path.relative_to(repo)),
                "name": name,
                "namespace": ns or "flux-system",
                "path": spec.get("path") or "./",
                "source": source_ref_key(spec, ns or "flux-system"),
                "dependsOn": spec.get("dependsOn") or [],
                "targetNamespace": spec.get("targetNamespace"),
                "obj": obj,
            }
        )
    return found


def discover_sources(repo: Path) -> dict[str, dict[str, Any]]:
    sources: dict[str, dict[str, Any]] = {}
    for path, obj in walk_yaml(repo):
        api = str(obj.get("apiVersion") or "")
        if not api.startswith(SOURCE_API_PREFIX):
            continue
        kind, ns, name = meta_name(obj)
        key = ref_key(kind, ns or "flux-system", name)
        spec = obj.get("spec") or {}
        ref = spec.get("ref") or {}
        sources[key] = {
            "kind": kind,
            "namespace": ns or "flux-system",
            "name": name,
            "url": spec.get("url"),
            "tag": ref.get("tag") if isinstance(ref, dict) else None,
            "digest": ref.get("digest") if isinstance(ref, dict) else None,
            "file": str(path.relative_to(repo)),
        }
    return sources


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )



def stamp_namespace(text: str, namespace: str) -> str:
    """Fill in metadata.namespace when a Helm chart omits it."""
    if not namespace:
        return text
    docs: list[Any] = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict) or not doc.get("kind"):
            continue
        meta = doc.setdefault("metadata", {})
        if not meta.get("namespace"):
            meta["namespace"] = namespace
        docs.append(doc)
    return yaml.safe_dump_all(docs, sort_keys=False)


def write_single_doc(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(obj, sort_keys=False), encoding="utf-8")


def check_mcp_grants(repo: Path) -> list[str]:
    """The MCP servers authorise the requester against copies of the
    chatto-web grant table. Kustomize cannot read files outside an
    app dir, so each MCP app carries its own copy of
    apps/family-agent/chatto-web-grants.json, and both servers share
    one mcp_auth.py. A drift would silently authorise against stale
    grants (or divergent auth code), so the copies must match the
    master byte-for-byte. Returns a list of error strings.
    """
    errors: list[str] = []
    master = repo / "apps/family-agent/chatto-web-grants.json"
    if not master.exists():
        return ["apps/family-agent/chatto-web-grants.json is missing"]
    master_bytes = master.read_bytes()
    for rel in ("apps/monitoring-mcp/grants.json", "apps/calendar-mcp/grants.json"):
        copy = repo / rel
        if not copy.exists():
            errors.append(
                f"{rel} is missing: copy it from "
                "apps/family-agent/chatto-web-grants.json"
            )
        elif copy.read_bytes() != master_bytes:
            errors.append(
                f"{rel} differs from apps/family-agent/chatto-web-grants.json; "
                "copy the master over it (edit the master, not the copy)"
            )
    auth_copies = [
        repo / "apps/monitoring-mcp/mcp_auth.py",
        repo / "apps/calendar-mcp/mcp_auth.py",
    ]
    if not all(p.exists() for p in auth_copies):
        errors.append(
            "mcp_auth.py is missing from apps/monitoring-mcp or "
            "apps/calendar-mcp"
        )
    elif auth_copies[0].read_bytes() != auth_copies[1].read_bytes():
        errors.append(
            "apps/monitoring-mcp/mcp_auth.py differs from "
            "apps/calendar-mcp/mcp_auth.py; the shared auth module "
            "must be identical in both servers"
        )
    return errors


def render(repo: Path, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    (out / "kustomizations").mkdir(exist_ok=True)
    (out / "helm").mkdir(exist_ok=True)
    (out / "values").mkdir(exist_ok=True)
    skipped: list[dict[str, str]] = []
    errors: list[str] = []
    built: list[str] = []

    errors.extend(check_mcp_grants(repo))

    sources = discover_sources(repo)
    kustomizations = discover_flux_kustomizations(repo)

    this_repo_key = ref_key(*THIS_REPO_SOURCE)

    for ks in kustomizations:
        src = ks["source"]
        src_info = sources.get(src or "", {})
        src_url = src_info.get("url") or ""
        if src and src != this_repo_key:
            reason = (
                f"source {src} is not this checkout"
                + (f" ({src_url})" if src_url else "")
            )
            if "ej20002015/ARQ" in src_url or src.endswith("/arq-repo"):
                reason = (
                    "private GitRepository ej20002015/ARQ "
                    "(ssh://git@github.com/ej20002015/ARQ.git); "
                    "CI has no deploy key and will not add one"
                )
            skipped.append(
                {
                    "kind": "Kustomization",
                    "name": f"{ks['namespace']}/{ks['name']}",
                    "reason": reason,
                }
            )
            continue

        ks_file = repo / ks["file"]
        # gotk-sync.yaml is a multi-doc file (GitRepository + Kustomization).
        docs = [d for _, d in load_docs(ks_file)]
        flux_docs = [
            d
            for d in docs
            if d.get("kind") == "Kustomization"
            and str(d.get("apiVersion") or "").startswith(FLUX_KS_API_PREFIX)
        ]
        file_for_build = ks_file
        tmp: Path | None = None
        if len(docs) != 1 or len(flux_docs) != 1:
            tmp = out / "kustomizations" / f"_file_{ks['namespace']}_{ks['name']}.yaml"
            matched = [
                d
                for d in flux_docs
                if (d.get("metadata") or {}).get("name") == ks["name"]
                and (
                    (d.get("metadata") or {}).get("namespace") or ks["namespace"]
                )
                == ks["namespace"]
            ]
            if len(matched) != 1:
                errors.append(
                    f"{ks['file']}: expected one Flux Kustomization "
                    f"{ks['namespace']}/{ks['name']}, found {len(matched)}"
                )
                continue
            write_single_doc(tmp, matched[0])
            file_for_build = tmp

        dest = out / "kustomizations" / f"{ks['namespace']}_{ks['name']}.yaml"
        # --recursive walks Flux Kustomizations found in the built tree.
        # The root flux-system KS includes flux-system/arq, whose source is a
        # private repo we do not have. Skip recursive there; every other KS is
        # still built with --recursive from its own entry.
        recursive = Path(ks["path"]).as_posix() not in {".", "./", ""}
        cmd = [
            "flux",
            "build",
            "kustomization",
            ks["name"],
            "--namespace",
            ks["namespace"],
            "--path",
            str(repo / ks["path"]),
            "--kustomization-file",
            str(file_for_build),
            "--dry-run",
            "--local-sources",
            f"GitRepository/flux-system/flux-system={repo}",
        ]
        if recursive:
            cmd.append("--recursive")
        proc = run(cmd, cwd=repo)
        if proc.returncode != 0:
            errors.append(
                f"flux build kustomization {ks['namespace']}/{ks['name']} "
                f"failed (exit {proc.returncode}):\n{proc.stdout}"
            )
            continue
        dest.write_text(proc.stdout or "", encoding="utf-8")
        built.append(f"{ks['namespace']}/{ks['name']}")

    # HelmReleases from the built manifests (so targetNamespace is applied).
    # OCIRepository chartRef (flux-operator) is a chart URL, not a HelmRepository.
    chart_sources: dict[str, dict[str, Any]] = {}

    def remember_chart_source(info: dict[str, Any]) -> None:
        if info.get("kind") not in {"HelmRepository", "OCIRepository"} or not info.get("url"):
            return
        chart_sources[ref_key(info["kind"], info.get("namespace") or "flux-system", info["name"])] = info
        chart_sources[info["name"]] = info

    for info in sources.values():
        remember_chart_source(info)

    # Discover chart sources from rendered output too (telepresence defines one in-app).
    for path in sorted((out / "kustomizations").glob("*.yaml")):
        try:
            for _, obj in load_docs(path):
                api = str(obj.get("apiVersion") or "")
                if obj.get("kind") not in {"HelmRepository", "OCIRepository"} or not api.startswith(SOURCE_API_PREFIX):
                    continue
                kind, ns, name = meta_name(obj)
                spec = obj.get("spec") or {}
                ref = spec.get("ref") or {}
                url = spec.get("url")
                if not url:
                    continue
                remember_chart_source(
                    {
                        "kind": kind,
                        "namespace": ns or "flux-system",
                        "name": name,
                        "url": url,
                        "tag": ref.get("tag") if isinstance(ref, dict) else None,
                        "digest": ref.get("digest") if isinstance(ref, dict) else None,
                    }
                )
        except yaml.YAMLError as exc:
            errors.append(f"parse {path.name}: {exc}")

    helm_done: set[str] = set()
    for path in sorted((out / "kustomizations").glob("*.yaml")):
        try:
            docs = load_docs(path)
        except yaml.YAMLError:
            continue
        for _, obj in docs:
            api = str(obj.get("apiVersion") or "")
            if obj.get("kind") != "HelmRelease" or not api.startswith(HELM_RELEASE_API_PREFIX):
                continue
            kind, ns, name = meta_name(obj)
            hr_id = f"{ns or 'default'}/{name}"
            if hr_id in helm_done:
                continue
            helm_done.add(hr_id)
            try:
                rendered, note = helm_template(obj, chart_sources, out)
            except Exception as exc:  # noqa: BLE001 — surface as a render error
                errors.append(f"helm template {hr_id}: {exc}")
                continue
            dest = out / "helm" / f"{ns or 'default'}_{name}.yaml"
            dest.write_text(stamp_namespace(rendered, ns), encoding="utf-8")
            if note:
                skipped.append(
                    {
                        "kind": "HelmRelease",
                        "name": hr_id,
                        "reason": note,
                    }
                )

    parts = ["# Generated by ci/scripts/validate.py — do not commit\n"]
    for folder in ("kustomizations", "helm"):
        for path in sorted((out / folder).glob("*.yaml")):
            if path.name.startswith("_file_"):
                continue
            body = path.read_text(encoding="utf-8").strip()
            if not body:
                continue
            parts.append(f"\n---\n# source: {folder}/{path.name}\n{body}\n")
    (out / "all.yaml").write_text("".join(parts), encoding="utf-8")
    summary = {
        "built": built,
        "skipped": skipped,
        "errors": errors,
        "kustomizations": [
            {
                "name": ks["name"],
                "namespace": ks["namespace"],
                "path": ks["path"],
                "source": ks["source"],
                "dependsOn": ks["dependsOn"],
                "file": ks["file"],
            }
            for ks in kustomizations
        ],
        "sources": {k: {kk: vv for kk, vv in v.items()} for k, v in sources.items()},
    }
    (out / "render-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def helm_template(obj: dict[str, Any], chart_sources: dict[str, dict[str, Any]], out: Path) -> tuple[str, str | None]:
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    name = meta.get("name") or "release"
    ns = meta.get("namespace") or spec.get("targetNamespace") or "default"
    chart_spec = (spec.get("chart") or {}).get("spec") or {}
    chart_ref = spec.get("chartRef") or {}
    chart = chart_spec.get("chart") or chart_ref.get("name")
    version = chart_spec.get("version") or chart_ref.get("semver")
    src = chart_spec.get("sourceRef") or chart_ref
    if not chart or not src:
        raise RuntimeError("HelmRelease is missing chart/sourceRef")
    src_kind = src.get("kind") or "HelmRepository"
    src_key = ref_key(src_kind, src.get("namespace") or "flux-system", src["name"])
    info = chart_sources.get(src_key) or chart_sources.get(src["name"]) or {}
    url = info.get("url")
    if not url:
        raise RuntimeError(f"no chart source URL for {src_key}")
    if not version and info.get("tag"):
        version = info.get("tag")
    # chartRef points at an OCIRepository whose URL is already the chart.
    chart_ref_only = bool(chart_ref.get("kind")) and not chart_spec.get("chart")
    digest = info.get("digest") if info.get("kind") == "OCIRepository" else None

    values = spec.get("values") or {}
    values_file = out / "values" / f"{ns}_{name}.yaml"
    write_single_doc(values_file, values)

    note = None
    cmd = ["helm", "template", name]
    version_arg = version
    if url.startswith("oci://"):
        base = url.rstrip("/")
        if chart_ref_only or base.endswith("/" + str(chart)):
            oci = base
        else:
            oci = f"{base}/{chart}"
        if digest:
            digest_val = str(digest)
            if not digest_val.startswith("sha256:"):
                digest_val = "sha256:" + digest_val
            # Digest wins over the tag, same as Flux OCIRepository.
            oci = f"{oci}@{digest_val}"
            version_arg = None
        cmd.append(oci)
    else:
        repo_name = f"ci{re.sub(r'[^a-zA-Z0-9]', '', src['name'])}"
        add = run(["helm", "repo", "add", repo_name, url, "--force-update"])
        if add.returncode != 0:
            raise RuntimeError(f"helm repo add {url} failed:\n{add.stdout}")
        run(["helm", "repo", "update", repo_name])
        cmd.append(f"{repo_name}/{chart}")
    if version_arg:
        cmd.extend(["--version", str(version_arg)])
    elif not digest:
        note = (
            f"HelmRelease {ns}/{name} does not pin chart version; "
            "CI templates the latest chart in the repository"
        )
    cmd.extend(
        [
            "--namespace",
            ns,
            "--values",
            str(values_file),
            "--include-crds",
            "--skip-tests",
        ]
    )
    proc = None
    for attempt in range(1, 4):
        proc = run(cmd)
        if proc.returncode == 0:
            break
        transient = any(tok in (proc.stdout or "") for tok in (" 618", " 502", " 503", " 429", "timeout"))
        if not transient or attempt == 3:
            raise RuntimeError(f"{' '.join(cmd)} failed:\n{proc.stdout}")
        run(["sleep", str(attempt * 3)])
    body = "\n".join(
        line
        for line in (proc.stdout or "").splitlines()
        if not line.startswith(("Pulled:", "Digest:"))
    )
    shown_version = digest or version_arg or version or "latest"
    header = f"# helm template {ns}/{name} chart={chart} version={shown_version} source={url}\n"
    return header + body + "\n", note


def extract_catalog(out: Path) -> Path:
    tarball = Path(os.environ["CRDS_CATALOG_TAR"])
    dest = out / "crds-catalog"
    if dest.exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    proc = run(["tar", "-tzf", str(tarball)])
    if proc.returncode != 0:
        raise SystemExit(f"cannot list CRDs catalog tarball: {proc.stdout}")
    run(["tar", "-xzf", str(tarball), "-C", str(out)])
    extracted = out / f"CRDs-catalog-{CRDS_CATALOG_SHA}"
    if not extracted.exists():
        # fallback: first directory
        dirs = [p for p in out.iterdir() if p.is_dir() and p.name.startswith("CRDs-catalog")]
        if not dirs:
            raise SystemExit("CRDs-catalog extract failed")
        extracted = dirs[0]
    if extracted != dest:
        if dest.exists():
            shutil.rmtree(dest)
        extracted.rename(dest)
    return dest


def conform(out: Path) -> dict[str, Any]:
    catalog = extract_catalog(out)
    all_yaml = out / "all.yaml"
    report_path = out / "kubeconform.json"
    cmd = [
        "kubeconform",
        "-strict",
        "-summary",
        "-output",
        "json",
        "-kubernetes-version",
        KUBERNETES_VERSION,
        "-ignore-missing-schemas",
        "-schema-location",
        "default",
        "-schema-location",
        str(catalog / "{{.Group}}" / "{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"),
        str(all_yaml),
    ]
    proc = run(cmd)
    payload = proc.stdout or "{}"
    report_path.write_text(payload, encoding="utf-8")
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        data = {"raw": payload, "errors": [payload], "exit": proc.returncode}
    resources = data.get("resources") or []
    invalid = [
        r
        for r in resources
        if str(r.get("status") or "").upper() in {"INVALID", "ERROR"}
    ]
    data["_invalid"] = invalid
    data["_exit"] = proc.returncode
    # kubeconform may exit 1 for invalid; missing schemas are ignored
    data["_hard_fail"] = bool(invalid) or (
        proc.returncode != 0 and not resources and "raw" in data
    )
    (out / "kubeconform-invalid.json").write_text(json.dumps(invalid, indent=2), encoding="utf-8")
    return data


def policy(repo: Path, out: Path) -> dict[str, Any]:
    policies = repo / "policies"
    all_yaml = out / "all.yaml"
    kyverno_out = out / "kyverno-policy-report.json"
    cmd = [
        "kyverno",
        "apply",
        str(policies),
        "--resource",
        str(all_yaml),
        "--audit-warn",
        "--output-file",
        str(kyverno_out),
    ]
    proc = run(cmd)
    if not kyverno_out.exists() or kyverno_out.stat().st_size == 0:
        kyverno_out.write_text(proc.stdout or "", encoding="utf-8")
    stdout = proc.stdout or (kyverno_out.read_text(encoding="utf-8") if kyverno_out.exists() else "")
    # ValidatingPolicy Warn results can still make kyverno apply exit 1.
    # Only a load/engine error is a hard failure; violations belong in the table.
    loaded = "Applying " in stdout and "policy rule" in stdout
    load_error = (not loaded) and proc.returncode != 0
    kyverno: dict[str, Any] = {
        "exit": proc.returncode,
        "ok": not load_error,
        "output_file": str(kyverno_out),
        "stdout": stdout[-8000:],
    }
    if load_error:
        kyverno["error"] = stdout
    gotchas = scan_gotchas(all_yaml)
    (out / "gotchas.json").write_text(json.dumps(gotchas, indent=2), encoding="utf-8")
    return {"kyverno": kyverno, "gotchas": gotchas}


def scan_gotchas(all_yaml: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for _, obj in load_docs(all_yaml):
        kind, ns, name = meta_name(obj)
        if not name:
            continue
        reason = accepted_reason(obj)
        for gotcha, detail in find_gotchas(obj):
            rows.append(
                {
                    "status": "known" if reason else "new",
                    "kind": kind,
                    "namespace": ns,
                    "name": name,
                    "gotcha": gotcha,
                    "detail": detail,
                    "accepted": reason or "",
                }
            )
    order = {"new": 0, "known": 1}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["kind"], r["namespace"], r["name"], r["gotcha"], r["detail"]))
    return rows


def find_gotchas(obj: dict[str, Any]) -> list[tuple[str, str]]:
    kind = obj.get("kind")
    found: list[tuple[str, str]] = []
    anns = (obj.get("metadata") or {}).get("annotations") or {}
    funnel = anns.get("tailscale.com/funnel")
    if funnel is not None and str(funnel).lower() not in {"", "false", "0"}:
        found.append(("funnel", f"tailscale.com/funnel={funnel}"))

    if kind == "FluxInstance":
        for detail in flux_instance_node_pins(obj):
            found.append(("node pin", detail))

    if kind == "PersistentVolumeClaim":
        spec = obj.get("spec") or {}
        sc = spec.get("storageClassName")
        modes = [str(m) for m in (spec.get("accessModes") or [])]
        bits = []
        if sc == "local-path":
            bits.append("storageClassName=local-path")
        if "ReadWriteOnce" in modes:
            bits.append("accessModes=RWO")
        if bits:
            found.append(("local-path/RWO PVC", ", ".join(bits)))

    if kind in WORKLOAD_KINDS:
        spec = pod_spec(obj)
        pins = node_pins(spec)
        if pins:
            found.append(("node pin", ", ".join(pins)))
        for c in all_containers(spec):
            policy = c.get("imagePullPolicy")
            if policy == "Never":
                found.append(
                    (
                        "imagePullPolicy Never",
                        f"container {c.get('name') or '?'} image={c.get('image') or '?'}",
                    )
                )
            limits = ((c.get("resources") or {}).get("limits")) or {}
            if not limits:
                found.append(("missing resources.limits", f"container {c.get('name') or '?'}"))
        # StatefulSet volumeClaimTemplates
        if kind == "StatefulSet":
            for tmpl in (obj.get("spec") or {}).get("volumeClaimTemplates") or []:
                tname = (tmpl.get("metadata") or {}).get("name") or "?"
                tspec = tmpl.get("spec") or {}
                bits = []
                if tspec.get("storageClassName") == "local-path":
                    bits.append("storageClassName=local-path")
                modes = [str(m) for m in (tspec.get("accessModes") or [])]
                if "ReadWriteOnce" in modes:
                    bits.append("accessModes=RWO")
                if bits:
                    found.append(("local-path/RWO PVC", f"volumeClaimTemplate {tname}: {', '.join(bits)}"))

    return found


def flux_instance_node_pins(obj: dict[str, Any]) -> list[str]:
    """Hostname/arch pins live in FluxInstance kustomize patches, not a Pod spec."""
    patches = (((obj.get("spec") or {}).get("kustomize") or {}).get("patches")) or []
    pins: list[str] = []
    for entry in patches:
        if not isinstance(entry, dict):
            continue
        raw = entry.get("patch")
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            patch = yaml.safe_load(raw)
        except yaml.YAMLError:
            continue
        if not isinstance(patch, dict):
            continue
        if patch.get("kind"):
            spec = pod_spec(patch)
        else:
            spec = ((patch.get("spec") or {}).get("template") or {}).get("spec") or {}
        pins.extend(node_pins(spec))
    return pins


def node_pins(spec: dict[str, Any]) -> list[str]:
    pins: list[str] = []
    selector = spec.get("nodeSelector") or {}
    for key in PIN_KEYS:
        if key in selector:
            pins.append(f"nodeSelector {key}={selector[key]}")
    affinity = ((spec.get("affinity") or {}).get("nodeAffinity")) or {}
    terms: list[dict[str, Any]] = []
    required = affinity.get("requiredDuringSchedulingIgnoredDuringExecution") or {}
    terms.extend(required.get("nodeSelectorTerms") or [])
    for pref in affinity.get("preferredDuringSchedulingIgnoredDuringExecution") or []:
        term = (pref.get("preference") or {})
        terms.append(term)
    for term in terms:
        for expr in (term.get("matchExpressions") or []) + (term.get("matchFields") or []):
            key = expr.get("key")
            if key in PIN_KEYS:
                pins.append(
                    "affinity "
                    f"{key} {expr.get('operator')}={','.join(expr.get('values') or [])}"
                )
    return pins


def mermaid(summary: dict[str, Any]) -> str:
    def nid(prefix: str, raw: str) -> str:
        slug = re.sub(r"[^A-Za-z0-9_]", "_", f"{prefix}_{raw}")
        return slug[:80] or prefix

    def label(text: str) -> str:
        return text.replace('"', "#quot;")

    lines = ["flowchart LR"]
    sources = summary.get("sources") or {}
    skipped_names = {
        s["name"]
        for s in summary.get("skipped") or []
        if s.get("kind") == "Kustomization"
    }
    seen_src: set[str] = set()
    for ks in summary.get("kustomizations") or []:
        ks_name = f"{ks['namespace']}/{ks['name']}"
        ks_id = nid("KS", ks_name)
        skip = " (skipped)" if ks_name in skipped_names else ""
        lines.append(f'  {ks_id}["Kustomization {label(ks_name)}{skip}"]')
        src = ks.get("source")
        if src:
            src_id = nid("SRC", src)
            if src not in seen_src:
                info = sources.get(src) or {}
                url = info.get("url") or ""
                src_label = src
                if url:
                    src_label = f"{src}<br/>{url}"
                if "ARQ" in url or src.endswith("/arq-repo"):
                    src_label += " (private, skipped)"
                lines.append(f'  {src_id}["{label(src_label)}"]')
                seen_src.add(src)
            lines.append(f"  {src_id} --> {ks_id}")
        for dep in ks.get("dependsOn") or []:
            dep_ns = dep.get("namespace") or ks["namespace"]
            dep_name = dep.get("name")
            if not dep_name:
                continue
            dep_id = nid("KS", f"{dep_ns}/{dep_name}")
            lines.append(f"  {dep_id} --> {ks_id}")
    return "\n".join(lines)


def report(out: Path) -> str:
    summary = json.loads((out / "render-summary.json").read_text(encoding="utf-8"))
    gotchas = json.loads((out / "gotchas.json").read_text(encoding="utf-8")) if (out / "gotchas.json").exists() else []
    conform_data: dict[str, Any] = {}
    if (out / "kubeconform.json").exists():
        try:
            conform_data = json.loads((out / "kubeconform.json").read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            conform_data = {"_hard_fail": True, "raw": (out / "kubeconform.json").read_text(encoding="utf-8")}
    kyverno: dict[str, Any] = {}
    if (out / "policy-summary.json").exists():
        kyverno = json.loads((out / "policy-summary.json").read_text(encoding="utf-8")).get("kyverno") or {}

    hard_errors: list[str] = list(summary.get("errors") or [])
    if conform_data.get("_hard_fail"):
        for item in conform_data.get("_invalid") or []:
            hard_errors.append(
                "kubeconform {ns}/{name} {kind}: {msg}".format(
                    ns=item.get("namespace") or "",
                    name=item.get("name") or "?",
                    kind=item.get("kind") or "?",
                    msg=item.get("msg") or item.get("reason") or json.dumps(item),
                )
            )
        if not conform_data.get("_invalid") and conform_data.get("raw"):
            hard_errors.append(str(conform_data["raw"])[:2000])
    if kyverno.get("ok") is False:
        hard_errors.append("kyverno apply failed:\n" + str(kyverno.get("error") or "")[:2000])

    status = "fail" if hard_errors else "pass"
    new = [g for g in gotchas if g["status"] == "new"]
    known = [g for g in gotchas if g["status"] == "known"]

    lines = [
        f"Status: {status}",
        "",
        "# Flux validation report",
        "",
        f"Rendered with `flux build` (v2.10.1, dry-run, recursive, local-sources) "
        f"and `helm template` (Helm { '3.22.1' }). "
        f"Validated with kubeconform v0.8.0 against Kubernetes {KUBERNETES_VERSION} "
        f"and Kyverno CLI v1.20.0 (`policies/`, audit/warn).",
        "",
    ]
    if hard_errors:
        lines.append("## Failures")
        lines.append("")
        for err in hard_errors:
            lines.append(f"- ```\n{err.rstrip()}\n  ```")
        lines.append("")

    if summary.get("skipped"):
        lines.append("## Skipped")
        lines.append("")
        for item in summary["skipped"]:
            lines.append(f"- **{item['kind']} {item['name']}** — {item['reason']}")
        lines.append("")

    lines.append("## Gotchas")
    lines.append("")
    lines.append(
        f"{len(new)} new, {len(known)} acknowledged "
        f"(`{ACCEPTED_ANNOTATION}: <reason>` on the object)."
    )
    lines.append("")
    lines.extend(_table(gotchas))
    lines.append("")
    lines.append("## GitOps graph")
    lines.append("")
    lines.append("```mermaid")
    lines.append(mermaid(summary))
    lines.append("```")
    lines.append("")
    lines.append("## Built Kustomizations")
    lines.append("")
    for name in summary.get("built") or []:
        lines.append(f"- `{name}`")
    if not summary.get("built"):
        lines.append("- _(none)_")
    lines.append("")
    text = "\n".join(lines) + "\n"
    (out / "report.md").write_text(text, encoding="utf-8")
    (out / "exit_code").write_text("0" if status == "pass" else "1", encoding="utf-8")
    return text


def _table(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["_No gotchas found._"]
    lines = [
        "| Status | Kind | Namespace | Name | Gotcha | Detail | Accepted |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        def cell(value: Any) -> str:
            return str(value or "").replace("|", "\\|").replace("\n", " ")

        lines.append(
            "| "
            + " | ".join(
                cell(r[k])
                for k in ("status", "kind", "namespace", "name", "gotcha", "detail", "accepted")
            )
            + " |"
        )
    return lines


def cmd_all(repo: Path, out: Path) -> int:
    summary = render(repo, out)
    # Still run conform/policy/report so the table is produced even when render had errors.
    if (out / "all.yaml").exists() and (out / "all.yaml").stat().st_size > 0:
        conform(out)
        result = policy(repo, out)
        (out / "policy-summary.json").write_text(json.dumps({"kyverno": result["kyverno"]}, indent=2), encoding="utf-8")
    else:
        (out / "gotchas.json").write_text("[]", encoding="utf-8")
    text = report(out)
    sys.stdout.write(text)
    return 0  # exit_code file is the real result; Dagger check() reads it


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write("usage: validate.py <render|conform|policy|report|all> <repo> <out>\n")
        return 2
    cmd, repo_s, out_s = argv[0], argv[1], argv[2]
    repo, out = Path(repo_s), Path(out_s)
    if cmd == "render":
        summary = render(repo, out)
        json.dump(summary, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 1 if summary["errors"] else 0
    if cmd == "conform":
        data = conform(out)
        return 1 if data.get("_hard_fail") else 0
    if cmd == "policy":
        result = policy(repo, out)
        (out / "policy-summary.json").write_text(json.dumps({"kyverno": result["kyverno"]}, indent=2), encoding="utf-8")
        return 1 if result["kyverno"].get("ok") is False else 0
    if cmd == "report":
        sys.stdout.write(report(out))
        return 0 if (out / "exit_code").read_text(encoding="utf-8").strip() == "0" else 1
    if cmd == "all":
        return cmd_all(repo, out)
    sys.stderr.write(f"unknown command {cmd}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
