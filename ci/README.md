# Flux validation (Dagger)

Same command locally and in GitHub Actions:

```bash
# Print the markdown report. Exits non-zero only if a manifest is invalid
# (flux build, helm template, or kubeconform). Gotchas are warnings.
dagger call -m ci check --source=.

# Always write the report, even when check would fail:
dagger call -m ci report --source=. export --path ci-report.md
```

You need the Dagger CLI (pinned to **v0.21.12**, which matches `ci/dagger.json`) and a container runtime. Install the CLI with:

```bash
curl -fsSL https://dl.dagger.io/dagger/install.sh | BIN_DIR=$HOME/.local/bin DAGGER_VERSION=0.21.12 sh
```

Other functions: `render`, `conform`, `policy`. Each stage is a Dagger function; `check` / `report` run them all.

## What it does

1. **Render** — `flux build kustomization --dry-run --recursive --local-sources` for every Flux Kustomization whose source is this repo, then `helm template` for public HelmReleases. An `OCIRepository` `chartRef` is templated from that repository URL; a digest pin wins over the tag. The root `flux-system` Kustomization is built without `--recursive` so the walk does not try to fetch the private ARQ repo; every other Kustomization still uses `--recursive`. A file that holds several Flux Kustomizations is split so each build sees only its own object.
2. **kubeconform** — strict schema checks against Kubernetes **1.37.2** (the live cluster version, read on 1 Dec 2026 from the cluster, Europe/London) plus [datreeio/CRDs-catalog](https://github.com/datreeio/CRDs-catalog) at commit `b50f3fbc45169a14b6d2d3f767b32fd96ef4a3fa`. Unknown CRDs are skipped, not failed.
3. **Kyverno CLI** — Audit policies in `/policies` (warn only). The markdown table is built by the pipeline script so an acknowledgement annotation is visible.
4. **Report** — gotchas table and a Mermaid graph of Kustomizations, sources and `dependsOn`.

## Skipped

- **Kustomization `flux-system/arq`** — source is the private repo `ssh://git@github.com/ej20002015/ARQ.git`. CI does not have a deploy key and will not add one.

The NATS HelmRelease does not pin a chart version; CI templates the latest chart from the public NATS Helm repo and notes that in the report.

## Acknowledging a gotcha

```yaml
metadata:
  annotations:
    lab.mulac/accepted: pinned to thor because the local-path volume and GPU live there
```

The table then lists that object as **known** rather than **new**.

## Pins

flux, Helm, kubeconform and the Kyverno CLI are copied out of digest-pinned images, with a sha256 for the linux amd64 and arm64 binaries. Dagger caches those layers. PyYAML and the CRD catalog commit are fetched with `curl --retry` and checked against sha256; that step is cached too. Pins are in `ci/src/ci/pins.py`. The script reads the Kubernetes version and catalog commit from `ci/scripts/constants.py`. No secrets belong in this repo or in the workflow.
