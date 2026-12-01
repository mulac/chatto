"""Flux validation pipeline as a Dagger module.

Same entrypoint locally and in GitHub Actions:

    dagger call -m ci check --source=.
    dagger call -m ci report --source=. export --path ci-report.md

Functions: render, conform, policy, report, check.
"""

import shlex
from pathlib import Path

import dagger
from dagger import dag, function, object_type

from .pins import (
    CRDS_CATALOG_SHA256,
    CRDS_CATALOG_URL,
    FLUX_SHA256,
    FLUX_URL,
    HELM_SHA256,
    HELM_URL,
    KUBECONFORM_SHA256,
    KUBECONFORM_URL,
    KYVERNO_SHA256,
    KYVERNO_URL,
    PYTHON_IMAGE,
    PYYAML_SHA256,
    PYYAML_URL,
    PYYAML_WHEEL,
)


def _scripts() -> dagger.Directory:
    return dag.current_module().source().directory("scripts")


def _verify_extract(archive: str, sha256: str, extract_cmd: str) -> str:
    return (
        f"echo '{sha256}  {archive}' | sha256sum -c - && {extract_cmd}"
    )


def _curl_pinned(url: str, dest: str) -> str:
    """Download one pinned file with curl.

    dag.http fails the whole function on GitHub's intermittent status 618
    and does not retry. Checksums below still reject a bad body.
    """
    qurl = shlex.quote(url)
    qdest = shlex.quote(dest)
    return (
        "for attempt in 1 2 3 4; do "
        f"curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o {qdest} {qurl} && break; "
        "rc=$?; "
        'echo "download attempt $attempt failed (exit $rc)" >&2; '
        f"rm -f {qdest}; "
        'if [ "$attempt" -eq 4 ]; then exit "$rc"; fi; '
        "sleep $((attempt * 3)); "
        "done"
    )


@object_type
class Ci:
    def tools(self) -> dagger.Container:
        """Pinned Python image plus flux, helm, kubeconform, kyverno and PyYAML."""
        fetch = " && ".join(
            [
                _curl_pinned(FLUX_URL, "/tmp/flux.tar.gz"),
                _curl_pinned(HELM_URL, "/tmp/helm.tar.gz"),
                _curl_pinned(KUBECONFORM_URL, "/tmp/kubeconform.tar.gz"),
                _curl_pinned(KYVERNO_URL, "/tmp/kyverno.tar.gz"),
                _curl_pinned(PYYAML_URL, f"/tmp/{PYYAML_WHEEL}"),
                _curl_pinned(CRDS_CATALOG_URL, "/opt/crds-catalog.tar.gz"),
            ]
        )
        return (
            dag.container()
            .from_(PYTHON_IMAGE)
            .with_exec(["bash", "-lc", "apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar gzip && rm -rf /var/lib/apt/lists/*"])
            .with_exec(["bash", "-lc", "set -euo pipefail; " + fetch])
            .with_exec(
                [
                    "bash",
                    "-lc",
                    " && ".join(
                        [
                            _verify_extract(
                                "/tmp/flux.tar.gz",
                                FLUX_SHA256,
                                "tar -C /usr/local/bin -xzf /tmp/flux.tar.gz flux",
                            ),
                            _verify_extract(
                                "/tmp/helm.tar.gz",
                                HELM_SHA256,
                                "tar -C /tmp -xzf /tmp/helm.tar.gz linux-amd64/helm && mv /tmp/linux-amd64/helm /usr/local/bin/helm",
                            ),
                            _verify_extract(
                                "/tmp/kubeconform.tar.gz",
                                KUBECONFORM_SHA256,
                                "tar -C /usr/local/bin -xzf /tmp/kubeconform.tar.gz kubeconform",
                            ),
                            _verify_extract(
                                "/tmp/kyverno.tar.gz",
                                KYVERNO_SHA256,
                                "tar -C /usr/local/bin -xzf /tmp/kyverno.tar.gz kyverno",
                            ),
                            f"echo '{PYYAML_SHA256}  /tmp/{PYYAML_WHEEL}' | sha256sum -c -",
                            f"echo '{CRDS_CATALOG_SHA256}  /opt/crds-catalog.tar.gz' | sha256sum -c -",
                            f"pip install --no-cache-dir /tmp/{PYYAML_WHEEL}",
                            "flux version --client && helm version && kubeconform -v && kyverno version",
                        ]
                    ),
                ]
            )
            .with_env_variable("CRDS_CATALOG_TAR", "/opt/crds-catalog.tar.gz")
            .with_env_variable("HELM_CACHE_HOME", "/tmp/helm/cache")
            .with_env_variable("HELM_CONFIG_HOME", "/tmp/helm/config")
            .with_env_variable("HELM_DATA_HOME", "/tmp/helm/data")
            .with_env_variable("XDG_CACHE_HOME", "/tmp/cache")
            .with_env_variable("PYTHONPATH", "/opt/ci-scripts")
            .with_directory("/opt/ci-scripts", _scripts())
        )

    def _with_repo(self, source: dagger.Directory) -> dagger.Container:
        # Exclude the Dagger engine / venv if someone passes the whole checkout.
        repo = source.without_directory("ci/sdk").without_directory("ci/.venv")
        return (
            self.tools()
            .with_directory("/repo", repo)
            .with_workdir("/repo")
        )

    def _run(self, source: dagger.Directory, command: str) -> dagger.Directory:
        ctr = (
            self._with_repo(source)
            .with_exec(["mkdir", "-p", "/out"])
            .with_exec(["python3", "/opt/ci-scripts/validate.py", command, "/repo", "/out"])
        )
        return ctr.directory("/out")

    @function
    def render(self, source: dagger.Directory) -> dagger.Directory:
        """flux build each Flux Kustomization and helm template public HelmReleases."""
        return self._run(source, "render")

    @function
    def conform(self, source: dagger.Directory) -> dagger.Directory:
        """kubeconform against Kubernetes 1.37.2 plus datreeio/CRDs-catalog."""
        return self._run(source, "all")

    @function
    def policy(self, source: dagger.Directory) -> dagger.Directory:
        """Kyverno CLI audit of policies/ plus the gotchas scan."""
        return self._run(source, "all")

    @function
    async def report(self, source: dagger.Directory) -> dagger.File:
        """Markdown gotchas table and Mermaid graph. Always produced."""
        out = self._run(source, "all")
        return out.file("report.md")

    @function
    async def check(self, source: dagger.Directory) -> str:
        """Run the full pipeline. Prints the report. Fails only on invalid manifests."""
        out = self._run(source, "all")
        text = await out.file("report.md").contents()
        exit_code = (await out.file("exit_code").contents()).strip()
        if exit_code != "0":
            raise RuntimeError(text)
        return text
