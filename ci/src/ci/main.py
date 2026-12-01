"""Flux validation pipeline as a Dagger module.

Same entrypoint locally and in GitHub Actions:

    dagger call -m ci check --source=.
    dagger call -m ci report --source=. export --path ci-report.md

Functions: render, conform, policy, report, check.
"""

import shlex

import dagger
from dagger import dag, function, object_type

from .pins import (
    CRDS_CATALOG_TARBALL_SHA256,
    CRDS_CATALOG_URL,
    FLUX_IMAGE,
    FLUX_SHA256,
    HELM_IMAGE,
    HELM_SHA256,
    KUBECONFORM_IMAGE,
    KUBECONFORM_SHA256,
    KYVERNO_IMAGE,
    KYVERNO_SHA256,
    PYTHON_IMAGE,
    PYYAML_WHEELS,
)


def _scripts() -> dagger.Directory:
    return dag.current_module().source().directory("scripts")


def _curl(url: str, dest: str) -> str:
    """One pinned download. curl retries the transient GitHub/PyPI failures
    that dag.http turns into status 618 with no retry."""
    return (
        "curl --retry 5 --retry-all-errors --retry-delay 2 -fsSL "
        f"-o {shlex.quote(dest)} {shlex.quote(url)}"
    )


def _verify_binaries_script() -> str:
    lines = ["set -euo pipefail", "arch=$(uname -m)", 'case "$arch" in']
    binaries = (
        ("flux", FLUX_SHA256),
        ("helm", HELM_SHA256),
        ("kubeconform", KUBECONFORM_SHA256),
        ("kyverno", KYVERNO_SHA256),
    )
    for arch in ("x86_64", "aarch64"):
        lines.append(f"  {arch})")
        for name, digests in binaries:
            lines.append(
                f"    echo {shlex.quote(digests[arch] + '  /usr/local/bin/' + name)} | sha256sum -c -"
            )
        lines.append("    ;;")
    lines += [
        '  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;',
        "esac",
        "flux version --client",
        "helm version",
        "kubeconform -v",
        "kyverno version",
    ]
    return "\n".join(lines)


def _fetch_extras_script() -> str:
    lines = ["set -euo pipefail", "arch=$(uname -m)", 'case "$arch" in']
    for arch, wheel in PYYAML_WHEELS.items():
        filename = wheel["filename"]
        dest = f"/tmp/{filename}"
        lines += [
            f"  {arch})",
            "    " + _curl(wheel["url"], dest),
            f"    echo {shlex.quote(wheel['sha256'] + '  ' + dest)} | sha256sum -c -",
            f"    pip install --no-cache-dir {shlex.quote(dest)}",
            f"    rm -f {shlex.quote(dest)}",
            "    ;;",
        ]
    lines += [
        '  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;',
        "esac",
        _curl(CRDS_CATALOG_URL, "/opt/crds-catalog.tar.gz"),
        (
            "echo "
            + shlex.quote(CRDS_CATALOG_TARBALL_SHA256 + "  /opt/crds-catalog.tar.gz")
            + " | sha256sum -c -"
        ),
    ]
    return "\n".join(lines)


@object_type
class Ci:
    def tools(self) -> dagger.Container:
        """Pinned Python image plus flux, helm, kubeconform, kyverno and PyYAML.

        CLIs are copied out of digest-pinned images (registry pulls are cached).
        PyYAML and the CRD catalog are curl'd with retries; that exec is cached too.
        """
        return (
            dag.container()
            .from_(PYTHON_IMAGE)
            .with_exec(
                [
                    "bash",
                    "-lc",
                    "apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar gzip && rm -rf /var/lib/apt/lists/*",
                ]
            )
            .with_file(
                "/usr/local/bin/flux",
                dag.container().from_(FLUX_IMAGE).file("/usr/local/bin/flux"),
                permissions=0o755,
            )
            .with_file(
                "/usr/local/bin/helm",
                dag.container().from_(HELM_IMAGE).file("/usr/bin/helm"),
                permissions=0o755,
            )
            .with_file(
                "/usr/local/bin/kubeconform",
                dag.container().from_(KUBECONFORM_IMAGE).file("/kubeconform"),
                permissions=0o755,
            )
            # ko names the CLI kubectl-kyverno. The pipeline calls `kyverno`.
            .with_file(
                "/usr/local/bin/kyverno",
                dag.container().from_(KYVERNO_IMAGE).file("/ko-app/kubectl-kyverno"),
                permissions=0o755,
            )
            .with_exec(["bash", "-lc", _verify_binaries_script()])
            .with_exec(["bash", "-lc", _fetch_extras_script()])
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
        return self.tools().with_directory("/repo", repo).with_workdir("/repo")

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
