"""Pinned tool versions and checksums for the Flux validation pipeline.

Kubernetes version was read read-only from the live cluster
(/home/box/.kube/thor.yaml) on 1 Dec 2026 (Europe/London): v1.37.2+k3s1.
Update KUBERNETES_VERSION if the cluster is upgraded.
"""

KUBERNETES_VERSION = "1.37.2"

FLUX_VERSION = "2.10.1"
FLUX_TARBALL = f"flux_{FLUX_VERSION}_linux_amd64.tar.gz"
FLUX_URL = f"https://github.com/fluxcd/flux2/releases/download/v{FLUX_VERSION}/{FLUX_TARBALL}"
FLUX_SHA256 = "967365ff84aabc97871827ff33713ef0c09f62dd83c18759e3a5e39adcea9285"

HELM_VERSION = "3.22.1"
HELM_TARBALL = f"helm-v{HELM_VERSION}-linux-amd64.tar.gz"
HELM_URL = f"https://get.helm.sh/{HELM_TARBALL}"
HELM_SHA256 = "896cf63684a42a723d61c980369d6e588330927deb13676ca0d85006dd6da0ea"

KUBECONFORM_VERSION = "0.8.0"
KUBECONFORM_TARBALL = "kubeconform-linux-amd64.tar.gz"
KUBECONFORM_URL = (
    f"https://github.com/yannh/kubeconform/releases/download/v{KUBECONFORM_VERSION}/"
    f"{KUBECONFORM_TARBALL}"
)
KUBECONFORM_SHA256 = "9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883"

KYVERNO_VERSION = "1.20.0"
KYVERNO_TARBALL = f"kyverno-cli_v{KYVERNO_VERSION}_linux_x86_64.tar.gz"
KYVERNO_URL = (
    f"https://github.com/kyverno/kyverno/releases/download/v{KYVERNO_VERSION}/"
    f"{KYVERNO_TARBALL}"
)
KYVERNO_SHA256 = "06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2"

# python:3.13.5-slim-bookworm, linux/amd64 (Docker Hub, Dec 2026)
PYTHON_IMAGE = (
    "python:3.13.5-slim-bookworm@"
    "sha256:a7cb177dc60dfa77b223192cd0d9e6ce1aac7cf9a569023d68e7c91b6371a718"
)

PYYAML_VERSION = "6.0.3"
PYYAML_WHEEL = (
    "pyyaml-6.0.3-cp313-cp313-manylinux2014_x86_64."
    "manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"
)
PYYAML_URL = (
    "https://files.pythonhosted.org/packages/74/27/"
    "e5b8f34d02d9995b80abcef563ea1f8b56d20134d8f4e5e81733b1feceb2/"
    + PYYAML_WHEEL
)
PYYAML_SHA256 = "0f29edc409a6392443abf94b9cf89ce99889a1dd5376d94316ae5145dfedd5d6"

# datreeio/CRDs-catalog, main @ 2026-11-26
CRDS_CATALOG_SHA = "b50f3fbc45169a14b6d2d3f767b32fd96ef4a3fa"
CRDS_CATALOG_URL = (
    f"https://github.com/datreeio/CRDs-catalog/archive/{CRDS_CATALOG_SHA}.tar.gz"
)
CRDS_CATALOG_TARBALL_SHA256 = (
    "952c70d0719a05a5ae8f73bc63026fd176e0cf5ff7ee7ad700f27e5437ddbb64"
)

ACCEPTED_ANNOTATION = "lab.mulac/accepted"
THIS_REPO_SOURCE = ("GitRepository", "flux-system", "flux-system")

CRDS_CATALOG_SHA256 = CRDS_CATALOG_TARBALL_SHA256
