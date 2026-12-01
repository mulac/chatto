"""Pinned tool images and checksums for the Flux validation pipeline.

Kubernetes version was read read-only from the live cluster
(/home/box/.kube/thor.yaml) on 1 Dec 2026 (Europe/London): v1.37.2+k3s1.
Update KUBERNETES_VERSION in scripts/constants.py if the cluster is upgraded.

flux, Helm, kubeconform and the Kyverno CLI are copied out of these
digest-pinned multi-arch images. Dagger caches the registry layers.
SHA256 values are of the binaries themselves (uname -m: x86_64, aarch64).

PyYAML and the CRD catalog have no suitable image. Those two are fetched
with curl --retry and cached as the download step.
"""

# python:3.13.5-slim-bookworm multi-arch index.
# linux/amd64 child: sha256:a7cb177dc60dfa77b223192cd0d9e6ce1aac7cf9a569023d68e7c91b6371a718
PYTHON_IMAGE = (
    "python:3.13.5-slim-bookworm"
    "@sha256:4c2cf9917bd1cbacc5e9b07320025bdb7cdf2df7b0ceaccb55e9dd7e30987419"
)

# ghcr.io/fluxcd/flux-cli:v2.10.1
FLUX_VERSION = "2.10.1"
FLUX_IMAGE = (
    "ghcr.io/fluxcd/flux-cli"
    "@sha256:0253c5c82a8d98858f33dfe722afdfde83aa17dce05571f5846c26ea40d71b50"
)
FLUX_SHA256 = {
    "x86_64": "af487c91c984476c840f4c3bd3209764105e9e78a2d39952b1505340783bcc1b",
    "aarch64": "b4f576416d37540355b14e61ba4abb2fd9ae9400d67f47a1e71182e763a77283",
}

# alpine/helm:3.22.1
HELM_VERSION = "3.22.1"
HELM_IMAGE = (
    "alpine/helm"
    "@sha256:8191701ad1f82ee3695c87211fcbfe6d7b1bb7df92ac1c8de9ccdb0995a6a2c1"
)
HELM_SHA256 = {
    "x86_64": "46aeab5e043f62d01f7c168823b392cabc1cea3807b67906296290483791be43",
    "aarch64": "2bd1b649ef89175bc0ae1e0fa7de7e0583a5b0401de9896b644b8acbcae1ba64",
}

# ghcr.io/yannh/kubeconform:v0.8.0
KUBECONFORM_VERSION = "0.8.0"
KUBECONFORM_IMAGE = (
    "ghcr.io/yannh/kubeconform"
    "@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e"
)
KUBECONFORM_SHA256 = {
    "x86_64": "457722b36e98d7bdbc91525e594951ef5d7ea3a29da2d13b9b28a2fb8a5097b7",
    "aarch64": "7e77b104b3ae696389f91971c60fd58c72f1f3dc218f139df67a1b070959c012",
}

# ghcr.io/kyverno/kyverno-cli:v1.20.0 (binary is /ko-app/kubectl-kyverno)
KYVERNO_VERSION = "1.20.0"
KYVERNO_IMAGE = (
    "ghcr.io/kyverno/kyverno-cli"
    "@sha256:bd2b8b7c9d550ecf04e0bacaf351adce2f82ce67fd3f291075edcee7f8ab4ab4"
)
KYVERNO_SHA256 = {
    "x86_64": "26054ccd42f4f1ed0b0cc3187c0907148884f2f30b93e69849a782e6714ef488",
    "aarch64": "7bfe2408cec76aa8f8cb1bfaff5027d992f7f3ca734b8ded341713c34a25752f",
}

PYYAML_VERSION = "6.0.3"
PYYAML_WHEELS = {
    "x86_64": {
        "filename": (
            "pyyaml-6.0.3-cp313-cp313-manylinux2014_x86_64."
            "manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"
        ),
        "url": (
            "https://files.pythonhosted.org/packages/74/27/"
            "e5b8f34d02d9995b80abcef563ea1f8b56d20134d8f4e5e81733b1feceb2/"
            "pyyaml-6.0.3-cp313-cp313-manylinux2014_x86_64."
            "manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"
        ),
        "sha256": "0f29edc409a6392443abf94b9cf89ce99889a1dd5376d94316ae5145dfedd5d6",
    },
    "aarch64": {
        "filename": (
            "pyyaml-6.0.3-cp313-cp313-manylinux2014_aarch64."
            "manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl"
        ),
        "url": (
            "https://files.pythonhosted.org/packages/50/31/"
            "b20f376d3f810b9b2371e72ef5adb33879b25edb7a6d072cb7ca0c486398/"
            "pyyaml-6.0.3-cp313-cp313-manylinux2014_aarch64."
            "manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl"
        ),
        "sha256": "ee2922902c45ae8ccada2c5b501ab86c36525b883eff4255313a253a3160861c",
    },
}

# datreeio/CRDs-catalog, main @ 2026-11-26. Too large to vendor (about 21 MB,
# 5000 files); pinned here and cached by the download step.
CRDS_CATALOG_SHA = "b50f3fbc45169a14b6d2d3f767b32fd96ef4a3fa"
CRDS_CATALOG_URL = (
    f"https://github.com/datreeio/CRDs-catalog/archive/{CRDS_CATALOG_SHA}.tar.gz"
)
CRDS_CATALOG_TARBALL_SHA256 = (
    "952c70d0719a05a5ae8f73bc63026fd176e0cf5ff7ee7ad700f27e5437ddbb64"
)
