"""Runtime constants for the validation script.

Tool image digests and sha256 checksums live in ci/src/ci/pins.py (the
Dagger module). This file is what validate.py imports inside the container.

Kubernetes version was read read-only from the live cluster
(/home/box/.kube/thor.yaml) on 1 Dec 2026 (Europe/London): v1.37.2+k3s1.
Update KUBERNETES_VERSION if the cluster is upgraded.
"""

KUBERNETES_VERSION = "1.37.2"

# datreeio/CRDs-catalog, main @ 2026-11-26. Must match ci/src/ci/pins.py.
CRDS_CATALOG_SHA = "b50f3fbc45169a14b6d2d3f767b32fd96ef4a3fa"

ACCEPTED_ANNOTATION = "lab.mulac/accepted"
THIS_REPO_SOURCE = ("GitRepository", "flux-system", "flux-system")
