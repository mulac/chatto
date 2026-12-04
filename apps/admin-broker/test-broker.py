"""Offline unit tests for broker.py (step 5, admin broker).

Runs anywhere with python3, no network, no cluster, no secrets.
Exercises only the pure validation/grant functions: the grant check,
the SSH allowlist, the kubectl op validation and the manifest
host-escape checks. Live behaviour is proven by
verify-admin-broker.py on thor.

  python3 test-broker.py
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "broker", os.path.join(HERE, "broker.py")
)
broker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(broker)

FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS: {name}")
    else:
        print(f"FAIL: {name} {detail}")
        FAILURES.append(name)


def denied(fn, *args):
    try:
        fn(*args)
    except broker.Denied:
        return True
    return False


# ---------------------------------------------------------------- grants

grants = {
    "users": {
        "wallbridge.calum@gmail.com": {"tools": ["*"]},
        "ejames": {"tools": ["chat", "cluster-read", "gitops-write"]},
    },
    "defaults": {"tools": []},
}
check(
    "grants: admin has ssh and cluster-write",
    broker.granted(
        broker.effective_tools(grants, "wallbridge.calum@gmail.com"), "ssh"
    )
    and broker.granted(
        broker.effective_tools(grants, "wallbridge.calum@gmail.com"),
        "cluster-write",
    ),
)
check(
    "grants: evan has neither ssh nor cluster-write",
    not broker.granted(broker.effective_tools(grants, "ejames"), "ssh")
    and not broker.granted(
        broker.effective_tools(grants, "ejames"), "cluster-write"
    ),
)
check(
    "grants: unknown user gets defaults (no tools)",
    broker.effective_tools(grants, "someone-else") == [],
)
check(
    "grants: empty username gets defaults",
    broker.effective_tools(grants, "") == [],
)

# ---------------------------------------------------------------- SSH allowlist

for node, cmd in [
    ("slate", ["hostname"]),
    ("flint", ["uptime"]),
    ("thor", ["uname", "-a"]),
    ("slate", ["nvidia-smi"]),
    ("thor", ["kubectl", "get", "nodes"]),
    ("slate", ["kubectl", "get", "pods", "-A"]),
    ("slate", ["systemctl", "status", "k3s-agent"]),
    ("flint", ["systemctl", "is-active", "lab-flint-fans"]),
    ("slate", ["systemctl", "restart", "k3s-agent"]),
    ("flint", ["systemctl", "restart", "lab-flint-fans"]),
]:
    argv, _ = broker.validate_ssh(node, cmd)
    check(f"ssh allow: {node} {' '.join(cmd)}", argv == cmd)

for node, cmd, why in [
    ("desktop-live", ["hostname"], "node not on allowlist"),
    ("pixel-9a", ["hostname"], "non-lab node"),
    ("slate", ["hostname; id"], "shell metachar in argv"),
    ("slate", ["hostname", "&&", "id"], "extra argv"),
    ("slate", ["rm", "-rf", "/"], "destructive command"),
    ("slate", ["systemctl", "restart", "k3s"], "control-plane restart refused"),
    ("slate", ["systemctl", "restart", "ssh"], "unit not on allowlist"),
    ("slate", ["systemctl", "status", "k3s; id"], "unit injection"),
    ("slate", ["kubectl", "get", "secrets"], "secret read refused"),
    ("slate", ["kubectl", "delete", "pod", "x"], "kubectl delete refused"),
    ("slate", ["bash", "-c", "id"], "shell refused"),
    ("slate", [], "empty command"),
    ("slate", "hostname", "command must be a list"),
    ("slate", ["hostname\nid"], "newline in argv"),
]:
    check(f"ssh deny: {why}", denied(broker.validate_ssh, node, cmd))

argv, is_write = broker.validate_ssh("slate", ["systemctl", "restart", "k3s-agent"])
check("ssh: restart is classified as a write", is_write is True)
argv, is_write = broker.validate_ssh("slate", ["hostname"])
check("ssh: hostname is classified as a read", is_write is False)

# ---------------------------------------------------------------- kubectl ops

check(
    "kubectl: get nodes validates",
    broker.validate_kubectl_op({"op": "get", "kind": "nodes"})["op"] == "get",
)
check(
    "kubectl: get pods in a namespace validates",
    broker.validate_kubectl_op(
        {"op": "get", "kind": "pods", "namespace": "family-agent"}
    )["namespace"]
    == "family-agent",
)
check(
    "kubectl: get pods all namespaces validates",
    broker.validate_kubectl_op(
        {"op": "get", "kind": "pods", "namespace": "all"}
    )["namespace"]
    == "all",
)
for body, why in [
    ({"op": "get", "kind": "secrets"}, "secrets never readable"),
    ({"op": "get", "kind": "configmaps"}, "configmaps never readable"),
    ({"op": "get", "kind": "serviceaccounts"}, "serviceaccounts never readable"),
    ({"op": "get", "kind": "roles"}, "RBAC kinds never readable"),
    ({"op": "get", "kind": "deployments", "namespace": "all"}, "'all' is pods-only"),
    ({"op": "get", "kind": "nodes", "namespace": "default"}, "namespace on a cluster kind"),
    ({"op": "get", "kind": "pods", "name": "BAD NAME"}, "bad pod name"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "kube-system", "name": "x"}, "protected namespace"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "flux-system", "name": "x"}, "flux-system protected"),
    ({"op": "rollout-restart", "kind": "service", "namespace": "llm", "name": "x"}, "services are not restartable"),
    ({"op": "delete-pod", "namespace": "kube-system", "name": "x"}, "no pod deletes in kube-system"),
    ({"op": "delete-pod", "namespace": "flux-system", "name": "x"}, "no pod deletes in flux-system"),
    ({"op": "exec", "namespace": "llm", "name": "x"}, "no exec op exists"),
    ({"op": "port-forward"}, "no port-forward op exists"),
    ({"op": "delete", "kind": "deployment"}, "no generic delete op exists"),
    ({}, "missing op"),
    ({"op": "get"}, "missing kind"),
]:
    check(f"kubectl deny: {why}", denied(broker.validate_kubectl_op, body))

check(
    "kubectl: rollout-restart deployment validates",
    broker.validate_kubectl_op(
        {"op": "rollout-restart", "kind": "deployment", "namespace": "llm", "name": "chatto"}
    )["op"]
    == "rollout-restart",
)
check(
    "kubectl: delete-pod in a normal namespace validates",
    broker.validate_kubectl_op(
        {"op": "delete-pod", "namespace": "llm", "name": "x"}
    )["op"]
    == "delete-pod",
)

# ---------------------------------------------------------------- apply manifests

good_deploy = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "demo", "namespace": "llm"},
    "spec": {
        "template": {
            "spec": {
                "containers": [{"name": "app", "image": "nginx:1.27"}]
            }
        }
    },
}
check(
    "apply: plain Deployment validates",
    broker.validate_apply_manifest(good_deploy)[1:] == ("llm", "demo"),
)
for manifest, why in [
    (
        {"apiVersion": "v1", "kind": "Secret",
         "metadata": {"name": "s", "namespace": "llm"}},
        "Secrets are never applyable",
    ),
    (
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
         "metadata": {"name": "r"}},
        "RBAC is never applyable",
    ),
    (
        {"apiVersion": "v1", "kind": "ServiceAccount",
         "metadata": {"name": "s", "namespace": "llm"}},
        "ServiceAccounts are never applyable",
    ),
    (
        {"apiVersion": "v1", "kind": "Namespace",
         "metadata": {"name": "x"}},
        "Namespaces are never applyable",
    ),
    (
        {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
         "metadata": {"name": "p", "namespace": "llm"}},
        "PVCs are never applyable",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "kube-system"},
         "spec": {"template": {"spec": {"containers": [{"name": "a", "image": "x"}]}}}},
        "no applies in kube-system",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "llm"},
         "spec": {"template": {"spec": {"containers": [
             {"name": "a", "image": "x", "securityContext": {"privileged": True}}]}}}},
        "privileged container refused",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "llm"},
         "spec": {"template": {"spec": {
             "hostNetwork": True,
             "containers": [{"name": "a", "image": "x"}]}}}},
        "hostNetwork refused",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "llm"},
         "spec": {"template": {"spec": {
             "volumes": [{"name": "v", "hostPath": {"path": "/"}}],
             "containers": [{"name": "a", "image": "x"}]}}}},
        "hostPath volume refused",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "llm"},
         "spec": {"template": {"spec": {"containers": [
             {"name": "a", "image": "x", "ports": [{"hostPort": 80}]}]}}}},
        "hostPort refused",
    ),
    (
        {"apiVersion": "apps/v1", "kind": "Deployment",
         "metadata": {"name": "d", "namespace": "llm"},
         "spec": {"template": {"spec": {"containers": [{"name": "a"}]}}}},
        "container without an image refused",
    ),
    (
        {"apiVersion": "v1", "kind": "ConfigMap",
         "metadata": {"name": "c"}},
        "ConfigMap without a namespace refused",
    ),
]:
    check(f"apply deny: {why}", denied(broker.validate_apply_manifest, manifest))

check(
    "apply: ConfigMap validates",
    broker.validate_apply_manifest(
        {"apiVersion": "v1", "kind": "ConfigMap",
         "metadata": {"name": "c", "namespace": "llm"},
         "data": {"k": "v"}}
    )[1:]
    == ("llm", "c"),
)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("all unit tests passed")
