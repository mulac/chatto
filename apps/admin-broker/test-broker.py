"""Offline unit tests for broker.py (step 5, admin broker).

Runs anywhere with python3, no network, no cluster, no secrets.
Exercises only the pure validation/grant functions: the grant check,
the SSH allowlist, and the kubectl op validation (named workloads
in the allowed namespaces only; there is no apply op in v1). Live behaviour is proven by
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
    ("slate", ["systemctl", "status", "k3s"], "control-plane status refused"),
    ("thor", ["kubectl", "get", "nodes"], "no kubectl over SSH: cluster reads go through /v1/kubectl"),
    ("slate", ["kubectl", "get", "pods", "-A"], "no kubectl over SSH: root shell must not bypass RBAC"),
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
    "kubectl: get pods in an allowed namespace validates",
    broker.validate_kubectl_op(
        {"op": "get", "kind": "pods", "namespace": "family-agent"}
    )["namespace"]
    == "family-agent",
)
check(
    "kubectl: get deployments in llm validates",
    broker.validate_kubectl_op(
        {"op": "get", "kind": "deployments", "namespace": "llm"}
    )["op"]
    == "get",
)
for body, why in [
    ({"op": "get", "kind": "nodes"}, "no cluster-scoped reads: nodes"),
    ({"op": "get", "kind": "namespaces"}, "no cluster-scoped reads: namespaces"),
    ({"op": "get", "kind": "pods", "namespace": "all"}, "no all-namespaces reads"),
    ({"op": "get", "kind": "pods", "namespace": "default"}, "default is not broker-accessible"),
    ({"op": "get", "kind": "pods", "namespace": "monitoring"}, "monitoring is not broker-accessible"),
    ({"op": "get", "kind": "pods", "namespace": "kube-system"}, "kube-system is not broker-accessible"),
    ({"op": "get", "kind": "secrets", "namespace": "llm"}, "secrets never readable"),
    ({"op": "get", "kind": "configmaps", "namespace": "llm"}, "configmaps never readable"),
    ({"op": "get", "kind": "serviceaccounts", "namespace": "llm"}, "serviceaccounts never readable"),
    ({"op": "get", "kind": "roles", "namespace": "llm"}, "RBAC kinds never readable"),
    ({"op": "get", "kind": "pods", "namespace": "llm", "name": "BAD NAME"}, "bad pod name"),
    ({"op": "get", "kind": "pods"}, "namespace is required"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "kube-system", "name": "x"}, "kube-system not broker-accessible"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "flux-system", "name": "x"}, "flux-system not broker-accessible"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "llm", "name": "chatto"}, "unnamed workload refused"),
    ({"op": "rollout-restart", "kind": "deployment", "namespace": "monitoring", "name": "x"}, "monitoring not broker-accessible"),
    ({"op": "rollout-restart", "kind": "service", "namespace": "llm", "name": "x"}, "services are not restartable"),
    ({"op": "delete-pod", "namespace": "kube-system", "name": "x"}, "no pod deletes in kube-system"),
    ({"op": "delete-pod", "namespace": "flux-system", "name": "x"}, "no pod deletes in flux-system"),
    ({"op": "delete-pod", "namespace": "llm", "name": "other-abc-123"}, "pod of an unnamed workload refused"),
    ({"op": "delete-pod", "namespace": "monitoring", "name": "x"}, "monitoring not broker-accessible"),
    ({"op": "apply", "manifest": {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "llm"}}}, "no apply op exists: workloads change via GitOps"),
    ({"op": "exec", "namespace": "llm", "name": "x"}, "no exec op exists"),
    ({"op": "port-forward"}, "no port-forward op exists"),
    ({"op": "delete", "kind": "deployment"}, "no generic delete op exists"),
    ({}, "missing op"),
    ({"op": "get"}, "missing kind"),
]:
    check(f"kubectl deny: {why}", denied(broker.validate_kubectl_op, body))

for ns, name in [
    ("llm", "inference-proxy"),
    ("llm", "vllm"),
    ("family-agent", "family-agent"),
]:
    check(
        f"kubectl: rollout-restart {ns}/{name} validates",
        broker.validate_kubectl_op(
            {"op": "rollout-restart", "kind": "deployment", "namespace": ns, "name": name}
        )["op"]
        == "rollout-restart",
    )
for ns, pod in [
    ("llm", "inference-proxy-7d9f4b6c5-abc12"),
    ("llm", "vllm-0"),
    ("family-agent", "family-agent-6f8c9d7b4-x9y8z"),
]:
    check(
        f"kubectl: delete-pod {ns}/{pod} validates",
        broker.validate_kubectl_op(
            {"op": "delete-pod", "namespace": ns, "name": pod}
        )["op"]
        == "delete-pod",
    )

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("all unit tests passed")
