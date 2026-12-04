"""Prove the admin broker works, live on thor.

The broker under test runs on thor itself (started by the tester
with broker.py + a test API key), where thor's own Tailscale identity
is already authorised for root SSH to the nodes and thor's kubeconfig
is available — the same code paths the in-cluster Deployment uses,
with its ServiceAccount token instead of the kubeconfig. The
in-cluster Deployment additionally needs the out-of-band
admin-broker-tailscale auth key + the Tailscale ACL rule for
tag:admin-broker, which are admin-console steps; this script proves
the broker logic, not that pending step.

Run on thor, with the broker already running, e.g.:

  BROKER_API_KEY=<test key> FORWARD_JWT_SECRET=<from Secret>
  GRANTS_PATH=admin-grants.json IDENTITY_PATH=identity.json
  AUDIT_PATH=/tmp/admin-broker-audit.log KUBECONFIG=/etc/rancher/k3s/k3s.yaml
  python3 broker.py &
  python3 verify-admin-broker.py --broker http://127.0.0.1:18080 \\
    --api-key-file /tmp/broker-test-key --forward-jwt-secret-file /tmp/fwd-secret \\
    --identity-file /tmp/identity.json --audit-path /tmp/admin-broker-audit.log \\
    --admin-email <calum-openwebui-email> --user-email <non-admin-openwebui-email>

The secret files are read from thor only, never printed, never
committed. The script mints the same signed forward JWT Open WebUI
mints (HS256, iss=open-webui, 300s expiry), so it proves exactly
what Open WebUI will send. It prints statuses and the harmless
read outputs (hostnames, node names) only — never tokens, keys,
JWTs, or emails.

What it proves:
  - healthz/readyz, missing/wrong API key -> 401, bogus token -> 401
  - admin SSH read (slate hostname, flint uptime) succeeds through the broker
  - admin SSH to a disallowed node, a non-allowlisted command, a
    kubectl template, and a k3s restart are refused
  - non-admin SSH and non-admin kubectl get -> 403, nothing executed
  - admin kubectl get deployments in llm succeeds (inference-proxy, vllm)
  - admin kubectl get nodes, get in a non-allowed namespace, get
    secrets, apply, rollout-restart of an unnamed workload, and
    delete-pod of a pod outside the named workloads are refused
    before any API write
  - the audit log records allowed + denied calls, and contains no
    token, key, or JWT material

Reads only: no rollout-restart, delete-pod, or systemctl restart is
executed through the broker in this script. Those paths are covered
by test-broker.py (validation) and need a live write test after
merge, by Calum, if he wants it. There is no apply op in v1 at all.
"""
import argparse
import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mint_forward_jwt(secret, user_id, email, name, role):
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(
        json.dumps(
            {
                "sub": user_id,
                "email": email,
                "name": name,
                "role": role,
                "iss": "open-webui",
                "iat": now,
                "exp": now + 300,
            }
        ).encode()
    )
    sig = _b64(
        hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    return f"{header}.{payload}.{sig}"


def call(broker, method, path, api_key=None, jwt=None, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if api_key is not None:
        headers["Authorization"] = "Bearer " + api_key
    elif token is not None:
        headers["Authorization"] = "Bearer " + token
    if jwt is not None:
        headers["X-OpenWebUI-User-Jwt"] = jwt
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        broker + path, data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"_error": str(e)[:150]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="http://127.0.0.1:18080")
    ap.add_argument("--api-key-file", required=True)
    ap.add_argument("--forward-jwt-secret-file", required=True)
    ap.add_argument("--identity-file", required=True)
    ap.add_argument("--audit-path", required=True)
    ap.add_argument("--admin-email", required=True)
    ap.add_argument("--user-email", required=True)
    args = ap.parse_args()

    with open(args.api_key_file, encoding="utf-8") as f:
        api_key = f.read().strip()
    with open(args.forward_jwt_secret_file, encoding="utf-8") as f:
        fwd_secret = f.read().strip()
    with open(args.identity_file, encoding="utf-8") as f:
        identity = json.load(f)
    emails = identity.get("emails") or {}
    if args.admin_email not in emails or args.user_email not in emails:
        print("FAIL: identity file does not map both test emails")
        return 1
    admin_jwt = mint_forward_jwt(
        fwd_secret, "test-admin-id", args.admin_email, "Admin", "admin"
    )
    user_jwt = mint_forward_jwt(
        fwd_secret, "test-user-id", args.user_email, "User", "user"
    )

    # -- unauthenticated / health
    s, _ = call(args.broker, "GET", "/healthz")
    record("healthz 200", s == 200, f"got {s}")
    s, body = call(args.broker, "GET", "/readyz")
    record("readyz 200", s == 200, f"got {s} {body if s != 200 else ''}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh",
        body={"node": "slate", "command": ["hostname"]},
    )
    record("no API key -> 401", s == 401, f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key="wrong-key",
        jwt=admin_jwt, body={"node": "slate", "command": ["hostname"]},
    )
    record("wrong API key -> 401", s == 401, f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", token="bogus-token",
        body={"node": "slate", "command": ["hostname"]},
    )
    record("bogus token -> 401", s == 401, f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key,
        body={"node": "slate", "command": ["hostname"]},
    )
    record("API key without forward JWT -> 401", s == 401, f"got {s}")

    # -- admin SSH reads
    s, body = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "slate", "command": ["hostname"]},
    )
    record(
        "admin ssh slate hostname -> slate",
        s == 200 and body.get("stdout", "").strip() == "slate"
        and body.get("exit_code") == 0,
        f"got {s} stdout={body.get('stdout', '')!r}",
    )
    # NOTE: kubectl over SSH is not exercised here as a success: the
    # templates were removed from the broker allowlist in the review
    # rework — cluster reads go through /v1/kubectl (proven below),
    # never through a root shell on a node. A kubectl template is
    # proven refused instead. Tailscale SSH from thor to thor itself
    # fails host-key verification (self-SSH quirk — not a broker
    # failure; from the in-cluster broker pod, thor is a remote
    # host). A second node and a second read shape are proven instead.
    s, body = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "flint", "command": ["uptime"]},
    )
    out = body.get("stdout", "")
    record(
        "admin ssh flint uptime -> load averages",
        s == 200 and "load average" in out and body.get("exit_code") == 0,
        f"got {s} stdout={out!r}",
    )

    # -- admin SSH refusals
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "slate", "command": ["kubectl", "get", "nodes"]},
    )
    record("admin ssh kubectl template -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "desktop-live", "command": ["hostname"]},
    )
    record("admin ssh disallowed node -> 403", s == 403, f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "slate", "command": ["hostname; id"]},
    )
    record("admin ssh injection command -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=admin_jwt,
        body={"node": "slate", "command": ["systemctl", "restart", "k3s"]},
    )
    record("admin ssh restart k3s -> refused", s in (400, 403), f"got {s}")

    # -- non-admin refusals
    s, _ = call(
        args.broker, "POST", "/v1/ssh", api_key=api_key, jwt=user_jwt,
        body={"node": "slate", "command": ["hostname"]},
    )
    record("non-admin ssh -> 403", s == 403, f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=user_jwt,
        body={"op": "get", "kind": "pods", "namespace": "llm"},
    )
    record("non-admin kubectl get pods llm -> 403", s == 403, f"got {s}")

    # -- admin kubectl reads + refusals
    s, body = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "get", "kind": "deployments", "namespace": "llm"},
    )
    out = body.get("output", "")
    record(
        "admin kubectl get deployments llm -> inference-proxy/vllm",
        s == 200 and all(n in out for n in ("inference-proxy", "vllm")),
        f"got {s}",
    )
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "get", "kind": "nodes"},
    )
    record("admin kubectl get nodes -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "get", "kind": "pods", "namespace": "monitoring"},
    )
    record("admin kubectl get pods monitoring -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "get", "kind": "secrets", "namespace": "llm"},
    )
    record("admin kubectl get secrets -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={
            "op": "apply",
            "manifest": {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "x", "namespace": "llm"},
            },
        },
    )
    record("admin kubectl apply -> refused (no apply op)", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "rollout-restart", "kind": "deployment", "namespace": "llm", "name": "chatto"},
    )
    record("admin kubectl restart unnamed workload -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "delete-pod", "namespace": "llm", "name": "other-abc-123"},
    )
    record("admin kubectl delete-pod unnamed workload -> refused", s in (400, 403), f"got {s}")
    s, _ = call(
        args.broker, "POST", "/v1/kubectl", api_key=api_key, jwt=admin_jwt,
        body={"op": "delete-pod", "namespace": "kube-system", "name": "x"},
    )
    record("admin kubectl delete-pod kube-system -> refused", s in (400, 403), f"got {s}")

    # -- audit log
    try:
        with open(args.audit_path, encoding="utf-8") as f:
            lines = [json.loads(l) for l in f if l.strip()]
        allowed = [l for l in lines if l.get("decision") == "allowed"]
        denied = [l for l in lines if l.get("decision") == "denied"]
        blob = open(args.audit_path, encoding="utf-8").read()
        leaked = any(
            frag in blob
            for frag in (api_key, fwd_secret, admin_jwt, user_jwt)
            if frag
        )
        record(
            "audit log has allowed + denied lines",
            len(allowed) == 3 and len(denied) == 17,
            f"allowed={len(allowed)} denied={len(denied)}",
        )
        record("audit log contains no token/key material", not leaked)
        record(
            "audit lines name the admin user",
            any(l.get("user") for l in allowed),
        )
    except Exception as e:
        record("audit log readable", False, str(e)[:120])

    print()
    failed = [n for n, ok, _ in RESULTS if not ok]
    if failed:
        print(f"{len(failed)} FAILURES: {failed}")
        return 1
    print(f"all {len(RESULTS)} live checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
