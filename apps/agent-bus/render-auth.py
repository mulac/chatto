#!/usr/bin/env python3
"""Render the agent-bus NATS HelmRelease (users + subject permissions).

Design doc v2 section 6.5. Inputs, both in Git, both public:
  ../agents/agents-registry.json   which agents exist and their tools
  nkeys.json                       public nkey per NATS user (no seeds)
Outputs: helmrelease.yaml and bus-config.json (streams, KV buckets
and durable consumers, applied by bus-init.py) (committed; test-agent-bus.py checks it is
current, so a registry change and its permissions land in one PR).

A user is rendered only when nkeys.json has a public nkey for it. The
private half is an Ed25519 key in an out-of-band Secret
`agent-bus-nkey-<user>` (key `private.pem`) that Calum creates; see
README.md. A deny-all sentinel user (a public key derived from a fixed
string, whose private key nobody knows) is always present: NATS allows
anonymous connections when an account has no users, and the bus must
never do that.

Usage:
  python3 render-auth.py                 # rewrite helmrelease.yaml
  python3 render-auth.py --check         # exit 1 if it is out of date
  python3 render-auth.py nkey-from-pem   # PUBLIC key PEM on stdin -> nkey
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "agents"))
import nkeys  # noqa: E402

REGISTRY = os.path.join(HERE, "..", "agents", "agents-registry.json")
NKEYS = os.path.join(HERE, "nkeys.json")
OUT = os.path.join(HERE, "helmrelease.yaml")
BUS_CONFIG = os.path.join(HERE, "bus-config.json")

# sha256("agent-bus deny-all sentinel 1"): a valid, non-small-order
# Ed25519 point with no known private key. See module docstring.
SENTINEL = "UBH7AYPV7FDF5JFGR332SW2WX75ND45OXWTWMTUDDXERLTV6PWBOD3JS"

# Registry tools served by a separate tool service over NATS
# (tool.<name>.req). Everything else (echo, memory.*) runs in the agent.
# exec.sandboxed is NOT here: sandbox code runs through job.<agent>.req and
# the job-runner service (M5), not a tool.<name>.req call.
JTI_SUBJECT = "$KV.idtoken-jti.*"

TOOL_SERVICES = {"k8s.read": "k8s-read", "git.write": "git-write"}


def agent_permissions(agent_id, tools):
    durable = f"agent-{agent_id}"
    pub = [f"agent.{agent_id}.out", f"audit.agent.{agent_id}",
           f"$JS.API.CONSUMER.MSG.NEXT.AGENT_INBOX.{durable}",
           f"$JS.API.CONSUMER.INFO.AGENT_INBOX.{durable}",
           f"$JS.ACK.AGENT_INBOX.{durable}.>",
           # M5 trust: record a used confirmation jti (create-only; the
           # bucket denies deletes and the agent has no other KV access).
           JTI_SUBJECT]
    pub += [f"tool.{TOOL_SERVICES[t]}.req" for t in sorted(tools)
            if t in TOOL_SERVICES]
    if "exec.sandboxed" in tools:
        # M5: ask the job-runner for sandboxed code execution and pull the
        # signed results from this agent's own consumer. Publish `.req`
        # only: an agent can never publish a `.result` (even its own).
        res = f"jobres-{agent_id}"
        pub += [f"job.{agent_id}.req",
                f"$JS.API.CONSUMER.MSG.NEXT.JOBS_RESULT.{res}",
                f"$JS.API.CONSUMER.INFO.JOBS_RESULT.{res}",
                f"$JS.ACK.JOBS_RESULT.{res}.>"]
    return {"publish": {"allow": pub},
            "subscribe": {"allow": [f"_INBOX.{durable}.>"]}}


def static_roles():
    return {
        # The only principal that may put work in front of an agent.
        "gateway": {
            "publish": {"allow": [
                "in.>", "agent.*.inbox", "audit.gateway",
                "$JS.API.CONSUMER.MSG.NEXT.AGENT_OUT.gateway",
                "$JS.API.CONSUMER.INFO.AGENT_OUT.gateway",
                "$JS.ACK.AGENT_OUT.gateway.>"]},
            "subscribe": {"allow": ["agent.*.out", "_INBOX.gateway.>"]},
        },
        # Copies dead-lettered messages (MAX_DELIVERIES advisories) to dlq.<stream>.
        "dlq-forwarder": {
            "publish": {"allow": [
                "$JS.API.CONSUMER.MSG.NEXT.ADVISORIES.dlq-forwarder",
                "$JS.API.CONSUMER.INFO.ADVISORIES.dlq-forwarder",
                "$JS.ACK.ADVISORIES.dlq-forwarder.>",
                "$JS.API.STREAM.MSG.GET.INBOUND",
                "$JS.API.STREAM.MSG.GET.AGENT_INBOX",
                "$JS.API.STREAM.MSG.GET.AGENT_OUT",
                "$JS.API.STREAM.MSG.GET.JOBS_REQ",
                "$JS.API.STREAM.MSG.GET.JOBS_RESULT",
                "$JS.API.STREAM.MSG.GET.SCHED",
                "dlq.>", "audit.dlq-forwarder"]},
            "subscribe": {"allow": ["_INBOX.dlq-forwarder.>"]},
        },
        # Nightly configuration/state record (bus-backup.py): list streams
        # and consumers and read their info. No message read, no snapshot,
        # no publish: the record never holds message payloads.
        "backup": {
            "publish": {"allow": ["$JS.API.STREAM.NAMES",
                                  "$JS.API.STREAM.INFO.*",
                                  "$JS.API.CONSUMER.NAMES.*",
                                  "$JS.API.CONSUMER.INFO.*.*"]},
            "subscribe": {"allow": ["_INBOX.backup.>"]},
        },
        # Sandbox job runner (M5): takes `job.<agent>.req` off its own
        # consumer, runs the Job in agent-sandbox, publishes the signed
        # `job.<agent>.result`. It cannot publish to any inbox, in.>, or
        # another stream.
        "job-runner": {
            "publish": {"allow": [
                "job.*.result", "audit.job-runner", JTI_SUBJECT,
                "$JS.API.CONSUMER.MSG.NEXT.JOBS_REQ.job-runner",
                "$JS.API.CONSUMER.INFO.JOBS_REQ.job-runner",
                "$JS.ACK.JOBS_REQ.job-runner.>"]},
            "subscribe": {"allow": ["_INBOX.job-runner.>"]},
        },
        "scheduler": {
            "publish": {"allow": ["sched.>", "audit.scheduler"]},
            "subscribe": {"allow": ["_INBOX.scheduler.>"]},
        },
        "audit-archiver": {
            "publish": {"allow": ["$JS.API.CONSUMER.MSG.NEXT.AUDIT.archiver",
                                  "$JS.ACK.AUDIT.archiver.>"]},
            "subscribe": {"allow": ["audit.>", "_INBOX.audit-archiver.>"]},
        },
        # Stream / KV management and replay; Calum's tooling and the
        # bus-init CronJob only.
        "admin": {
            "publish": {"allow": [">"]},
            "subscribe": {"allow": [">"]},
        },
    }


def roles(registry):
    out = static_roles()
    agents = {registry["supervisor"]["name"]: registry["supervisor"]["tools"]}
    for name, entry in sorted(registry.get("task_agents", {}).items()):
        agents[name] = entry.get("tools", [])
    for name, tools in agents.items():
        out[f"agent-{name}"] = agent_permissions(name, tools)
    return out


def users(registry, public):
    rendered = [{"nkey": SENTINEL,
                 "permissions": {"publish": {"deny": [">"]},
                                 "subscribe": {"deny": [">"]}}}]
    for user, perms in sorted(roles(registry).items()):
        key = public.get(user)
        if not key:
            continue  # no public nkey yet: user does not exist (fail closed)
        nkeys.decode_user_public(key)  # validates format + checksum
        rendered.append({"nkey": key, "permissions": perms})
    unknown = sorted(set(public) - set(roles(registry)))
    if unknown:
        raise SystemExit(f"nkeys.json names users with no role: {unknown}")
    return rendered


DAY_NS = 86_400 * 10**9
MIB = 1 << 20
BACKOFF_NS = [5 * 10**9, 30 * 10**9, 120 * 10**9, 600 * 10**9]


def _stream(name, subjects, days, mib, retention="limits"):
    return {"name": name, "subjects": subjects, "retention": retention,
            "storage": "file", "num_replicas": 1, "discard": "old",
            "max_age": days * DAY_NS, "max_bytes": mib * MIB,
            "max_msg_size": 262144, "duplicate_window": 120 * 10**9}


def _kv(bucket, history, ttl_s=0):
    return {"name": f"KV_{bucket}", "subjects": [f"$KV.{bucket}.>"],
            "retention": "limits", "storage": "file", "num_replicas": 1,
            "discard": "new", "max_msgs_per_subject": history,
            "max_age": ttl_s * 10**9, "max_bytes": 64 * MIB,
            "allow_rollup_hdrs": True, "deny_delete": True,
            "allow_direct": True, "max_msg_size": 65536}


def _consumer(stream, durable, filter_subject):
    return {"stream": stream, "config": {
        "durable_name": durable, "filter_subject": filter_subject,
        "deliver_policy": "all", "ack_policy": "explicit",
        "ack_wait": BACKOFF_NS[0], "max_deliver": 5, "backoff": BACKOFF_NS,
        "max_ack_pending": 100}}


def _tools_of(registry, agent):
    if agent == registry["supervisor"]["name"]:
        return registry["supervisor"].get("tools", [])
    return registry.get("task_agents", {}).get(agent, {}).get("tools", [])


def bus_config(registry):
    """Design doc v2 section 6.3. bus-init.py creates what is missing and
    never deletes or rewrites what exists (same rule as apps/nats)."""
    streams = [
        _stream("INBOUND", ["in.>"], 7, 512),
        _stream("AGENT_INBOX", ["agent.*.inbox"], 7, 256, "workqueue"),
        _stream("AGENT_OUT", ["agent.*.out"], 7, 512),
        _stream("JOBS_REQ", ["job.*.req"], 3, 128, "workqueue"),
        _stream("JOBS_RESULT", ["job.*.result"], 3, 256),
        _stream("SCHED", ["sched.>"], 1, 64),
        _stream("AUDIT", ["audit.>"], 90, 2048),
        _stream("DLQ", ["dlq.>"], 30, 256),
        # MAX_DELIVERIES advisories, captured so the dlq-forwarder cannot
        # miss one while it is down (Core NATS advisories are not stored).
        _stream("ADVISORIES", ["$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>"], 7, 16),
        _kv("agent-state", 5),
        _kv("routing", 1),
        _kv("idtoken-jti", 1, ttl_s=600),
    ]
    agents = [registry["supervisor"]["name"]] + sorted(
        registry.get("task_agents", {}))
    consumers = [_consumer("AGENT_INBOX", f"agent-{a}", f"agent.{a}.inbox")
                 for a in agents]
    forwarder = _consumer("ADVISORIES", "dlq-forwarder",
                          "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>")
    forwarder["config"].update(max_deliver=-1, ack_wait=30 * 10**9)
    forwarder["config"].pop("backoff")  # never dead-letter the forwarder itself
    consumers += [forwarder]
    # M5: the job-runner's work queue consumer. ack_wait is long and the
    # runner sends in-progress acks while a Job runs.
    runner = _consumer("JOBS_REQ", "job-runner", "job.*.req")
    runner["config"].update(max_deliver=3, ack_wait=120 * 10**9)
    runner["config"].pop("backoff")
    consumers += [runner]
    # One results consumer per agent allowed to run sandbox code.
    sandboxed = [a for a in agents if "exec.sandboxed" in _tools_of(registry, a)]
    for a in sandboxed:
        res = _consumer("JOBS_RESULT", f"jobres-{a}", f"job.{a}.result")
        res["config"].update(ack_wait=60 * 10**9)
        res["config"].pop("backoff")
        consumers += [res]
    consumers += [_consumer("AGENT_OUT", "gateway", "agent.*.out"),
                  _consumer("AUDIT", "archiver", "audit.>")]
    return {"version": 1, "streams": streams, "consumers": consumers}


HEADER = """\
# GENERATED by render-auth.py from agents-registry.json + nkeys.json.
# Do not edit by hand: change the inputs and re-run
#   python3 apps/agent-bus/render-auth.py
# Design doc v2 section 6 (dedicated agent-bus NATS, nkey users,
# server-enforced subject permissions). No secrets: nkeys here are
# public keys; private keys are out-of-band Secrets (README.md).
"""


def render(registry, public):
    values = {
        "config": {
            # Encryption at rest (chat text on the bus, Calum 6 Dec 2026):
            # ChaCha20-Poly1305 with the key from Secret agent-bus-js-key
            # (generated in-cluster, never in Git). nats-server encrypts
            # existing plaintext streams in place on first start with a key.
            # Losing the Secret makes the stored streams unreadable.
            "jetstream": {"enabled": True, "fileStore": {"pvc": {
                "size": "5Gi", "storageClassName": "local-path"}},
                "merge": {"cipher": "chachapoly", "key": "<< $JS_KEY >>"}},
            "merge": {
                "max_payload": 262144,
                "accounts": {"AGENTS": {"jetstream": "enabled",
                                        "users": users(registry, public)}},
            },
        },
        "natsBox": {"enabled": False},
        "container": {
            "env": {"JS_KEY": {"valueFrom": {"secretKeyRef": {
                "name": "agent-bus-js-key", "key": "key"}}}},
            "merge": {
                "resources": {"requests": {"cpu": "50m", "memory": "128Mi"},
                              "limits": {"cpu": "500m", "memory": "512Mi"}},
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "runAsNonRoot": True,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"}},
            },
        },
        "reloader": {
            "merge": {
                "resources": {"requests": {"cpu": "10m", "memory": "32Mi"},
                              "limits": {"cpu": "100m", "memory": "64Mi"}},
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "runAsNonRoot": True,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"}},
            },
        },
        "statefulSet": {"merge": {"metadata": {"annotations": {
            "lab.mulac/accepted": "pinned to flint/slate (amd64) like all agent-platform pods; local-path RWO JetStream PVC by design (single replica)"}}}},
        "podTemplate": {"merge": {
            "spec": {
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000,
                "fsGroup": 1000, "fsGroupChangePolicy": "OnRootMismatch",
                "seccompProfile": {"type": "RuntimeDefault"}},
            "affinity": {"nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchExpressions": [
                        {"key": "kubernetes.io/hostname", "operator": "In",
                         "values": ["flint", "slate"]},
                        {"key": "kubernetes.io/arch", "operator": "In",
                         "values": ["amd64"]}]}]}}}}}},
    }
    release = {
        "apiVersion": "helm.toolkit.fluxcd.io/v2",
        "kind": "HelmRelease",
        "metadata": {"name": "agent-bus", "namespace": "agent-bus"},
        "spec": {
            "releaseName": "agent-bus",
            "interval": "10m",
            "chart": {"spec": {"chart": "nats", "version": "2.15.3",
                               "sourceRef": {"kind": "HelmRepository",
                                             "name": "nats",
                                             "namespace": "flux-system"}}},
            "install": {"createNamespace": False},
            "values": values,
        },
    }
    # JSON is valid YAML; sorted keys keep the diff stable.
    return HEADER + json.dumps(release, indent=2, sort_keys=True) + "\n"


def load():
    with open(REGISTRY, encoding="utf-8") as fh:
        registry = json.load(fh)
    with open(NKEYS, encoding="utf-8") as fh:
        public = json.load(fh).get("users") or {}
    return registry, public


def main(argv):
    if argv[1:] == ["nkey-from-pem"]:
        import ed25519
        pem = sys.stdin.buffer.read()
        if b"PRIVATE KEY" in pem:
            print("refusing: pipe the PUBLIC key (openssl pkey -pubout)",
                  file=sys.stderr)
            return 2
        print(nkeys.encode_user_public(ed25519.public_from_pem(pem)))
        return 0
    registry, public = load()
    outputs = {OUT: render(registry, public),
               BUS_CONFIG: json.dumps(bus_config(registry), indent=2,
                                      sort_keys=True) + "\n"}
    if argv[1:] == ["--check"]:
        stale = []
        for path, text in outputs.items():
            try:
                with open(path, encoding="utf-8") as fh:
                    current = fh.read()
            except OSError:
                current = None
            if current != text:
                stale.append(os.path.basename(path))
        if stale:
            print(f"out of date: {', '.join(stale)}; run render-auth.py",
                  file=sys.stderr)
            return 1
        return 0
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    for path, text in outputs.items():
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {os.path.relpath(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
