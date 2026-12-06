"""Spawn / retire task agents (design doc section 8; build order step 6).

Spawning an agent = creating a per-agent pod (Deployment) + workspace PVC
+ ServiceAccount (no RBAC) + the grant record in Git
(agents-registry.json). Network policy is NOT per-agent: the
namespace-wide agents-default-deny (step 3, agents.yaml) governs these
pods. The pod shape comes from task-agent-template.yaml, which is
derived from step 3's agent-pod-template.yaml (step 3 owns the shape).
This script is the operator-side half: it renders
task-agent-template.yaml from a registry entry and either writes the
manifests to apps/agents/spawned/<name>/ (the GitOps path -- commit
them, Flux applies the namespace/registry, and the spawned manifests
are applied with the PR) or applies them directly with kubectl
(--apply, for pre-merge verification only).

Prerequisites (design doc v2 section 4.2): keys.json must hold the
gateway's PUBLIC key, or the worker refuses every task. Optional,
out-of-band (not in Git): the Secret `agent-key-<name>` in namespace
`agents` (key `private.pem`), the agent's own Ed25519 key for signing
its results; its public key goes into keys.json as `agent:<name>`.
The owner must be a Pocket ID username (checked below).

Rules enforced here, before anything is created:
  - the agent must be registered in agents-registry.json;
  - its tools must be a subset of its supervisor's tools, never a
    superset (checked against the registry's supervisor entry);
  - every tool must be in the registry's tool_vocabulary;
  - the name must be a valid DNS label (it becomes Deployment / PVC /
    ServiceAccount names and the NATS subject);
  - an agent granted `k8s.read` must carry its broker scoping in the
    registry (`k8s_read`: namespaces + k8s-mcp tool names, optional
    cluster_tools) -- without it the spawner refuses, because an
    unscoped cluster-read grant is unenforceable.

Cluster reads go through the grant-enforcing broker, never direct to
k8s-mcp (apps/cluster-read-broker/README.md): the broker identifies
the calling pod by source IP and enforces that agent's namespace +
tool grants before forwarding. So spawning an agent granted `k8s.read`
also writes its broker grant record to
apps/cluster-read-broker/grants.json (keyed by the agent's name, which
is its ServiceAccount name in `agents`); retiring the agent removes
the record again. The registry is the user-facing grant; the broker
table is the scoping that makes it enforceable per agent. An agent
with no `k8s.read` gets no record -- and a stale record for an agent
that lost the grant is removed on the next spawn.

Retiring (--retire) deletes the pod, PVC and ServiceAccount for that
agent. The workspace PVC is deleted by design: the conversation
log, not the pod, is the durable record (design section 5.1). Retiring
never touches the supervisor, the registry, or any other agent.

Usage (from the repo root, or anywhere with --registry/--template):
  python3 apps/agents/spawn-agent.py --agent demo-task
  python3 apps/agents/spawn-agent.py --agent demo-task --apply
  python3 apps/agents/spawn-agent.py --agent demo-task --retire
With --apply/--retire, kubectl must be on PATH and pointed at the lab
cluster (on thor: plain kubectl). Nothing here needs Calum in person.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))

DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def load_registry(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _string_list(value, what):
    if not isinstance(value, list) or not value or \
            not all(isinstance(v, str) and v for v in value):
        raise SystemExit(f"{what} must be a non-empty list of names")
    return list(value)


def k8s_read_scope(entry, name):
    """Broker scoping for a `k8s.read` agent, from the registry entry.

    Returns the grant record (namespaces / tools / cluster_tools) or
    None when the agent is not granted `k8s.read`. Refuses when the
    agent IS granted it but carries no usable scope: the broker can
    only enforce a grant that names namespaces and tools, and an
    unscoped record would deny everything while looking granted.
    """
    if "k8s.read" not in entry.get("tools", []):
        return None
    scope = entry.get("k8s_read")
    if not isinstance(scope, dict):
        raise SystemExit(
            f"refusing to spawn {name!r}: it is granted k8s.read but has "
            "no k8s_read scope in the registry (namespaces + tools) -- "
            "the broker grant record cannot be written without it"
        )
    return {
        "namespaces": _string_list(scope.get("namespaces"), f"{name!r} k8s_read.namespaces"),
        "tools": _string_list(scope.get("tools"), f"{name!r} k8s_read.tools"),
        "cluster_tools": _string_list(scope.get("cluster_tools"), f"{name!r} k8s_read.cluster_tools")
        if scope.get("cluster_tools") is not None else [],
    }


def load_grants(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("agents"), dict):
        raise SystemExit(f"broker grants file {path!r} is not an agents table")
    return data


def save_grants(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def sync_broker_grant(grants_path, name, scope):
    """Write (or remove) this agent's broker grant record.

    scope None means the agent holds no k8s.read: any stale record for
    it is removed, so a grant never outlives the registry entry.
    """
    grants = load_grants(grants_path)
    agents = grants["agents"]
    if scope is None:
        if name in agents:
            del agents[name]
            save_grants(grants_path, grants)
            print(f"removed stale broker grant record for {name!r} "
                  f"(no k8s.read in the registry)")
        return
    agents[name] = scope
    save_grants(grants_path, grants)
    print(f"wrote broker grant record for {name!r}: "
          f"namespaces={scope['namespaces']} tools={scope['tools']} "
          f"cluster_tools={scope['cluster_tools']}")


def validate(registry, name):
    agents = registry.get("task_agents", {})
    if name not in agents:
        raise SystemExit(f"agent {name!r} is not in agents-registry.json")
    if not DNS_LABEL.match(name) or len(name) > 40:
        raise SystemExit(f"agent name {name!r} is not a short DNS label")
    entry = agents[name]
    supervisor = registry.get("supervisor", {})
    sup_tools = set(supervisor.get("tools", []))
    tools = entry.get("tools", [])
    vocab = set(registry.get("tool_vocabulary", []))
    unknown = [t for t in tools if t not in vocab]
    if unknown:
        raise SystemExit(f"agent {name!r} uses tools outside the vocabulary: {unknown}")
    extra = [t for t in tools if t not in sup_tools]
    if extra:
        raise SystemExit(
            f"refusing to spawn {name!r}: tools {extra} are not in the "
            f"supervisor {supervisor.get('name')!r} tool set -- a task agent "
            "gets a subset of its supervisor's tools, never a superset"
        )
    serves = entry.get("serves", "owner")
    if serves not in ("owner", "household"):
        raise SystemExit(f"agent {name!r}: serves must be 'owner' or 'household'")
    tier_tools = entry.get("tier_tools") or {}
    if serves == "household":
        # M6: tools per Pocket ID tier, each a subset of the agent's tools;
        # sandbox code only for admin/trusted (Calum, 6 Dec 2026).
        if not tier_tools:
            raise SystemExit(f"household agent {name!r} needs tier_tools")
        for tier, ttools in tier_tools.items():
            if tier not in ("admin", "trusted", "family", "guest"):
                raise SystemExit(f"agent {name!r}: unknown tier {tier!r}")
            if not set(ttools) <= set(tools):
                raise SystemExit(f"agent {name!r}: tier {tier!r} tools exceed the agent's tools")
            if "exec.sandboxed" in ttools and tier not in ("admin", "trusted"):
                raise SystemExit(f"agent {name!r}: exec.sandboxed only for admin/trusted tiers")
    elif tier_tools:
        raise SystemExit(f"agent {name!r}: tier_tools only apply to household agents")
    if not entry.get("owner"):
        raise SystemExit(f"agent {name!r} has no owner in the registry")
    if not re.match(r"^[a-z0-9][a-z0-9._-]{0,62}$", entry["owner"]):
        raise SystemExit(
            f"agent {name!r} owner {entry['owner']!r} is not a Pocket ID "
            "username (lower-case, no '@'): signed user tokens carry the "
            "username, so this agent could never be served")
    if entry.get("supervisor", supervisor.get("name")) != supervisor.get("name"):
        raise SystemExit(f"agent {name!r} names a supervisor that is not the registry supervisor")
    return entry, supervisor


def render(template_path, name, entry, supervisor):
    with open(template_path, encoding="utf-8") as fh:
        text = fh.read()
    rendered = (
        text.replace("__AGENT_NAME__", name)
        .replace("__OWNER__", entry["owner"])
        .replace("__SUPERVISOR__", supervisor["name"])
        .replace("__TOOLS_JSON__", json.dumps(entry["tools"]))
        .replace("__SERVES__", entry.get("serves", "owner"))
        .replace("__TIER_TOOLS_JSON__", json.dumps(entry.get("tier_tools") or {}, sort_keys=True))
    )
    leftovers = sorted(set(re.findall(
        r"__(?:AGENT_NAME|OWNER|SUPERVISOR|TOOLS_JSON|SERVES|TIER_TOOLS_JSON)__", rendered)))
    if leftovers:
        raise SystemExit(f"template placeholders left unfilled: {leftovers}")
    return rendered


def kubectl(args, **kwargs):
    cmd = ["kubectl"] + args
    result = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise SystemExit(f"kubectl {' '.join(args)} failed (rc={result.returncode})")
    return result.stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description="Spawn or retire a task agent")
    parser.add_argument("--agent", required=True)
    parser.add_argument("--registry", default=os.path.join(HERE, "agents-registry.json"))
    parser.add_argument("--template", default=os.path.join(HERE, "task-agent-template.yaml"))
    parser.add_argument("--grants", default=os.path.normpath(
        os.path.join(HERE, "..", "cluster-read-broker", "grants.json")),
        help="broker grant table (apps/cluster-read-broker/grants.json)")
    parser.add_argument("--out-dir", default=os.path.join(HERE, "spawned"))
    parser.add_argument("--apply", action="store_true",
                        help="also kubectl apply the rendered manifests now (pre-merge verification only)")
    parser.add_argument("--retire", action="store_true",
                        help="delete the agent's pod, PVC and SA")
    args = parser.parse_args(argv)

    registry = load_registry(args.registry)
    entry, supervisor = validate(registry, args.agent)
    scope = k8s_read_scope(entry, args.agent)
    out_file = os.path.join(args.out_dir, args.agent, "agent.yaml")

    if args.retire:
        if os.path.exists(out_file):
            print(f"deleting {args.agent} via kubectl (pod, PVC, SA)...")
            kubectl(["delete", "-f", out_file, "--ignore-not-found"])
        else:
            # No rendered file (e.g. applied pre-merge without committing it):
            # delete by label instead, so the agent can still be retired.
            print(f"no rendered file for {args.agent}; deleting by label...")
            kubectl(["delete", "deploy,pvc,sa", "-n", "agents",
                     "-l", f"agent={args.agent}", "--ignore-not-found"])
        if os.path.isdir(os.path.dirname(out_file)):
            shutil.rmtree(os.path.dirname(out_file))
        # A retired agent keeps no broker grant: a future agent reusing
        # the name must earn its own record from the registry.
        sync_broker_grant(args.grants, args.agent, None)
        print(f"retired {args.agent} (workspace PVC deleted by design)")
        return 0

    rendered = render(args.template, args.agent, entry, supervisor)
    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print(f"wrote {os.path.relpath(out_file, REPO_ROOT)}")
    # Register the rendered file in the app kustomization so Flux applies
    # it with the PR (kustomize only builds listed resources). Only when
    # the rendered file lives under apps/agents: a foreign --out-dir
    # (tests) must not get a bogus relative path into the kustomization.
    kust_path = os.path.join(HERE, "kustomization.yaml")
    rel = os.path.relpath(out_file, HERE)
    if rel.startswith(".." + os.sep) or os.path.isabs(rel):
        print(f"not registered in kustomization.yaml: {rel} is outside "
              f"apps/agents (custom --out-dir)")
    else:
        with open(kust_path, encoding="utf-8") as fh:
            kust = fh.read()
        # Match a resources entry, not a mention in a comment.
        if f"\n  - {rel}\n" not in kust:
            kust = kust.replace(
                "resources:\n  - agents.yaml\n",
                f"resources:\n  - agents.yaml\n  - {rel}\n",
                1,
            )
            with open(kust_path, "w", encoding="utf-8") as fh:
                fh.write(kust)
            print(f"added {rel} to apps/agents/kustomization.yaml")
    print(f"  owner: {entry['owner']}  supervisor: {supervisor['name']}  "
          f"tools: {', '.join(entry['tools'])}")
    # Broker join point: a k8s.read agent gets its grant record (or a
    # stale one is removed when the grant went away). No k8s.read
    # today for demo-task, so grants.json stays empty.
    sync_broker_grant(args.grants, args.agent, scope)
    if args.apply:
        kubectl(["apply", "-f", out_file])
        print(f"applied {args.agent} to the cluster")
    else:
        print("not applied: commit the file, or re-run with --apply for a live check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
