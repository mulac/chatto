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

Prerequisite, out-of-band (not in Git): the Secret `agent-task-signing`
in namespace `agents` (key `signing-key`). The rendered Deployment
reads TASK_SIGNING_KEY from it, and the worker refuses all tasks
without it. The same key must be held by the gateway/supervisor side
that stamps task envelopes.

Rules enforced here, before anything is created:
  - the agent must be registered in agents-registry.json;
  - its tools must be a subset of its supervisor's tools, never a
    superset (checked against the registry's supervisor entry);
  - every tool must be in the registry's tool_vocabulary;
  - the name must be a valid DNS label (it becomes Deployment / PVC /
    ServiceAccount names and the NATS subject).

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
    if not entry.get("owner"):
        raise SystemExit(f"agent {name!r} has no owner in the registry")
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
    )
    leftovers = sorted(set(re.findall(r"__(?:AGENT_NAME|OWNER|SUPERVISOR|TOOLS_JSON)__", rendered)))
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
    parser.add_argument("--out-dir", default=os.path.join(HERE, "spawned"))
    parser.add_argument("--apply", action="store_true",
                        help="also kubectl apply the rendered manifests now (pre-merge verification only)")
    parser.add_argument("--retire", action="store_true",
                        help="delete the agent's pod, PVC and SA")
    args = parser.parse_args(argv)

    registry = load_registry(args.registry)
    entry, supervisor = validate(registry, args.agent)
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
        print(f"retired {args.agent} (workspace PVC deleted by design)")
        return 0

    rendered = render(args.template, args.agent, entry, supervisor)
    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print(f"wrote {os.path.relpath(out_file, REPO_ROOT)}")
    # Register the rendered file in the app kustomization so Flux applies
    # it with the PR (kustomize only builds listed resources).
    kust_path = os.path.join(HERE, "kustomization.yaml")
    rel = os.path.relpath(out_file, HERE)
    with open(kust_path, encoding="utf-8") as fh:
        kust = fh.read()
    if rel not in kust:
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
    if args.apply:
        kubectl(["apply", "-f", out_file])
        print(f"applied {args.agent} to the cluster")
    else:
        print("not applied: commit the file, or re-run with --apply for a live check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
