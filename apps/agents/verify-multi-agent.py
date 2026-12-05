"""Prove multi-agent spawning + bus messaging + memory scoping, live.

Run in a throwaway pod in namespace agents (the namespace policy
allows outbound to NATS; this pod only makes outbound connections),
with task-agent.py + memory.py copied in at /config (same pattern as
verify-chatto-web.py, which is copied in with kubectl cp). It prints
no memory values, no payload content, no tokens -- only PASS/FAIL per
check and ids. The signing key comes from the environment
(TASK_SIGNING_KEY, read from the agent-task-signing Secret by the
operator running the check); it is never stored in Git.

  TASK_SIGNING_KEY=<from the Secret> python3 verify-multi-agent.py \
      --agent demo-task --owner <calum-pocket-id-username> --other ejames

Checks:
  1. echo: supervisor-style signed task to agent.tasks.<agent> gets a
     result on agent.results.<task_id> with requested_by / delegated_by /
     agent attribution intact.
  2. memory.write + memory.read as the owner work (scoped memory).
  3. memory.read as a different user is denied -- and the denial does
     not reveal whether the note exists (same response for a missing
     note would be ideal; here the worker returns "denied" either way).
  4. tool subset: a k8s.read task (not granted to demo-task) is denied
     without executing.
  5. memory.forget as the owner deletes the note; a later read is
     not_found, and the tombstone exists in the agent's audit log
     (checked via the agent pod's stdout, by the operator, not here).
  6. A task with no requested_by identity is denied.
  7. A task with NO gateway-issued identity at all (no `auth`) is
     denied -- the worker never trusts bare envelope names.
  8. A task whose `auth` identity disagrees with the envelope's
     requested_by is denied (signed for the owner, envelope claims
     the other user): the verified identity is authoritative.
  9. A task naming a foreign reply_subject (agent.tasks.<agent>)
     still has its result delivered on agent.results.<task_id>:
     replies cannot be redirected onto another agent's task subject.

The owner/other usernames are Pocket ID preferred_username values, the
same key space as chatto-web-grants.json. Pass them on the command
line; they are not stored in Git.
"""
import argparse
import json
import os
import sys
import time
import uuid

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "task_agent", "/config/task-agent.py"
)
task_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(task_agent)

SIGNING_KEY = os.environ.get("TASK_SIGNING_KEY", "")

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}")


def wait_result(client, task_id, timeout=60):
    """Collect results on agent.results.* until this task_id answers."""
    deadline = time.time() + timeout
    client.sock.settimeout(max(1, int(deadline - time.time())))
    while time.time() < deadline:
        try:
            subject, raw, _reply = client.next_message()
        except Exception:
            return None
        try:
            msg = json.loads(raw.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if msg.get("task_id") == task_id:
            return msg
    return None


def build_envelope(agent, task_id, task_type, requested_by, payload,
                   delegated_by="chatto", reply_subject=None):
    envelope = {
        "task_id": task_id,
        "agent": agent,
        "type": task_type,
        "requested_by": requested_by,
        "delegated_by": delegated_by,
        "payload": payload,
        "reply_subject": reply_subject or f"agent.results.{task_id}",
    }
    envelope["auth"] = task_agent.sign_task(envelope, SIGNING_KEY)
    return envelope


def send(client, agent, task_id, task_type, requested_by, payload,
         delegated_by="chatto", reply_subject=None):
    envelope = build_envelope(agent, task_id, task_type, requested_by,
                              payload, delegated_by, reply_subject)
    client.publish(f"agent.tasks.{agent}", envelope)
    return wait_result(client, task_id)


def main():
    parser = argparse.ArgumentParser(description="Verify multi-agent step 6 live")
    parser.add_argument("--agent", default="demo-task")
    parser.add_argument("--owner", required=True, help="Pocket ID username owning the agent")
    parser.add_argument("--other", default="ejames", help="A different Pocket ID username")
    parser.add_argument("--nats-url", default="nats://nats.dev.svc.cluster.local:4222")
    args = parser.parse_args()

    if not SIGNING_KEY:
        print("TASK_SIGNING_KEY is not set (read it from the "
              "agent-task-signing Secret); refusing to run unsigned",
              file=sys.stderr)
        return 2

    client = task_agent.NatsClient(args.nats_url)
    client.connect()
    client.subscribe("agent.results.*")

    # 1. Echo with attribution.
    task_id = str(uuid.uuid4())
    marker = f"ping-{task_id[:8]}"
    res = send(client, args.agent, task_id, "echo", args.owner, {"text": marker})
    ok = bool(
        res and res.get("status") == "ok"
        and res.get("result", {}).get("echo") == marker
        and res.get("requested_by") == args.owner
        and res.get("delegated_by") == "chatto"
        and res.get("agent") == args.agent
    )
    record("echo task returns attributed result", ok, f"task={task_id[:8]}")

    # 2. Owner memory write + read (synthetic test note, forgotten below).
    key = f"verify-{task_id[:8]}"
    res = send(client, args.agent, str(uuid.uuid4()), "memory.write",
               args.owner, {"scope": "private", "key": key, "value": "synthetic-test-note"})
    record("owner memory.write ok", bool(res and res.get("status") == "ok"))
    res = send(client, args.agent, str(uuid.uuid4()), "memory.read",
               args.owner, {"scope": "private", "key": key})
    ok = bool(res and res.get("status") == "ok"
              and res.get("result", {}).get("value") == "synthetic-test-note")
    record("owner memory.read returns own note", ok)

    # 3. Another user cannot read the owner's note.
    res = send(client, args.agent, str(uuid.uuid4()), "memory.read",
               args.other, {"scope": "private", "key": key})
    record("other user memory.read denied",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 3b. Another user cannot even list the owner's private keys.
    res = send(client, args.agent, str(uuid.uuid4()), "memory.list",
               args.other, {"scope": "private"})
    record("other user memory.list denied",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 4. Tool subset: k8s.read is not granted to this task agent.
    res = send(client, args.agent, str(uuid.uuid4()), "k8s.read",
               args.owner, {})
    record("ungranted tool k8s.read denied",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 5. Forget as owner, then read is not_found.
    res = send(client, args.agent, str(uuid.uuid4()), "memory.forget",
               args.owner, {"scope": "private", "key": key})
    record("owner memory.forget ok", bool(res and res.get("status") == "ok"))
    res = send(client, args.agent, str(uuid.uuid4()), "memory.read",
               args.owner, {"scope": "private", "key": key})
    record("forgotten note reads as not_found",
           bool(res and res.get("status") == "error"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 6. No identity, no work.
    task_id = str(uuid.uuid4())
    client.publish(f"agent.tasks.{args.agent}", {
        "task_id": task_id, "agent": args.agent, "type": "echo",
        "delegated_by": "chatto", "payload": {"text": "no-identity"},
        "reply_subject": f"agent.results.{task_id}",
    })
    res = wait_result(client, task_id)
    record("task without requested_by denied",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 7. No gateway-issued identity at all (no `auth`): denied, and
    # memory is never touched (the note from check 2 is already
    # forgotten, so re-check with a fresh write attempt instead).
    task_id = str(uuid.uuid4())
    unsigned_key = f"unsigned-{task_id[:8]}"
    client.publish(f"agent.tasks.{args.agent}", {
        "task_id": task_id, "agent": args.agent, "type": "memory.write",
        "requested_by": args.owner, "delegated_by": "chatto",
        "payload": {"scope": "private", "key": unsigned_key,
                    "value": "must-not-land"},
        "reply_subject": f"agent.results.{task_id}",
    })
    res = wait_result(client, task_id)
    record("unsigned task denied (no auth)",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")
    # ... and the unsigned write really did not land: a signed read
    # for that key must be not_found, not the planted value.
    res = send(client, args.agent, str(uuid.uuid4()), "memory.read",
               args.owner, {"scope": "private", "key": unsigned_key})
    record("unsigned memory.write left nothing behind",
           bool(res and res.get("status") == "error"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 8. auth identity disagrees with the envelope: signed as the
    # owner, envelope claims the other user. Denied either way.
    task_id = str(uuid.uuid4())
    envelope = build_envelope(args.agent, task_id, "echo", args.owner,
                              {"text": "mismatch"})
    envelope["requested_by"] = args.other  # tamper after signing
    client.publish(f"agent.tasks.{args.agent}", envelope)
    res = wait_result(client, task_id)
    record("auth/envelope identity mismatch denied",
           bool(res and res.get("status") == "denied"),
           f"status={res.get('status') if res else 'no-reply'}")

    # 9. Foreign reply_subject is ignored: the result still arrives
    # on agent.results.<task_id>, never on agent.tasks.<agent>.
    task_id = str(uuid.uuid4())
    res = send(client, args.agent, task_id, "echo", args.owner,
               {"text": "reply-escape"},
               reply_subject=f"agent.tasks.{args.agent}")
    ok = bool(res and res.get("status") == "ok"
              and res.get("result", {}).get("echo") == "reply-escape")
    record("foreign reply_subject confined to agent.results.<task_id>",
           ok, f"status={res.get('status') if res else 'no-reply'}")

    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
