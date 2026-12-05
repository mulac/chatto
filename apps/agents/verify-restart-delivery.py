"""Prove durable delivery across a worker restart (PR #67 review).

The worker consumes tasks through a durable JetStream consumer, so a
task published while it is offline must still be delivered when it
returns. Run from a throwaway pod in namespace agents (same pattern
as verify-multi-agent.py), in two steps with the operator restarting
the worker in between:

  1. Scale the worker to 0 (operator, from a machine with kubectl):
       kubectl scale deploy/agent-demo-task -n agents --replicas=0
  2. Publish one signed task (this script, --mode publish):
       python3 verify-restart-delivery.py --mode publish \\
           --agent demo-task --owner <calum-pocket-id-username>
     It prints the task_id. No result is expected yet -- the worker
     is down, and a Core NATS subscription would have missed this
     task entirely.
  3. Scale the worker back to 1 and wait for it to be Ready:
       kubectl scale deploy/agent-demo-task -n agents --replicas=1
       kubectl rollout status deploy/agent-demo-task -n agents
  4. Wait for the result (this script, --mode wait, same task_id):
       python3 verify-restart-delivery.py --mode wait --task-id <id> \\
           --agent demo-task --owner <calum-pocket-id-username>
     PASS means the offline-published task was delivered after the
     restart and answered -- the durable consumer works.

  Ordering matters: start the waiter BEFORE step 3. The result is
  published on a Core NATS subscription, so a waiter that subscribes
  after the worker has already answered will miss it (the worker
  answers within a second of starting, and the task itself is still
  delivered and acked -- see the worker log). Subscribe first, then
  restart the worker.

The gateway key is read from a FILE (GATEWAY_KEY_FILE, default
/keys/gateway/private.pem) mounted from the out-of-band Secret; the
token lives 300 s, so restart the worker within 5 minutes.

Prints no tokens and no memory values, only PASS/FAIL and ids.
"""
import argparse
import json
import os
import sys
import time
import uuid

import importlib.util

sys.path.insert(0, "/config")

_spec = importlib.util.spec_from_file_location(
    "task_agent", "/config/task-agent.py"
)
task_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(task_agent)


import idtoken  # noqa: E402  (copied into /config next to task-agent.py)

# The gateway's private key, mounted into the throwaway verify pod from
# the out-of-band Secret by the operator (README, "Identity keys"). Read
# from a file, never from argv or the environment; never printed.
GATEWAY_KEY_FILE = os.environ.get("GATEWAY_KEY_FILE",
                                  "/keys/gateway/private.pem")
GATEWAY_KID = os.environ.get("GATEWAY_KID", "")


def load_gateway_key():
    """(seed, kid) or None. The kid must be in keys.json as 'gateway'."""
    try:
        with open(GATEWAY_KEY_FILE, "rb") as fh:
            seed = idtoken.ed25519.seed_from_pem(fh.read())
    except (OSError, ValueError):
        return None
    pub = idtoken.ed25519.public_key(seed)
    registry = idtoken.load_registry("/config/keys.json")
    for kid, known in registry.get("gateway", {}).items():
        if known == pub and (not GATEWAY_KID or kid == GATEWAY_KID):
            return seed, kid
    return None


GATEWAY_KEY = None


def gateway_sign(envelope, user, aud, ttl=120):
    """Act as the gateway: issue a user token for `user` addressed to
    `aud` and sign the envelope (design v2 section 4.2, direct path)."""
    seed, kid = GATEWAY_KEY
    envelope = dict(envelope)
    envelope["user_token"] = idtoken.issue_user_token(
        seed, kid, user, "web", aud, ttl=ttl)
    return idtoken.sign_envelope(seed, kid, envelope)



def wait_result(client, task_id, timeout=120):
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


def main():
    parser = argparse.ArgumentParser(
        description="Verify a task survives a worker restart")
    parser.add_argument("--mode", choices=["publish", "wait"], required=True)
    parser.add_argument("--agent", default="demo-task")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--task-id", default="",
                        help="task id to wait for (mode wait)")
    parser.add_argument("--nats-url",
                        default="nats://nats.dev.svc.cluster.local:4222")
    args = parser.parse_args()

    global GATEWAY_KEY
    GATEWAY_KEY = load_gateway_key()
    if GATEWAY_KEY is None:
        print(f"no usable gateway key at {GATEWAY_KEY_FILE} (it must match "
              "a 'gateway' entry in /config/keys.json); refusing to run "
              "unsigned", file=sys.stderr)
        return 2

    client = task_agent.NatsClient(args.nats_url)
    client.connect()

    if args.mode == "publish":
        task_id = str(uuid.uuid4())
        marker = f"restart-{task_id[:8]}"
        envelope = {
            "task_id": task_id,
            "agent": args.agent,
            "type": "echo",
            "requested_by": args.owner,
            "delegated_by": "gateway",
            "payload": {"text": marker},
            "reply_subject": f"agent.results.{task_id}",
        }
        # Max token lifetime: the worker must be back within 5 minutes,
        # or the redelivered task is (correctly) denied as expired.
        envelope = gateway_sign(envelope, args.owner, args.agent,
                                ttl=idtoken.MAX_TTL_S)
        client.publish(f"agent.tasks.{args.agent}", envelope)
        print(f"published task {task_id} while the worker is down; "
              f"restart the worker, then wait for it with --task-id {task_id}")
        print(f"TASK_ID={task_id}")
        return 0

    task_id = args.task_id
    if not task_id:
        print("--mode wait needs --task-id", file=sys.stderr)
        return 2
    client.subscribe("agent.results.*")
    res = wait_result(client, task_id, timeout=120)
    if res and res.get("status") == "ok" and res.get("requested_by") == args.owner:
        print(f"PASS: task {task_id[:8]} published while the worker was "
              f"down was delivered after the restart and answered ok")
        return 0
    print(f"FAIL: no ok result for task {task_id[:8]} after the restart "
          f"(status={res.get('status') if res else 'no-reply'})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
