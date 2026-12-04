"""Prove durable delivery across a worker restart (PR #67 review).

The worker consumes tasks through a durable JetStream consumer, so a
task published while it is offline must still be delivered when it
returns. Run from a throwaway pod in namespace agents (same pattern
as verify-multi-agent.py), in two steps with the operator restarting
the worker in between:

  1. Scale the worker to 0 (operator, from a machine with kubectl):
       kubectl scale deploy/agent-demo-task -n agents --replicas=0
  2. Publish one signed task (this script, --mode publish):
       TASK_SIGNING_KEY=<from the Secret> python3 \\
           verify-restart-delivery.py --mode publish \\
           --agent demo-task --owner <calum-pocket-id-username>
     It prints the task_id. No result is expected yet -- the worker
     is down, and a Core NATS subscription would have missed this
     task entirely.
  3. Scale the worker back to 1 and wait for it to be Ready:
       kubectl scale deploy/agent-demo-task -n agents --replicas=1
       kubectl rollout status deploy/agent-demo-task -n agents
  4. Wait for the result (this script, --mode wait, same task_id):
       TASK_SIGNING_KEY=<from the Secret> python3 \\
           verify-restart-delivery.py --mode wait --task-id <id> \\
           --agent demo-task --owner <calum-pocket-id-username>
     PASS means the offline-published task was delivered after the
     restart and answered -- the durable consumer works.

  Ordering matters: start the waiter BEFORE step 3. The result is
  published on a Core NATS subscription, so a waiter that subscribes
  after the worker has already answered will miss it (the worker
  answers within a second of starting, and the task itself is still
  delivered and acked -- see the worker log). Subscribe first, then
  restart the worker.

Prints no tokens and no memory values, only PASS/FAIL and ids.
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

    if not SIGNING_KEY:
        print("TASK_SIGNING_KEY is not set (read it from the "
              "agent-task-signing Secret); refusing to run unsigned",
              file=sys.stderr)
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
            "delegated_by": "chatto",
            "payload": {"text": marker},
            "reply_subject": f"agent.results.{task_id}",
        }
        envelope["auth"] = task_agent.sign_task(envelope, SIGNING_KEY)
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
