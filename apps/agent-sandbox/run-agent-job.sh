#!/bin/sh
# run-agent-job.sh -- the operator path for running agent code as an
# ephemeral Job in the `agent-sandbox` namespace.
#
# Usage (from a machine with kubectl access, e.g. thor):
#   run-agent-job.sh --image <image> --name <job-name> [--timeout <seconds>] --command '<command>'
#
# The command is ONE argument (one shell string), passed verbatim
# to `sh -c` inside the job container. Pass it quoted as a single
# argument -- splitting it into words would lose the quoting inside
# it. Keep it to one shell command. No secrets on the command line:
# jobs hold no credentials, and anything secret must stay in a tool
# service, not in job arguments.
#
# What it does:
#   1. Reads the live image allowlist (ConfigMap agent-job-images,
#      key allowlist.txt) and refuses any image not on it, before
#      creating anything. The allowlist is the control; there is no
#      admission webhook, so this script is the enforcement point.
#      Direct kubectl use bypasses it -- see README.md.
#   2. Renders job-template.yaml with the image, command and timeout
#      (activeDeadlineSeconds) and applies it.
#   3. Waits for completion (up to the timeout), streams the pod
#      logs to stdout -- that is all the agent ever sees back --
#      and reports the exit status.
#   4. Deletes the Job (pods are GC'd with it; ttlSecondsAfterFinished
#      is the backstop if this script is interrupted).
set -eu

NAMESPACE="agent-sandbox"
TEMPLATE_DIR="$(cd "$(dirname "$0")" && pwd)"
TIMEOUT=600
IMAGE=""
NAME=""
COMMAND=""

usage() {
  echo "usage: $0 --image <image> --name <job-name> [--timeout <seconds>] --command '<command>'" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --command) COMMAND="$2"; shift 2 ;;
    *) usage ;;
  esac
done

[ -n "$IMAGE" ] && [ -n "$NAME" ] && [ -n "$COMMAND" ] || usage
case "$NAME" in
  *[!a-z0-9-]* | -* | *- | "") echo "job name must be lowercase alphanumeric + '-': $NAME" >&2; exit 2 ;;
esac
case "$TIMEOUT" in
  *[!0-9]* | "") echo "timeout must be seconds: $TIMEOUT" >&2; exit 2 ;;
esac

# 1. Image allowlist check against the live ConfigMap.
ALLOWLIST="$(kubectl -n "$NAMESPACE" get configmap agent-job-images -o jsonpath='{.data.allowlist\.txt}')"
if ! printf '%s\n' "$ALLOWLIST" | grep -v '^#' | grep -v '^$' | grep -qxF "$IMAGE"; then
  echo "refused: image not on the allowlist: $IMAGE" >&2
  echo "allowed images:" >&2
  printf '%s\n' "$ALLOWLIST" | grep -v '^#' | grep -v '^$' | sed 's/^/  /' >&2
  exit 1
fi

# 2. Render the template with plain string replacement (python3,
#    so any shell metacharacters in the command survive; the command
#    is JSON-encoded into the YAML double-quoted scalar).
JOB_YAML="$(mktemp)"
trap 'rm -f "$JOB_YAML"' EXIT INT TERM
JOB_NAME="$NAME" IMAGE="$IMAGE" TIMEOUT="$TIMEOUT" COMMAND="$COMMAND" \
  TEMPLATE="$TEMPLATE_DIR/job-template.yaml" OUT="$JOB_YAML" python3 -c '
import json, os
t = open(os.environ["TEMPLATE"]).read()
t = t.replace("__JOB_NAME__", os.environ["JOB_NAME"])
t = t.replace("__IMAGE__", os.environ["IMAGE"])
t = t.replace("activeDeadlineSeconds: 600",
              "activeDeadlineSeconds: " + os.environ["TIMEOUT"])
t = t.replace("\"COMMAND\"", json.dumps(os.environ["COMMAND"]))
open(os.environ["OUT"], "w").write(t)
'
kubectl apply -f "$JOB_YAML"

# 3. Wait, then stream logs. `kubectl wait` exits non-zero on failure;
#    the logs are still printed so the caller sees what happened.
set +e
kubectl -n "$NAMESPACE" wait --for=condition=complete --timeout="${TIMEOUT}s" "job/$NAME"
WAIT_RC=$?
kubectl -n "$NAMESPACE" logs --prefix=false "job/$NAME" 2>&1
LOG_RC=$?
set -e

# 4. Clean up the Job (and its pods).
kubectl -n "$NAMESPACE" delete job "$NAME" --ignore-not-found=true >/dev/null

if [ "$WAIT_RC" -ne 0 ]; then
  echo "job $NAME did not complete cleanly (wait rc=$WAIT_RC, logs rc=$LOG_RC)" >&2
  exit 1
fi
exit 0
