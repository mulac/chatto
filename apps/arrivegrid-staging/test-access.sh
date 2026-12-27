#!/usr/bin/env bash
# Use an isolated test API with impersonation rights. No resources are changed.
set -euo pipefail
k=${KUBECTL:-kubectl}
group=tag:codex
ns=arrivegrid-staging
check() {
  local expected=$1 result status=0
  shift
  result=$("$k" --as=stage-test --as-group="$group" -n "$ns" auth can-i "$@") || status=$?
  printf '%s %s %s => %s\n' "$group" "$ns" "$*" "$result"
  case "$expected:$result:$status" in
    yes:yes:0|no:no:1) ;;
    *) exit 1 ;;
  esac
}
check yes get pods/inbox-0
check no get pods/inbox-1
check no list pods
check no create pods
check no delete pods/inbox-0
check no get secrets
check no create pods/inbox-0 --subresource=portforward
for verb in get create; do
  check yes "$verb" pods/inbox-0 --subresource=exec
  check no "$verb" pods/inbox-1 --subresource=exec
  check no "$verb" pods --subresource=exec
  ns=default check no "$verb" pods/inbox-0 --subresource=exec
  group=other check no "$verb" pods/inbox-0 --subresource=exec
  group=tag:codex-hestia check no "$verb" pods/inbox-0 --subresource=exec
done
