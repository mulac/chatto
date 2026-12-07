#!/usr/bin/env bash
# Publish (or update) the itinerary content: one command, no Git commit, no pod restart.
#   KUBECONFIG=<admin kubeconfig> apps/karen60/publish.sh /path/to/itinerary-site
# The folder (index.html + assets/) is streamed into the pod's volume as a tar and swapped into
# place; nginx serves the new files straight away. The content is NOT stored in this (public) repo.
set -euo pipefail
src=${1:?usage: publish.sh <site-folder>}
[ -f "$src/index.html" ] || { echo "no index.html in $src" >&2; exit 1; }
tar -C "$src" -c --exclude='README.md' --exclude='.git*' . \
  | kubectl -n karen60 exec -i deploy/karen60 -c nginx -- sh -c '
      set -eu
      rm -rf /data/.new && mkdir /data/.new
      tar -x -o -C /data/.new
      [ -s /data/.new/index.html ]
      rm -rf /data/.old
      [ -e /data/site ] && mv /data/site /data/.old
      mv /data/.new /data/site
      rm -rf /data/.old
      ls -l /data/site | head -20'
echo "published $(date -u +%FT%TZ)"
