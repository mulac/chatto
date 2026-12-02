#!/bin/sh
# Install the pinned WhatsApp plugin onto the PVC. Not loaded by the
# gateway: plugins.allow stays empty in openclaw.json and there is no
# channels.whatsapp block, so no WhatsApp session is opened.
#
# Pin (verified against the npm registry):
#   npm @openclaw/whatsapp@2026.12.1
#   integrity sha512-3Tr2F4kNWS5jGtT4bWc9Mku1B//LeqgaMKBAtlOKx4cPXBEuByBCCQLD409mezz/De32lwaFg39Rm4tEA7OdKA==
#   peer openclaw >=2026.12.1, pluginApi >=2026.12.1
#
# Idempotent: if the plugin is already installed, verify it and exit 0.
# On failure this script exits non-zero and the pod does not start.
#
# Network: npm registry on TCP 443, already allowed by the
# family-agent egress NetworkPolicy.
set -eu

PLUGIN_ID="whatsapp"
PLUGIN_SPEC="npm:@openclaw/whatsapp@2026.12.1"
EXPECTED_INTEGRITY="sha512-3Tr2F4kNWS5jGtT4bWc9Mku1B//LeqgaMKBAtlOKx4cPXBEuByBCCQLD409mezz/De32lwaFg39Rm4tEA7OdKA=="
CONFIG_DIR="${OPENCLAW_CONFIG_DIR:-/home/node/.openclaw}"
export OPENCLAW_CONFIG_DIR="$CONFIG_DIR"

CLI="node /app/openclaw.mjs"

# 1. Check the registry integrity before installing anything.
if ! command -v npm >/dev/null 2>&1; then
  echo "install-whatsapp-plugin: npm not found in this image" >&2
  exit 1
fi
ACTUAL_INTEGRITY="$(npm view @openclaw/whatsapp@2026.12.1 dist.integrity)"
if [ "$ACTUAL_INTEGRITY" != "$EXPECTED_INTEGRITY" ]; then
  echo "install-whatsapp-plugin: integrity mismatch for @openclaw/whatsapp@2026.12.1" >&2
  echo "install-whatsapp-plugin: expected $EXPECTED_INTEGRITY" >&2
  echo "install-whatsapp-plugin: got      $ACTUAL_INTEGRITY" >&2
  exit 1
fi

# 2. Already installed? Verify and stop. `plugins install` without --force
#    refuses an existing install, so do not re-run it on every pod start.
if $CLI plugins list --json 2>/dev/null | grep -q "\"$PLUGIN_ID\""; then
  echo "install-whatsapp-plugin: $PLUGIN_ID already installed, skipping install"
else
  # Install. With no gateway running this saves the install for the
  # next start. --pin records the resolved exact version.
  $CLI plugins install "$PLUGIN_SPEC" --pin
fi

if ! $CLI plugins list --json 2>/dev/null | grep -q "\"$PLUGIN_ID\""; then
  echo "install-whatsapp-plugin: $PLUGIN_ID not listed after install" >&2
  exit 1
fi
if ! $CLI plugins inspect "$PLUGIN_ID" --json 2>/dev/null | grep -q "2026.12.1"; then
  echo "install-whatsapp-plugin: $PLUGIN_ID inspect did not show version 2026.12.1" >&2
  exit 1
fi

echo "install-whatsapp-plugin: @openclaw/whatsapp@2026.12.1 installed, disabled"
