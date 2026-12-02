#!/bin/sh
# Install the pinned WhatsApp plugin onto the PVC. Not loaded by the
# gateway: plugins.allow stays empty and there is no channels.whatsapp
# block, so no WhatsApp session is opened.
set -eu

if node /app/openclaw.mjs plugins list --json 2>/dev/null | grep -q '"whatsapp"'; then
  echo "install-whatsapp-plugin: whatsapp already installed, skipping"
  exit 0
fi

node /app/openclaw.mjs plugins install @openclaw/whatsapp@2026.12.1 --accept-capabilities

node /app/openclaw.mjs plugins list --json 2>/dev/null | grep -q '"whatsapp"'
echo "install-whatsapp-plugin: @openclaw/whatsapp@2026.12.1 installed, disabled"
