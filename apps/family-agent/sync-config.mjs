// Replace the Git-managed files on every start. The upstream template copies
// them only when missing, so a later ConfigMap edit would never reach an
// existing PVC. Credentials, sessions, and the rest of the workspace are left
// in place. OPENCLAW_CONFIG_READONLY is not set; pairing still has to be
// tested before that switch.
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

import { readBindings, renderAdmission } from "/config/admission-config.mjs";

const root = "/home/node/.openclaw";
const BINDINGS_PATH = "/secrets/whatsapp-bindings/bindings.json";
mkdirSync(root, { recursive: true });
mkdirSync(`${root}/workspace`, { recursive: true });
mkdirSync(`${root}/.cache`, { recursive: true });
mkdirSync(`${root}/.config`, { recursive: true });

const allowFrom = process.env.WHATSAPP_ALLOW_FROM;
if (!allowFrom) {
  throw new Error("WHATSAPP_ALLOW_FROM is not set; create Secret family-agent/whatsapp-allowlist first");
}
// M6b/M6c: optional Secret whatsapp-bindings (Calum creates it). Valid with
// group IDs only, numbers only, or both -> admission plugin loaded + the
// allowlists derived from it (listed groups: any member can @mention the
// agent; unbound members are guests, enforced by the sidecar). Absent,
// malformed, or with neither numbers nor groups -> the exact previous
// behaviour (fail closed). Numbers and group IDs are never logged.
const plan = renderAdmission(allowFrom, readBindings(BINDINGS_PATH));
let config = readFileSync("/config/openclaw.json", "utf8");
for (const [token, value] of Object.entries(plan.values)) {
  config = config.replace(`"\${${token}}"`, () => JSON.stringify(value));
}
if (/\$\{(PLUGINS_JSON|TOOLS_ALSO_ALLOW_JSON|WA_[A-Z_]+_JSON)\}/.test(config)) {
  throw new Error("openclaw.json placeholders were not all expanded");
}
if (plan.admission) {
  mkdirSync(`${root}/plugins/agent-admission`, { recursive: true });
  for (const f of ["index.mjs", "package.json", "openclaw.plugin.json"]) {
    copyFileSync(`/config/admission-${f}`, `${root}/plugins/agent-admission/${f}`);
  }
}
console.log(JSON.stringify({ event: "sync-config", admission: plan.admission,
  bound_numbers: plan.counts.numbers, enabled_groups: plan.counts.groups }));
writeFileSync(`${root}/openclaw.json`, config);
chmodSync(`${root}/openclaw.json`, 0o600);
copyFileSync("/config/AGENTS.md", `${root}/workspace/AGENTS.md`);
chmodSync(`${root}/workspace/AGENTS.md`, 0o600);

// PILOT_STATE reflects the live pairing state, not a hardcoded guess: the
// WhatsApp session credentials are written by the login step and live on the
// PVC under credentials/, so their presence means pairing succeeded. A
// missing or unreadable credentials file means still pairing — never throw
// for this check alone. No phone number is written here.
const paired = (() => {
  try {
    return existsSync(`${root}/credentials/whatsapp/default/creds.json`);
  } catch {
    return false;
  }
})();
const whatsappState = paired ? "paired" : "pairing";
writeFileSync(
  `${root}/PILOT_STATE.txt`,
  [
    `whatsapp: ${whatsappState}`,
    `phone: ${paired ? "paired" : "none"}`,
    `plugin: installed, whatsapp: ${whatsappState}`,
    `admission: ${plan.admission ? "agent-admission plugin loaded (bindings present)" : "off (no whatsapp-bindings Secret)"}`,
    "managed-config: replaced from the Git ConfigMap on every start",
    "",
  ].join("\n"),
  { mode: 0o644 },
);

// The emptyDir root is not sticky. Mount this child at /tmp.
mkdirSync("/tmp-volume/gateway-tmp", { recursive: true });
chmodSync("/tmp-volume/gateway-tmp", 0o1777);
