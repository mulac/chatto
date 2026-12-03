// Replace the Git-managed files on every start. The upstream template copies
// them only when missing, so a later ConfigMap edit would never reach an
// existing PVC. Credentials, sessions, and the rest of the workspace are left
// in place. OPENCLAW_CONFIG_READONLY is not set; pairing still has to be
// tested before that switch.
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const root = "/home/node/.openclaw";
mkdirSync(root, { recursive: true });
mkdirSync(`${root}/workspace`, { recursive: true });
mkdirSync(`${root}/.cache`, { recursive: true });
mkdirSync(`${root}/.config`, { recursive: true });

const allowFrom = process.env.WHATSAPP_ALLOW_FROM;
if (!allowFrom) {
  throw new Error("WHATSAPP_ALLOW_FROM is not set; create Secret family-agent/whatsapp-allowlist first");
}
const config = readFileSync("/config/openclaw.json", "utf8").replace(
  "${WHATSAPP_ALLOW_FROM}",
  () => allowFrom,
);
if (config.includes("${WHATSAPP_ALLOW_FROM}")) {
  throw new Error("WHATSAPP_ALLOW_FROM was not expanded in openclaw.json");
}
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
    "managed-config: replaced from the Git ConfigMap on every start",
    "",
  ].join("\n"),
  { mode: 0o644 },
);

// The emptyDir root is not sticky. Mount this child at /tmp.
mkdirSync("/tmp-volume/gateway-tmp", { recursive: true });
chmodSync("/tmp-volume/gateway-tmp", 0o1777);
