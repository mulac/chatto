// Replace the Git-managed files on every start. The upstream template copies
// them only when missing, so a later ConfigMap edit would never reach an
// existing PVC. Credentials, sessions, and the rest of the workspace are left
// in place. OPENCLAW_CONFIG_READONLY is not set; pairing still has to be
// tested before that switch.
import { chmodSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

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

writeFileSync(
  `${root}/PILOT_STATE.txt`,
  [
    "whatsapp: pairing",
    "phone: none",
    "plugin: installed, whatsapp: pairing",
    "managed-config: replaced from the Git ConfigMap on every start",
    "",
  ].join("\n"),
  { mode: 0o644 },
);

// The emptyDir root is not sticky. Mount this child at /tmp.
mkdirSync("/tmp-volume/gateway-tmp", { recursive: true });
chmodSync("/tmp-volume/gateway-tmp", 0o1777);
