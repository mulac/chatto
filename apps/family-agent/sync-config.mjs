// Replace the Git-managed files on every start. The upstream template copies
// them only when missing, so a later ConfigMap edit would never reach an
// existing PVC. Credentials, sessions, and the rest of the workspace are left
// in place. OPENCLAW_CONFIG_READONLY is not set; pairing still has to be
// tested before that switch.
import { chmodSync, copyFileSync, mkdirSync, writeFileSync } from "node:fs";

const root = "/home/node/.openclaw";
mkdirSync(root, { recursive: true });
mkdirSync(`${root}/workspace`, { recursive: true });
mkdirSync(`${root}/.cache`, { recursive: true });
mkdirSync(`${root}/.config`, { recursive: true });

copyFileSync("/config/openclaw.json", `${root}/openclaw.json`);
chmodSync(`${root}/openclaw.json`, 0o600);
copyFileSync("/config/AGENTS.md", `${root}/workspace/AGENTS.md`);
chmodSync(`${root}/workspace/AGENTS.md`, 0o600);

writeFileSync(
  `${root}/PILOT_STATE.txt`,
  [
    "whatsapp: unpaired",
    "phone: none",
    "plugin: installed, whatsapp: unpaired",
    "managed-config: replaced from the Git ConfigMap on every start",
    "",
  ].join("\n"),
  { mode: 0o644 },
);

// The emptyDir root is not sticky. Mount this child at /tmp.
mkdirSync("/tmp-volume/gateway-tmp", { recursive: true });
chmodSync("/tmp-volume/gateway-tmp", 0o1777);
