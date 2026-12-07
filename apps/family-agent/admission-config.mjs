// Pure helpers for sync-config.mjs (M6b/M6c), unit-tested by
// test-admission-config.mjs. Same validation rules as whatsapp_bindings.py /
// router.py: E.164 numbers, Pocket ID usernames, group JIDs ending @g.us.
import { readFileSync } from "node:fs";

const E164 = /^\+[1-9][0-9]{6,14}$/;
const USERNAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const GROUP_ID = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const PLUGIN_DIR = "/home/node/.openclaw/plugins/agent-admission";
// Only included in tools.alsoAllow when the plugin is actually loaded.
export const HOUSEHOLD_TOOLS = [
  "household_memory_read",
  "household_memory_write",
  "household_memory_forget",
  "household_run_job",
];

export function normalise(number) {
  if (typeof number !== "string") return null;
  const n = number.replace(/@.*$/, "").replace(/[\s\-().]/g, "").replace(/^whatsapp:/, "");
  const e = n.startsWith("+") ? n : `+${n}`;
  return E164.test(e) ? e : null;
}

export function readBindings(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

export function parseBindings(data) {
  if (!data || typeof data !== "object" || data.version !== 1) return null;
  const seen = new Map();
  const dup = new Set();
  for (const [num, entry] of Object.entries(data.bindings || {})) {
    const e = normalise(num);
    const user = entry && typeof entry === "object" ? entry.username : null;
    if (!e || typeof user !== "string" || !USERNAME.test(user)) continue;
    if (seen.has(e) && seen.get(e) !== user) dup.add(e);
    seen.set(e, user);
  }
  for (const e of dup) seen.delete(e); // same rule as whatsapp_bindings.py
  const groups = {};
  for (const [jid, entry] of Object.entries(data.groups || {})) {
    if (!jid.endsWith("@g.us") || !entry || entry.enabled !== true) continue;
    if (typeof entry.id !== "string" || !GROUP_ID.test(entry.id)) continue;
    // Always @mention-gated: members who are not bound can be in these groups.
    groups[jid] = { requireMention: true };
  }
  return { numbers: [...seen.keys()].sort(), groups };
}

// Decision (Calum, 7 Dec 2026, t432u/t433u): anyone in a listed WhatsApp group
// can talk to the agent there (with an @mention); DMs stay limited to numbers
// Calum adds. So the Secret is valid with groups only, with numbers only, or
// both. Group senders who are not bound are served at the guest tier by the
// sidecar router (chat only); that is enforced downstream, not here.
//
// How OpenClaw 2026.12.1 (@openclaw/whatsapp 2026.12.1) expresses it, checked
// in its source and run against its resolvers (see WHATSAPP-BINDING.md):
//   channels.whatsapp.groups      = the group allowlist: only listed JIDs reach
//                                    group handling. An EMPTY map admits ALL
//                                    groups, so it must never be empty while
//                                    groupAllowFrom is set.
//   channels.whatsapp.groupAllowFrom = sender allowlist; "*" admits any sender
//                                    in a group that passed the check above.
// Hence: groups listed -> groupAllowFrom ["*"] scoped by the groups map;
// no groups listed -> groupPolicy "disabled" (group chats off at the base
// layer; the sidecar would ignore them anyway).
export function renderAdmission(allowFrom, data) {
  const parsed = parseBindings(data);
  const basePlugins = { allow: ["whatsapp"], entries: { browser: { enabled: false } } };
  const groupCount = parsed ? Object.keys(parsed.groups).length : 0;
  if (!parsed || (parsed.numbers.length === 0 && groupCount === 0)) {
    return { admission: false, counts: { numbers: 0, groups: 0 }, values: {
      PLUGINS_JSON: basePlugins,
      TOOLS_ALSO_ALLOW_JSON: [],
      WA_ALLOW_FROM_JSON: [allowFrom],
      WA_GROUP_POLICY_JSON: "allowlist",
      WA_GROUP_ALLOW_FROM_JSON: [],
      WA_GROUPS_JSON: {},
    } };
  }
  const numbers = [...new Set(parsed.numbers)].sort();
  const allow = [...new Set([allowFrom, ...numbers])];
  const open = groupCount > 0;
  return { admission: true, counts: { numbers: numbers.length, groups: groupCount },
    values: {
      PLUGINS_JSON: {
        allow: ["whatsapp", "agent-admission"],
        load: { paths: [PLUGIN_DIR] },
        entries: { browser: { enabled: false },
                   "agent-admission": { enabled: true, hooks: { allowConversationAccess: true } } },
      },
      TOOLS_ALSO_ALLOW_JSON: HOUSEHOLD_TOOLS,
      WA_ALLOW_FROM_JSON: allow,
      WA_GROUP_POLICY_JSON: open ? "allowlist" : "disabled",
      WA_GROUP_ALLOW_FROM_JSON: open ? ["*"] : [],
      WA_GROUPS_JSON: parsed.groups,
    } };
}
