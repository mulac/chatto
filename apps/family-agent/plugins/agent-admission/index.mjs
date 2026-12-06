// agent-admission (M6b): fail-closed WhatsApp admission via the agent-gateway
// sidecar on loopback. For every inbound message on a gated channel it POSTs
// {chan, sender, group, message_id, text} to /admit and:
//   admit  -> continue (the agent runs; the sidecar holds uid/tier/grp)
//   reply  -> handled with the fixed reply (unknown sender in a DM)
//   ignore -> handled with no text (nothing is sent: unknown sender in a
//             group, group not enabled)
// Any error, non-2xx, malformed answer or timeout -> handled refusal.
// OpenClaw treats before_dispatch as fail-OPEN on throw/timeout, so this
// handler never throws and has its own deadline below the hook timeout.
// before_agent_run is a second, in-process gate (fail-closed by default):
// a gated-channel run whose sender was not admitted recently is blocked.
// The plugin never logs message text or sender ids.
const GATEWAY = process.env.AGENT_GATEWAY_URL || "http://127.0.0.1:18790";
const CHANNELS = new Set((process.env.ADMISSION_CHANNELS || "whatsapp").split(",").map((s) => s.trim()).filter(Boolean));
const DEADLINE_MS = Number(process.env.ADMISSION_DEADLINE_MS || 2500);
const HOOK_TIMEOUT_MS = DEADLINE_MS + 1500;
const ADMITTED_TTL_MS = 10 * 60 * 1000;
const REFUSAL = "Sorry, I can't take messages right now. Please try again later.";
const DENY = { handled: true, text: REFUSAL };
const IGNORE = { handled: true };
const admitted = new Map(); // senderId -> expiry (ms)

function remember(sender) {
  const now = Date.now();
  for (const [k, exp] of admitted) if (exp < now) admitted.delete(k);
  admitted.set(sender, now + ADMITTED_TTL_MS);
}

export async function decide(event, ctx, fetchImpl = fetch) {
  const chan = event.channel || ctx?.channelId;
  if (!CHANNELS.has(chan)) return undefined; // not ours (chatto-web has its own path)
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), DEADLINE_MS);
  try {
    const sender = event.senderId || ctx?.senderId || "";
    const group = event.isGroup ? (ctx?.conversationId || "") : null;
    const r = await fetchImpl(`${GATEWAY}/admit`, {
      method: "POST", signal: ac.signal, headers: { "content-type": "application/json" },
      body: JSON.stringify({ chan: "whatsapp", sender, group,
                             message_id: event.messageId || ctx?.messageId || "",
                             text: event.content ?? "" }),
    });
    if (!r.ok) return DENY;
    const v = await r.json();
    if (v && v.admit === true) { remember(sender); return undefined; }
    if (v && v.action === "reply" && !group && typeof v.reply === "string") return { handled: true, text: v.reply };
    if (v && v.action === "ignore") return IGNORE;
    return group ? IGNORE : DENY;
  } catch {
    return event.isGroup ? IGNORE : DENY;
  } finally {
    clearTimeout(timer);
  }
}

export function agentRunGate(event) {
  if (!CHANNELS.has(event.channelId)) return { outcome: "pass" };
  const exp = admitted.get(event.senderId || "");
  if (exp && exp >= Date.now()) return { outcome: "pass" };
  return { outcome: "block", reason: "sender not admitted", message: REFUSAL };
}

// ---- M6c household tools -------------------------------------------------
// The model in OpenClaw gets these tools only on a gated channel turn with a
// host-provided sender. The sidecar maps (sender, chat) to the latest live
// admission and signs the task as that sender (uid/tier/grp), so the model
// can never act as anyone else and every tier check happens downstream.
const JOB_IMAGE = process.env.HOUSEHOLD_JOB_IMAGE ||
  "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7";
const TOOL_WAIT_S = { "exec.sandboxed": 300 };
const SCOPE = { type: "string", enum: ["private", "group"],
  description: "private = only this person; group = everyone in this WhatsApp group" };
const KEY = { type: "string", pattern: "^[a-z0-9][a-z0-9._-]{0,62}$", description: "short note name" };
export const TOOL_SPECS = [
  { name: "household_memory_read", type: "memory.read", label: "Read memory",
    description: "Read a saved note for the person you are talking to (or this group).",
    parameters: { type: "object", properties: { scope: SCOPE, key: KEY }, required: ["key"], additionalProperties: false } },
  { name: "household_memory_write", type: "memory.write", label: "Save memory",
    description: "Save or replace a note for the person you are talking to (or this group).",
    parameters: { type: "object", properties: { scope: SCOPE, key: KEY, value: { type: "string", maxLength: 4000 } },
                  required: ["key", "value"], additionalProperties: false } },
  { name: "household_memory_forget", type: "memory.forget", label: "Forget memory",
    description: "Delete a saved note.",
    parameters: { type: "object", properties: { scope: SCOPE, key: KEY }, required: ["key"], additionalProperties: false } },
  { name: "household_run_job", type: "exec.sandboxed", label: "Run sandboxed job",
    description: "Run a shell command in an isolated, network-less sandbox (gVisor) and return its output. Only for admin/trusted members.",
    parameters: { type: "object", properties: { command: { type: "string", maxLength: 4000 },
                  timeout: { type: "integer", minimum: 1, maximum: 600 } },
                  required: ["command"], additionalProperties: false } },
];

export function trustFor(ctx) {
  // A turn woken by the host itself (e.g. a background completion) is not a
  // person's message: untrusted, so writes need a confirmation downstream.
  return ctx?.inputProvenance?.kind === "internal_system" ? "untrusted" : "trusted";
}

export function makeTools(ctx, fetchImpl = fetch) {
  const chan = ctx?.messageChannel;
  const sender = ctx?.requesterSenderId;
  if (!CHANNELS.has(chan) || !sender) return null;
  const chat = ctx.nativeChannelId || null;
  return TOOL_SPECS.map((spec) => ({
    name: spec.name, label: spec.label, description: spec.description, parameters: spec.parameters,
    async execute(_id, params, signal) {
      const payload = spec.type === "exec.sandboxed"
        ? { image: JOB_IMAGE, command: params.command, timeout: params.timeout || 60 }
        : { ...params };
      const wait = TOOL_WAIT_S[spec.type] || 30;
      const r = await fetchImpl(`${GATEWAY}/task`, {
        method: "POST", signal, headers: { "content-type": "application/json" },
        body: JSON.stringify({ sender, group: chat, type: spec.type, payload,
                               trust: trustFor(ctx), wait }),
      });
      const v = await r.json().catch(() => ({}));
      if (!r.ok || v.status !== "ok") throw new Error(v.error || `refused (${r.status})`);
      return { content: [{ type: "text", text: JSON.stringify(v.result ?? {}) }],
               details: { status: v.status, tier: v.tier ?? null } };
    },
  }));
}

export default {
  id: "agent-admission",
  name: "Agent admission (M6b)",
  description: "Fail-closed WhatsApp admission via the agent-gateway sidecar",
  register(api) {
    api.on("before_dispatch", async (event, ctx) => {
      try { return await decide(event, ctx); } catch { return DENY; }
    }, { timeoutMs: HOOK_TIMEOUT_MS });
    api.on("before_agent_run", async (event) => agentRunGate(event));
    if (process.env.HOUSEHOLD_TOOLS !== "0") {
      api.registerTool((ctx) => makeTools(ctx), { names: TOOL_SPECS.map((t) => t.name),
        promptGuidance: "household_* tools act as the person who sent the current message, with their permissions. Use scope=group only in a group chat." });
    }
  },
};
