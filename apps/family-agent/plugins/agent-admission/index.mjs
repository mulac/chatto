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

export default {
  id: "agent-admission",
  name: "Agent admission (M6b)",
  description: "Fail-closed WhatsApp admission via the agent-gateway sidecar",
  register(api) {
    api.on("before_dispatch", async (event, ctx) => {
      try { return await decide(event, ctx); } catch { return DENY; }
    }, { timeoutMs: HOOK_TIMEOUT_MS });
    api.on("before_agent_run", async (event) => agentRunGate(event));
  },
};
