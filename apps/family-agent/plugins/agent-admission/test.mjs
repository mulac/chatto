// node test.mjs — offline tests for the admission decisions (synthetic data).
import assert from "node:assert/strict";
import { decide, agentRunGate } from "./index.mjs";
const ok = (o) => async () => ({ ok: true, json: async () => o });
const ev = (extra = {}) => ({ channel: "whatsapp", senderId: "+447700900001", messageId: "m1", content: "SYNTHETIC", ...extra });
const G = { conversationId: "1203@g.us" };
let sent;
const spy = async (url, init) => { sent = JSON.parse(init.body); return { ok: true, json: async () => ({ admit: true }) }; };

assert.equal(await decide(ev(), {}, spy), undefined);
assert.deepEqual(sent, { chan: "whatsapp", sender: "+447700900001", group: null, message_id: "m1", text: "SYNTHETIC" });
await decide(ev({ isGroup: true }), G, spy);
assert.equal(sent.group, "1203@g.us");
assert.equal(await decide(ev({ channel: "telegram" }), {}, async () => { throw new Error("must not call"); }), undefined);
assert.deepEqual(await decide(ev(), {}, ok({ admit: false, action: "reply", reply: "R" })), { handled: true, text: "R" });
assert.deepEqual(await decide(ev({ isGroup: true }), G, ok({ admit: false, action: "reply", reply: "R" })), { handled: true });
assert.deepEqual(await decide(ev({ isGroup: true }), G, ok({ admit: false, action: "ignore" })), { handled: true });
assert.equal((await decide(ev(), {}, ok({ weird: 1 }))).handled, true);
assert.equal((await decide(ev(), {}, async () => ({ ok: false }))).handled, true);
assert.equal((await decide(ev(), {}, async () => { throw new Error("ECONNREFUSED"); })).handled, true);
const hang = (url, init) => new Promise((_, rej) => init.signal.addEventListener("abort", () => rej(new Error("aborted"))));
const t0 = Date.now();
assert.equal((await decide(ev(), {}, hang)).handled, true);
assert.ok(Date.now() - t0 < 4000);
assert.deepEqual(agentRunGate({ channelId: "whatsapp", senderId: "+447700900001" }), { outcome: "pass" });
assert.equal(agentRunGate({ channelId: "whatsapp", senderId: "+447700900999" }).outcome, "block");
assert.equal(agentRunGate({ channelId: "web" }).outcome, "pass");
// Unbound member of a listed group (decision 7 Dec 2026): the sidecar admits them as guest;
// the plugin just passes the sender and the group through and lets them chat.
{
  const guestEv = ev({ isGroup: true, senderId: "+447700900888" });
  assert.equal(await decide(guestEv, G, ok({ admit: true, tier: "guest", group: true })), undefined);
  assert.equal(agentRunGate({ channelId: "whatsapp", senderId: "+447700900888" }).outcome, "pass");
  // a group the sidecar does not list, or a stranger's DM: nothing is sent (group) / fixed reply (DM)
  assert.deepEqual(await decide(guestEv, { conversationId: "999@g.us" }, ok({ admit: false, action: "ignore" })), { handled: true });
  assert.deepEqual(await decide(ev({ senderId: "+447700900777" }), {}, ok({ admit: false, action: "reply", reply: "R" })), { handled: true, text: "R" });
  // sidecar unreachable: a group sender is ignored, a DM is refused (fail closed)
  assert.deepEqual(await decide(guestEv, G, async () => { throw new Error("ECONNREFUSED"); }), { handled: true });
}
console.log("agent-admission: all tests passed");

// ---- M6c tools
import { makeTools, trustFor } from "./index.mjs";
assert.equal(makeTools({ messageChannel: "telegram", requesterSenderId: "+447700900001" }), null);
assert.equal(makeTools({ messageChannel: "whatsapp" }), null);
let posted;
const tools = makeTools({ messageChannel: "whatsapp", requesterSenderId: "+447700900002", nativeChannelId: "1203@g.us" },
  async (url, init) => { posted = JSON.parse(init.body); return { ok: true, status: 200, json: async () => ({ status: "ok", result: { value: "SYNTH" } }) }; });
assert.equal(tools.length, 4);
const read = tools.find((t) => t.name === "household_memory_read");
const out = await read.execute("c1", { scope: "group", key: "list" });
assert.deepEqual(posted, { sender: "+447700900002", group: "1203@g.us", type: "memory.read",
  payload: { scope: "group", key: "list" }, trust: "trusted", wait: 30 });
assert.equal(out.content[0].text, '{"value":"SYNTH"}');
const job = makeTools({ messageChannel: "whatsapp", requesterSenderId: "+447700900001" },
  async (url, init) => { posted = JSON.parse(init.body); return { ok: true, status: 200, json: async () => ({ status: "denied", error: "tool 'exec.sandboxed' is not allowed for tier 'family'" }) }; })
  .find((t) => t.name === "household_run_job");
await assert.rejects(job.execute("c2", { command: "id" }), /not allowed for tier/);
assert.equal(posted.type, "exec.sandboxed"); assert.equal(posted.payload.timeout, 60); assert.equal(posted.group, null);
assert.equal(trustFor({ inputProvenance: { kind: "internal_system" } }), "untrusted");
console.log("household tools: all tests passed");

// Guest sender: the tools are still offered, but every call goes through the sidecar, which
// signs it as the guest tier and the task agent refuses memory.* / exec.sandboxed (tier_tools).
{
  const refuse = async () => ({ ok: false, status: 403, json: async () => ({ status: "denied", error: "tool 'memory.write' is not allowed for tier 'guest'" }) });
  const gt = makeTools({ messageChannel: "whatsapp", requesterSenderId: "+447700900888", nativeChannelId: "1203@g.us" }, refuse);
  await assert.rejects(gt.find((t) => t.name === "household_memory_write").execute("c3", { key: "k", value: "v" }), /not allowed for tier 'guest'/);
  await assert.rejects(gt.find((t) => t.name === "household_run_job").execute("c4", { command: "id" }), /not allowed for tier 'guest'/);
}
console.log("guest household tools: all tests passed");
