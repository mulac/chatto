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
