// node test-admission-config.mjs — synthetic numbers (Ofcom drama range).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalise, parseBindings, renderAdmission } from "./admission-config.mjs";
assert.equal(normalise("447700900001@s.whatsapp.net"), "+447700900001");
assert.equal(normalise("+44 7700 900001"), "+447700900001");
assert.equal(normalise("nonsense"), null);
const off = renderAdmission("+447700900123", null);
assert.equal(off.admission, false);
assert.deepEqual(off.values.PLUGINS_JSON, { allow: ["whatsapp"], entries: { browser: { enabled: false } } });
assert.deepEqual(off.values.TOOLS_ALSO_ALLOW_JSON, []);
assert.deepEqual(off.values.WA_ALLOW_FROM_JSON, ["+447700900123"]);
assert.equal(off.values.WA_GROUP_POLICY_JSON, "allowlist");
assert.deepEqual(off.values.WA_GROUP_ALLOW_FROM_JSON, []);
assert.deepEqual(off.values.WA_GROUPS_JSON, {});
assert.equal(renderAdmission("+447700900123", { version: 2, bindings: {} }).admission, false);
const data = { version: 1, bindings: {
  "+447700900001": { username: "calum" }, "447700900002": { username: "karen" },
  "+447700900005": { username: "a" }, "447700900005": { username: "b" }, "+44123": { username: "x" },
  "+447700900006": { username: "BAD" } },
  groups: { "1203@g.us": { id: "family", enabled: true }, "1209@g.us": { id: "quiet", enabled: true, require_mention: false },
            "1208@g.us": { id: "off", enabled: false }, "notgroup": { id: "x", enabled: true } } };
assert.deepEqual(parseBindings(data).numbers, ["+447700900001", "+447700900002"]);
const on = renderAdmission("+447700900001", data);
assert.equal(on.admission, true);
assert.deepEqual(on.values.WA_ALLOW_FROM_JSON, ["+447700900001", "+447700900002"]);
// groups listed -> sender allowlist "*" scoped by the groups map; every group is @mention-gated
assert.equal(on.values.WA_GROUP_POLICY_JSON, "allowlist");
assert.deepEqual(on.values.WA_GROUP_ALLOW_FROM_JSON, ["*"]);
assert.deepEqual(on.values.WA_GROUPS_JSON, { "1203@g.us": { requireMention: true }, "1209@g.us": { requireMention: true } });
assert.deepEqual(on.values.PLUGINS_JSON.allow, ["whatsapp", "agent-admission"]);
assert.deepEqual(on.values.TOOLS_ALSO_ALLOW_JSON, [
  "household_memory_read", "household_memory_write",
  "household_memory_forget", "household_run_job",
]);

// --- groups-only Secret (decision 7 Dec 2026): valid with ZERO number bindings, admission ON
const groupsOnly = { version: 1, groups: { "1203@g.us": { id: "family", enabled: true } } };
assert.deepEqual(parseBindings(groupsOnly).numbers, []);
const g = renderAdmission("+447700900001", groupsOnly);
assert.equal(g.admission, true);
assert.deepEqual(g.counts, { numbers: 0, groups: 1 });
assert.deepEqual(g.values.PLUGINS_JSON.allow, ["whatsapp", "agent-admission"]);
assert.deepEqual(g.values.TOOLS_ALSO_ALLOW_JSON, [
  "household_memory_read", "household_memory_write",
  "household_memory_forget", "household_run_job",
]);
// DMs stay limited to Calum's existing allowlist number: nobody new from a groups-only Secret
assert.deepEqual(g.values.WA_ALLOW_FROM_JSON, ["+447700900001"]);
assert.equal(g.values.WA_GROUP_POLICY_JSON, "allowlist");
assert.deepEqual(g.values.WA_GROUP_ALLOW_FROM_JSON, ["*"]);
assert.deepEqual(g.values.WA_GROUPS_JSON, { "1203@g.us": { requireMention: true } });
// require_mention:false in the Secret is ignored: unbound members are in these groups
const noMention = renderAdmission("+447700900001", { version: 1, groups: { "1203@g.us": { id: "family", enabled: true, require_mention: false } } });
assert.equal(noMention.values.WA_GROUPS_JSON["1203@g.us"].requireMention, true);

// --- unlisted groups: the "*" sender allowlist is NEVER emitted with an empty groups map
// (OpenClaw 2026.12.1: an empty map admits ALL groups). Disabled/invalid groups do not count.
const dis = { version: 1, groups: { "1208@g.us": { id: "off", enabled: false }, "x": { id: "x", enabled: true }, "1210@g.us": { id: "Bad Id", enabled: true } } };
assert.equal(renderAdmission("+447700900001", dis).admission, false);          // nothing usable -> admission off
const numsOnly = renderAdmission("+447700900001", { version: 1, bindings: { "+447700900002": { username: "karen" } }, groups: dis.groups });
assert.equal(numsOnly.admission, true);
assert.equal(numsOnly.values.WA_GROUP_POLICY_JSON, "disabled");                // numbers only: group chats off
assert.deepEqual(numsOnly.values.WA_GROUP_ALLOW_FROM_JSON, []);
assert.deepEqual(numsOnly.values.WA_GROUPS_JSON, {});
assert.deepEqual(numsOnly.values.WA_ALLOW_FROM_JSON, ["+447700900001", "+447700900002"]);
for (const plan of [off, on, g, numsOnly]) {                                    // invariant for every plan
  if (plan.values.WA_GROUP_ALLOW_FROM_JSON.includes("*")) {
    assert.ok(Object.keys(plan.values.WA_GROUPS_JSON).length > 0);
    assert.equal(plan.values.WA_GROUP_POLICY_JSON, "allowlist");
    assert.ok(!Object.hasOwn(plan.values.WA_GROUPS_JSON, "*"));
  }
}

// --- fail closed on a malformed Secret: previous behaviour (Calum's number only, no plugin)
for (const bad of [null, undefined, "x", 7, [], {}, { version: 2, groups: groupsOnly.groups },
                   { version: 1 }, { version: 1, groups: "nope" }, { version: 1, bindings: "nope", groups: [] },
                   { version: 1, groups: { "1203@g.us": "yes" } },
                   { version: 1, groups: { "1203@g.us": { id: "family", enabled: "true" } } }]) {
  const r = renderAdmission("+447700900001", bad);
  assert.equal(r.admission, false, JSON.stringify(bad));
  assert.deepEqual(r.values.WA_ALLOW_FROM_JSON, ["+447700900001"]);
  assert.deepEqual(r.values.WA_GROUP_ALLOW_FROM_JSON, []);
  assert.deepEqual(r.values.TOOLS_ALSO_ALLOW_JSON, []);
  assert.deepEqual(r.values.PLUGINS_JSON.allow, ["whatsapp"]);
}

// every placeholder in openclaw.json is one renderAdmission fills
const cfg = readFileSync(new URL("./openclaw.json", import.meta.url), "utf8");
const tokens = [...cfg.matchAll(/"\$\{([A-Z_]+_JSON)\}"/g)].map((m) => m[1]).sort();
assert.deepEqual(tokens, Object.keys(on.values).sort());
console.log("admission-config: all tests passed");
