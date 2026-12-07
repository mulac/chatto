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
assert.deepEqual(on.values.WA_GROUP_ALLOW_FROM_JSON, ["+447700900001", "+447700900002"]);
assert.deepEqual(on.values.WA_GROUPS_JSON, { "1203@g.us": { requireMention: true }, "1209@g.us": { requireMention: false } });
assert.deepEqual(on.values.PLUGINS_JSON.allow, ["whatsapp", "agent-admission"]);
assert.deepEqual(on.values.TOOLS_ALSO_ALLOW_JSON, [
  "household_memory_read", "household_memory_write",
  "household_memory_forget", "household_run_job",
]);
// every placeholder in openclaw.json is one renderAdmission fills
const cfg = readFileSync(new URL("./openclaw.json", import.meta.url), "utf8");
const tokens = [...cfg.matchAll(/"\$\{([A-Z_]+_JSON)\}"/g)].map((m) => m[1]).sort();
assert.deepEqual(tokens, Object.keys(on.values).sort());
console.log("admission-config: all tests passed");
