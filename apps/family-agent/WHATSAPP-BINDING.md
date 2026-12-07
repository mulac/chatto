# WhatsApp identity binding (design doc v2 gap 4, B5)

**Problem.** A WhatsApp message carries a phone number. Grants, memory and signed user tokens are keyed by the **Pocket ID username**. Something has to map one to the other, and that mapping has to be impossible to claim from WhatsApp itself.

**Decision.**
- **Source of truth.** The Secret `family-agent/whatsapp-bindings`, key `bindings.json`.
  - Calum creates it out of band after checking the person, in person or on a call.
  - It is never stored in Git (phone numbers are personal data) and never self-service.
  - No message, command or tool call can add, change or claim a binding.
- **Namespace.** The Secret lives in `family-agent`, beside the existing `whatsapp-allowlist`, because that is where the WhatsApp gateway (OpenClaw) runs. The design doc's `agent-identity` namespace does not exist; homelab#6 will be amended to match.
- **Lookup.** The gateway takes the verified sender from OpenClaw's inbound event and resolves it with `whatsapp_bindings.resolve()`. Only then does it mint a user token (`apps/agents/idtoken.py`, `chan="whatsapp"`, `sub`=username).
- **Unknown sender.** In a DM: no token, no tools, no memory, at most a fixed "this number isn't registered" reply. In a listed group: served as a guest, chat only (see "Groups" below).
- **Allowlist.** OpenClaw's `channels.whatsapp.allowFrom` becomes a derived view (`whatsapp_bindings.allowlist()`), so there is one list to maintain, not two. Until M5 wires this up, `whatsapp-allowlist` stays as it is.
- **Logs.** Logs carry `redact(number)`, never the number.

**Rules** (enforced in `whatsapp_bindings.py`, tested in `test-whatsapp-bindings.py`):
- **Numbers.** E.164 only. WhatsApp JIDs (`447…@s.whatsapp.net`), spaces and punctuation are normalised.
- **Usernames.** Must be Pocket ID usernames (lower-case, no `@`), the same rule as the token `sub`.
- **One username, many numbers** is allowed. **One number, many usernames** is not: conflicting entries are both dropped.
- **Bad file.** A missing, unreadable or malformed file means no bindings, so every sender is unknown (fail closed).

## Groups (decision 7 Dec 2026)

Anyone in a WhatsApp group that Calum lists can talk to the agent in that group (with an @mention). Talking to it privately still needs a number Calum adds.

| Sender | In a listed group | DM |
|---|---|---|
| Bound number | own tier (`homelab-admins` = admin, `family` = trusted, `chat` = guest) | own tier |
| Unbound number | **guest** (chat only; no `household_memory_*`, no `household_run_job`) | fixed "not registered" reply |
| Anyone, group not listed | dropped | n/a |

- A `bindings.json` with only `groups` (no `bindings`) is valid and turns admission on. A file with neither a usable binding nor a usable group, or a malformed one, leaves admission off (the previous behaviour: Calum's `whatsapp-allowlist` number only, no plugin).
- **Guest enforcement.** The sidecar signs an unbound group sender's task with tier `guest`. The household agent's `tier_tools.guest` is `["echo"]`, so every `memory.*` and `exec.sandboxed` call is refused per call ("not allowed for tier 'guest'"). The token subject is `wa-guest-<16 hex>` (keyed hash; the number is not recoverable), there is no `uid`, no Pocket ID lookup, and the member's text is not published to the bus. A bound username that starts with `wa-guest-` is ignored so nobody can pose as a guest subject.
- **Calum's own number.** A groups-only Secret does not bind Calum. In the group he is then a guest, and his DMs get the "not registered" reply because the plugin is on. Bind his number (username, `uid`, tier) to use the household tools and DMs.
- **Every listed group is @mention-gated.** `require_mention: false` in the Secret is ignored, because members who are not bound are in these groups.

How OpenClaw 2026.12.1 (`@openclaw/whatsapp` 2026.12.1) expresses this, read from its source and run against its own resolvers (`/workspace/takeover-audit/wa-groups-evidence/`):
- `channels.whatsapp.groups` is the group allowlist. Only listed JIDs reach group handling. **An empty map admits all groups.**
- `channels.whatsapp.groupAllowFrom` is the sender allowlist. `"*"` admits any sender in a group that passed the check above.
- So with groups listed: `groupPolicy: "allowlist"`, `groupAllowFrom: ["*"]`, `groups: {<jid>: {requireMention: true}}`. With no group listed the rendered policy is `groupPolicy: "disabled"`, because `["*"]` plus an empty map would admit every group.
- `allowFrom` (DMs) is unchanged: Calum's `whatsapp-allowlist` number plus bound numbers.
- Base layer only. If the plugin failed to load, a stranger in a listed group would reach the model, whose tools are the minimal profile and whose household tools are not registered (the turn fails, so no reply). The plugin remains the real gate.

## Calum: create or update the binding

Write the file in an editor on your own machine; don't type numbers into a shell command:

```json
{"version": 1,
 "bindings": {
   "+447700900123": {"username": "calum", "uid": "<Pocket ID user id>", "tier": "admin"},
   "+447700900456": {"username": "karen", "tier": "family"}},
 "groups": {
   "<group id>@g.us": {"id": "family", "enabled": true}}}
```

- `username`: the Pocket ID username (required).
- `uid`: the Pocket ID user id (optional). It is the stable key for memory (`users/<uid>/`) and for the group lookup. Without it, the username is used.
- `tier`: an optional fallback (`admin | trusted | family | guest`). It applies only when the Pocket ID lookup is not configured or fails. A tier from Pocket ID groups always wins, and a failed lookup never raises a tier above a cached one.
- `groups`: the WhatsApp groups the agent serves. `id` names the group's shared memory (`group/wa-g-<id>/`). A group that is missing or has `enabled: false` is ignored completely. Everyone in a listed group can chat with the agent there; only bound members get more than chat.
- `bindings` may be empty or absent when `groups` has at least one group.

For the groups-only Secret, `/workspace/homelab/family-agent/create-bindings.sh` builds it from the group ID saved in `/workspace/takeover-audit/wa-group-jid.txt` and restarts the agent.

Create the Secret from it, then delete the local file:

```
kubectl -n family-agent create secret generic whatsapp-bindings --from-file=bindings.json=./bindings.json && shred -u ./bindings.json
```

To update an existing binding:

```
kubectl -n family-agent create secret generic whatsapp-bindings --from-file=bindings.json=./bindings.json --dry-run=client -o yaml | kubectl apply -f - && shred -u ./bindings.json
```

**Unbinding.** Remove the line and update the Secret. The pod picks the change up on its next read (M5 re-reads the mounted file, with no restart needed).

## How it is wired (M6b)

- The Secret is mounted (optional) at `/secrets/whatsapp-bindings` in the agent-gateway sidecar and re-read on every `/admit`. No restart is needed.
- The OpenClaw plugin `plugins/agent-admission` (before_dispatch) posts `{chan, sender, group, message_id, text}` to the sidecar on loopback. The sidecar decides:

| Case | Result |
|---|---|
| DM from a bound number | admit (uid, tier, no group) |
| DM from an unknown number | fixed "not registered" reply |
| Group not listed or not enabled | ignore (nothing sent) |
| Unbound sender in an enabled group | admit as **guest** (chat only), no uid, group memory id |
| Bound sender in an enabled group | admit with that sender's uid/tier plus the group's memory id |

- Tier = highest of Pocket ID groups via `tiers.json`, using the existing groups only (`homelab-admins` -> admin, `family` -> trusted, `chat` -> guest; anything else is also guest). Do not create new Pocket ID groups.
- The lookup uses Secret `pocket-id-api-key` (key `api-key`) when present. Otherwise it falls back to the binding's `tier`.
- Admitted text from bound members is published to INBOUND `in.whatsapp.<username>` (guests' text is not). The stream is encrypted at rest, kept for 7 days, and the text is never logged.
- Agent tasks go to `agent.household.inbox` with a gateway-signed token carrying `uid`, `tier` and `grp`. The household agent enforces that sender's tier on every message.
- The plugin fails closed: on error, timeout or the sidecar being down it sends a DM refusal or ignores a group message. Because a plugin that fails to *load* fails open, the WhatsApp `dmPolicy`/`groupPolicy` allowlists stay as the base layer, derived from the same Secret (see "Groups").
- The plugin loads automatically when the bindings Secret exists (M6d: `sync-config.mjs` + `admission-config.mjs`). Without the Secret the rendered config is byte-for-byte the previous behaviour, apart from the inert household tool allow entries.
- Every listed group is @mention-gated (`requireMention: true`); `require_mention` in the Secret no longer changes that.

## Household tools (M6c)

The same plugin registers four tools for the OpenClaw model: `household_memory_read`, `household_memory_write`, `household_memory_forget` and `household_run_job`. Each call posts `{sender, group, type, payload, trust}` to the sidecar's `/task`:
- `sender` is OpenClaw's host-provided `requesterSenderId` and `group` is `nativeChannelId`. Neither comes from tool arguments.
- The sidecar uses the latest live admission (10 min) for that sender in that chat and signs the task as that person (uid/tier/grp). A DM admission never opens a group.
- Trust is `trusted` for a person's turn and `untrusted` for a host-internal wake.
- Tier rules and the job-runner checks apply downstream. A family member's `household_run_job` is refused with "not allowed for tier 'family'".

To make the tools visible, `openclaw.json` needs all of the following:
- `plugins.allow` includes `agent-admission`;
- `tools.alsoAllow` lists the four names;
- `group:plugins` is removed from `tools.deny`;
- `tools.toolSearch.exclude` contains `{"source": "openclaw", "name": "household_*"}`, or the tools are only reachable through tool search.

The manifest declares `contracts.tools`. All of this was tested on a throwaway OpenClaw instance, where the model saw the four tools and its call reached `/task` with the host sender.

