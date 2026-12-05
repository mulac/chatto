# WhatsApp identity binding (design doc v2 gap 4, B5)

**Problem.** A WhatsApp message carries a phone number. Grants, memory and signed user tokens are keyed by the **Pocket ID username**. Something has to map one to the other, and that mapping has to be impossible to claim from WhatsApp itself.

**Decision.**
- **Source of truth.** The Secret `family-agent/whatsapp-bindings`, key `bindings.json`.
  - Calum creates it out of band after checking the person, in person or on a call.
  - It is never stored in Git (phone numbers are personal data) and never self-service.
  - No message, command or tool call can add, change or claim a binding.
- **Namespace.** The Secret lives in `family-agent`, beside the existing `whatsapp-allowlist`, because that is where the WhatsApp gateway (OpenClaw) runs. The design doc's `agent-identity` namespace does not exist; homelab#6 will be amended to match.
- **Lookup.** The gateway takes the verified sender from OpenClaw's inbound event and resolves it with `whatsapp_bindings.resolve()`. Only then does it mint a user token (`apps/agents/idtoken.py`, `chan="whatsapp"`, `sub`=username).
- **Unknown sender.** No token, no tools, no memory. At most a fixed "this number isn't registered" reply.
- **Allowlist.** OpenClaw's `channels.whatsapp.allowFrom` becomes a derived view (`whatsapp_bindings.allowlist()`), so there is one list to maintain, not two. Until M5 wires this up, `whatsapp-allowlist` stays as it is.
- **Logs.** Logs carry `redact(number)`, never the number.

**Rules** (enforced in `whatsapp_bindings.py`, tested in `test-whatsapp-bindings.py`):
- **Numbers.** E.164 only. WhatsApp JIDs (`447…@s.whatsapp.net`), spaces and punctuation are normalised.
- **Usernames.** Must be Pocket ID usernames (lower-case, no `@`), the same rule as the token `sub`.
- **One username, many numbers** is allowed. **One number, many usernames** is not: conflicting entries are both dropped.
- **Bad file.** A missing, unreadable or malformed file means no bindings, so every sender is unknown (fail closed).

## Calum: create or update the binding

Write the file in an editor on your own machine; don't type numbers into a shell command:

```json
{"version": 1,
 "bindings": {"+447700900123": {"username": "calum"}}}
```

Create the Secret from it, then delete the local file:

```
kubectl -n family-agent create secret generic whatsapp-bindings --from-file=bindings.json=./bindings.json && shred -u ./bindings.json
```

To update an existing binding:

```
kubectl -n family-agent create secret generic whatsapp-bindings --from-file=bindings.json=./bindings.json --dry-run=client -o yaml | kubectl apply -f - && shred -u ./bindings.json
```

**Unbinding.** Remove the line and update the Secret. The pod picks the change up on its next read (M5 re-reads the mounted file, with no restart needed).

## Not wired yet

This PR adds only the resolver library, its tests and this procedure. **No pod mounts the Secret yet** and `family-agent.yaml` is unchanged, so the live Chatto/OpenClaw pod is not restarted. M5 will:
- mount the Secret (optional) at `/secrets/whatsapp-bindings` in the gateway path;
- mint tokens from `resolve()`;
- derive `allowFrom` from it;
- retire `whatsapp-allowlist`.

That change needs the gateway signing key from `apps/agents/README.md`, under "Identity keys".

## Questions for Calum

- **Who is bound, and to which username?** Family members and their tiers. The username for Calum is assumed to be `calum`, as in `gitops-grants.json`; please confirm.
- **Unknown sender behaviour.** Should an unknown sender get the fixed "not registered" reply, or silence? Silence is the default proposal: it does not confirm the number reaches anything.
