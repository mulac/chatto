# Hestia Pocket ID activation (staged, not applied)

Review only. Nothing here is referenced by `apps/property/kustomization.yaml`, so Flux
does not apply it. Merging this PR changes no workload. Current production stays on
`sha-ad1a2fc` with `HESTIA_AUTH` unset (legacy, no login).

## What is prepared outside Git

Pocket ID (`https://id.tail1bf2c0.ts.net`, v2.19.3), prepared 29 Dec 2026:

| Item | Value |
|---|---|
| Group | `Hestia-users`, id `442c1fd0-416a-48d1-af52-27282ffaf9df` (the app requires this exact group name in the `groups` claim) |
| Group members | Calum only, subject `af5a171d-0545-4bb2-bf29-acb81dc6afba` |
| OIDC client | id `hestia`, confidential, PKCE on, `requiresReauthentication=true`, consent not skipped, group-restricted to `Hestia-users` |
| Callback | `https://property.tail1bf2c0.ts.net/auth/callback` only; no logout callback (Hestia logout is local) |
| Secret | `property/hestia-oidc`, keys `client-id`, `client-secret`, created out of band, not in Git or Flux |

No Pocket ID API key was created for invitations. Pocket ID v2.19.3 API keys carry the
owner's full role and cannot be scoped to `users:write`.

## Files

- `api-oidc-patch.yaml`: adds `HESTIA_AUTH=oidc`, `HESTIA_ORIGIN`, `HESTIA_ISSUER`,
  `HESTIA_CLIENT_ID` and `HESTIA_CLIENT_SECRET` (from `hestia-oidc`) to the API container.
- `nightly-backup-oidc-patch.yaml`: sets `HESTIA_AUTH=oidc` on the nightly backup so an
  empty member inventory fails the backup.

The optional invitation bridge is not wired. It needs the private mTLS gateway,
onboarding workers and their Secrets, which are not deployed (see draft #175).

## Gates before these patches may be referenced by kustomization

1. A reviewed Hestia release whose image contains the #68 auth code, pinned by digest on
   all three property workloads, with the member-aware nightly backup command.
   Candidate image that contains the code: `sha-c9a86c947460032c805335d5e3bc9c4408f1c80a`
   (`sha256:99f252c40953d8ff3effc566313dfe8316befda513592cd9d6b56108ddc4e863`). The current
   `main` head `76f85e9` has no published image yet.
2. The member-aware backup checks pass, including the #174 pre-deploy gate review
   findings (member databases staged and verified, fresh cutover receipt).
3. Calum privately confirms sole ownership of the legacy household records, then the
   offline one-time assignment (`python -m app.assign_legacy`) maps them to his subject.
   Legacy records are never assigned automatically.
4. Returning login and invitations need `/join/hestia/` on the issuer origin, which is
   not routed yet. Decide that separately; no new ingress is added here.
5. Calum reviews and merges the activation change himself.

Render for review without changing the cluster: apply the two patches to
`kubectl kustomize apps/property` with a strategic-merge tool.
