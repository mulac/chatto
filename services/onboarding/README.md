# App-branded Pocket ID onboarding

One implementation, one fixed app policy per instance. The same template, script, responsive layout and passkey endpoints serve different apps. Branding is private input. Nothing here creates an ingress, deploys an image, provisions an account or enables signup. The factory is inert unless JOIN_ENABLED=1. Hestia is the first integration. Alpholio is a disposable example only.

## Configuration after separate approval

Use Docker with BuildKit in this directory. In managed builds an optional CA bundle may be mounted via --secret id=build_ca,src=/etc/ssl/certs/ca-certificates.crt. Run a single worker for each role. Both share one durable SQLite file on a private writable local filesystem supporting locking. Do not share credentials between roles or applications.

| Setting | Hestia | Example only |
|---|---|---|
| JOIN_APP | hestia | alpholio |
| JOIN_ISSUER | https://id.tail1bf2c0.ts.net | same issuer |
| JOIN_DESTINATION | https://property.tail1bf2c0.ts.net | https://portfolio.example |
| JOIN_GROUP_NAME | Hestia-users | Alpholio-users |
| JOIN_GROUP_ID | exact approved non-admin UUID | different test UUID |
| JOIN_DATABASE | /state/hestia.sqlite | /state/example.sqlite |
| JOIN_BRAND (public role) | /brands/hestia | /brands/alpholio |
| JOIN_FIRST_NAME_ONLY | 1 only if issuer permits | 1 in test |
| JOIN_ENABLED | 0 | 0 |

* JOIN_ROLE=admin receives only JOIN_OPERATOR_KEY, a random bearer key of at least 32 bytes encoded. Bind privately behind an mTLS gateway restricted to the application workload. Forward just the supported routes, strip supplied identity headers and inject the operator key there. Block direct network access. Hestia verifies exact issuer, audience, group, subject allowlist and per-session CSRF. Its menu calls GET/POST /auth/invitations and DELETE /auth/invitations/{id}. See mulac/hestia#68. Hestia holds no operator or Pocket ID API key.
* JOIN_ROLE=public receives a dedicated JOIN_POCKET_KEY for users:write to create signup tokens, plus the optional separately controlled grant credential described below. Restrict egress and disable service account mounts. Serve exactly /join/{configured slug}/ and its children at the configured Pocket ID HTTPS origin, preserving original Host and Origin. Leave all /api/ endpoints and /authorize with stock Pocket ID. Apply TLS, body limits, rate limits, private storage permissions and request redaction. Do not log bodies, cookies, Authorization, API keys or query strings. Pocket ID itself records spent signup tokens in its internal audit log. Restrict access and retention.
* Mount the selected private brand folder from Hestia's onboarding directory read-only with the shared fonts and licences in its parent. Only mark.svg, the approved image, two font files, and the composed stylesheet and script are served. brand.json defines name, intro, returning and art. brand.css supplies theme variables and artwork positioning. Treat brand inputs as privileged issuer code. Never host the workspace, a demo, a worker or third-party code on the issuer origin. The document uses a content-hashed script, strict CSP, no-referrer and no-store. No invite secret, credential or personal data in config.
* Configure a distinct confidential OIDC client for each app, exact destination plus /auth/callback, PKCE S256, a dedicated allowed group and **requiresReauthentication=true**. The receiving app must verify its own audience and group. Review other unrestricted clients, default claims, consent, verification, recovery and device policy. Keep open signup disabled. The issuer and destination are trusted bare HTTPS origins, never request parameters.

## Invitation lifecycle

The private operator API requires Authorization bearer authentication and rejects Origin, query parameters and creation bodies. Empty POST /invitations returns 201 and a one-time response shaped like {"id":"UUID","expiresAt":1900000000,"url":"https://id.example/join/hestia/#<opaque>"}. GET /invitations returns ID, Unix expiry and status only. DELETE /invitations/{id} revokes an active invitation. A 409 means no longer active. Revocation cannot undo an account or interrupt a committed claim.

The 256-bit link is a transferable bearer invitation for **one account**, valid for 24 hours. Share privately. It is not addressed to a verified email. A forwarded link can be redeemed by its holder. If access must target a specific individual, use separate verified approval instead. SQLite stores the digest and binds it to issuer, destination, slug and exact group ID/name. HEAD, GET and link preview receive a generic shell without consuming or setting cookies. The fragment stays out of HTTP and is removed from history immediately. Reopen the original message if interrupted before signup. All join POST requests require the exact Origin, application/json and X-Join: 1. No CORS.

1. POST inspect with {"invite":"<opaque>"} returns active, emailRequired and a fixed signIn URL. Unavailable links return 410 with expired, revoked, pending, used or unavailable. Existing members sign in without consuming another invitation.
2. POST signup requires firstName, invite and by default a real email. lastName is optional. The explicit first-name-only mode omits email entirely upstream and rejects nonempty email or surname. It checks /api/application-configuration for requireUserEmail=false and emailVerification disabled or optional. Pocket ID defaults to requiring email. Do not change a shared issuer without review. The username is generated server-side with 128 random bits. No invented addresses, supplied identities, groups or redirects. A live provider cookie gives 409 existing_session.
3. After an atomic claim, mint a two-minute usageLimit=1 token via POST /api/signup-tokens and verify exactly the intended group before POST /api/signup. Pocket silently filters unknown group IDs. Grant takes effect during signup. The browser receives only the native HttpOnly Secure Lax session and a Strict recovery marker. Rejected fields permit correction. For interrupted setup, POST account and resume check the subject and private marker against GET /api/users/me and /api/webauthn/credentials. Never register a second user to recover.
4. Browser GET /api/webauthn/register/start supplies flat options. navigator.credentials.create and POST /api/webauthn/register/finish enroll a real passkey. Cancellation allows a fresh challenge. Use the original browser within 24 hours. After losing that session or marker, use provider recovery. Returning login uses /api/webauthn/login/start and /finish, with navigator.credentials.get. Switch account explicitly signs out through /api/webauthn/logout. The receiving app handles local logout separately.
5. Continue to the fixed app /auth/start. An active Hestia session skips the join page entirely. A fresh signup session alone could authorize before enrollment with stock defaults. **Never rely on the page, group membership alone, or the browser-supplied prompt parameter to enforce enrollment.** With the required Pocket client policy, the tested first visit has two WebAuthn ceremonies, creation and a fresh assertion after stock Sign in. A recent passkey session may satisfy reauthentication on return. No seamless-return guarantee.
6. On lost responses, resume and inspect before any retry. Ambiguous signup or membership writes remain pending across restarts and block further writes to that app policy. Never replay the operation or restore a stale DB. Stop writes and reconcile the subject, group and provider audit before retiring an uncertain link as spent under administrator review. Issue a replacement only after ruling out duplicate access. No automated pending reset. Back up invitation state and limit retention without deleting unresolved records.

## Existing-account grant boundary

No grant is possible unless JOIN_GRANT_KEY and JOIN_EXCLUSIVE_GROUP_WRITER=1 are deliberately provisioned. Otherwise a nonmember needs manual approval. This separate key requires groups:read and groups:write for GET /api/user-groups/{approved UUID} and PUT /api/user-groups/{approved UUID}/users. Restrict it at the network boundary to these paths. v2.19.3 provides no single-member atomic append here. Updating all of a user's groups via users:write risks unrelated access changes. Using a dedicated group narrows the mutation to that one app but introduces extra group API permissions. Do not activate if those permissions or exclusive ownership are unacceptable.

POST account with the invitation validates the Pocket session using the pinned issuer's own API and checks for an enrolled credential. It returns only display name, access flags and a short-lived confirmation for eligible non-admin nonmembers. The name is never used as identity. Confirming calls POST accept with invite, confirmation and expires. The server revalidates the session and checks a five-minute MAC over the exact app policy, cookie, subject, link and deadline. Switching sessions invalidates it. Only then can the invitation be claimed. A server restart invalidates confirmations.

All signups and grants for one policy must use the same database. SQLite serializes claims, including against pending requests. The service checks the group name, UUID, directory management and current member set, adds just the validated UUID, and verifies exact readback. **External writers cannot be serialized by SQLite.** No parallel admin, LDAP, sync or other broker edits are safe. Stop this writer and reconcile before any manual change. A second app still needs its own approved invitation, group, client and server-side data partition.

## Reproduction and rollout gates

Run python -m pytest -q here with requirements.txt and pytest. For the browser fixture use sibling checkouts including Hestia #68 with dev dependencies and built frontend, Docker, OpenSSL, /usr/bin/chromium and free loopback ports 9143, 9443, 9444, 9446 and 9475. Run from their parent directory

    PYTHONPATH=hestia hestia/.venv/bin/python chatto/services/onboarding/pocket_e2e.py

TEST_SHOTS optionally points to a private output directory. Tests use isolated TLS, temporary storage, a local mTLS gateway and stock Pocket ID v2.19.3 (source c0abd9322d0a67e200434baacc662e9c7cde1389, tested image sha256:189e03bb73bb86d7108fe81cbe2237c408cff2176b14cd7a39cc12a2ee8b2762). Only the disposable fixture uses a static API key. It sets skipConsent, requiresReauthentication and optional email. Stock rate limits require waiting between logins. Map requests are excluded. The real workspace loads profiles. The example second app is an isolated test receiver. Recheck DTOs, session cookies, group write behavior, grant scopes, WebAuthn options and origin, verification, OIDC signing algorithms and enforcement on every upgrade.

### Physical phone acceptance before rollout

Hestia is Tailnet-only. Pocket ID is Funnel-exposed. A phone on cellular without Tailscale cannot currently reach Hestia. Keep disabled. Obtain separate approval for a disposable externally reachable destination and exact callback and for a physical-device test. Do not change live routing or send household invitations for this test.

1. Use only test accounts. With Tailscale off and cellular data on, confirm the approved destination, issuer and callback are reachable. Send one synthetic link to the test phone in WhatsApp. Allow its preview to load and confirm the link remains active.
2. Record OS, browser and whether WhatsApp opened an embedded browser. If passkeys are unavailable, open the **original message link** in system Safari or Chrome before signup. Check the invitation remains unused. Never copy a stripped address bar URL or transfer cookies.
3. Enter a test first name. Record actual platform authenticator and biometric/PIN method. Cancel creation and retry in the same browser. Verify one new Pocket subject, no pre-enrollment application access and a new challenge. If the in-app session was already created and cannot transfer, stop and use provider recovery.
4. Count stock consent, Sign in and passkey prompts. Confirm OIDC returns to the exact Hestia callback, lands in the workspace and verifies the expected subject and group. Check returning login, account switch, local logout, revoked links and replay. Record redacted outcomes only. Remove disposable fixtures after review.
