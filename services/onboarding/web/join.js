"use strict";
// The invitation fragment lives in this document only. No analytics, persistent
// storage or user-controlled destination, including on errors.
const main = document.querySelector("main");
const footer = document.querySelector("footer");
const fragment = location.hash.slice(1);
const signedOut = fragment === "out";
const interrupted = fragment === "interrupted";
let invite = signedOut || interrupted ? "" : fragment;
history.replaceState(null, "", location.pathname);
let app,
  account,
  policy,
  busy = false;

function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}
async function request(path, body, method = body ? "POST" : "GET") {
  const response = await fetch(path, {
    method,
    redirect: "error",
    cache: "no-store",
    headers: body ? { "Content-Type": "application/json", "X-Join": "1" } : {},
    body: body && JSON.stringify(body),
  });
  if (response.status === 204) return;
  const result = await response.json();
  if (!response.ok) throw new Error(result.detail || "failed");
  return result;
}
function view(title, copy, ...actions) {
  document.querySelector("header .recovery")?.remove();
  document.title = title + " · " + (app?.name || "Pocket ID");
  const content = node("div", "", "enter");
  content.append(node("h1", title), node("p", copy), ...actions);
  main.replaceChildren(content);
  footer.textContent = "";
}
function button(label, action, primary = true, fingerprint = false) {
  const el = node("button", label, primary ? "cta" : "link");
  el.type = "button";
  if (fingerprint) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    // Lucide Fingerprint. See LUCIDE-LICENSE.
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    for (const d of [
      "M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4",
      "M14 13.12c0 2.38 0 6.38-1 8.88",
      "M17.29 21.02c.12-.6.43-2.3.5-3.02",
      "M2 12a10 10 0 0 1 18-6",
      "M2 16h.01",
      "M21.8 16c.2-2 .131-5.354 0-6",
      "M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2",
      "M8.65 22c.21-.66.45-1.32.57-2",
      "M9 6.8a6 6 0 0 1 9 5.2v2",
    ]) {
      const path = document.createElementNS(svg.namespaceURI, "path");
      path.setAttribute("d", d);
      svg.append(path);
    }
    el.prepend(svg);
  }
  el.onclick = () => run(action);
  return el;
}
function alt(message, label, action) {
  const el = node("div", message, "alternate");
  el.append(button(label, action, false));
  return el;
}
async function run(action) {
  if (busy) return;
  busy = true;
  main.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    await action();
  } catch (error) {
    if (["AbortError", "NotAllowedError", "InvalidStateError"].includes(error.name)) {
      if (account?.resume) retry();
      else login("Your passkey wasn’t confirmed. Try again when you’re ready.");
    } else if (["expired", "used", "pending", "revoked", "unavailable"].includes(error.message)) {
      unavailable(error.message);
    } else if (error.message === "registration_rejected") {
      footer.textContent = "Check your details. If you already have a passkey, choose Sign in.";
    } else if (error.message === "different_account" || error.message === "existing_session") {
      view(
        "Confirm your account",
        "Your sign-in changed. Check the account before continuing.",
        button("Check account", load),
      );
    } else {
      view(
        "Couldn’t finish",
        "Check your connection and try again. If setup has already started, use the same device.",
        button("Try again", load),
        alt("", "Open Pocket ID", recovery),
      );
    }
  } finally {
    busy = false;
    main.querySelectorAll("button").forEach((b) => (b.disabled = false));
  }
}
function recovery() {
  location.assign("/settings/account");
}
function enter() {
  location.replace(app.signIn);
}
function confirmEntry() {
  view(
    "Passkey ready",
    "Pocket ID will ask you to sign in and confirm your passkey to open " + app.name + ". Cancel opens account settings. To resume, reopen your invitation in this browser and choose Sign in.",
    button("Continue to Pocket ID", enter, true, true),
  );
}
function retry() {
  view(
    "Finish setting up",
    "Your Pocket ID account is ready. Create a passkey to finish joining " + app.name + ".",
    button("Create passkey", enroll, true, true),
  );
  const help = button("Open Pocket ID", recovery, false);
  help.classList.add("recovery");
  document.querySelector("header").append(help);
}
function login(message) {
  view("Welcome back", message || app.returning, button("Sign in with Pocket ID", authenticate, true, true));
}
function unavailable(state) {
  const [title, copy] = {
    expired: [
      "This link has expired",
      "Ask for a new invitation to " + app.name + ". Each link lasts 24 hours.",
    ],
    used: [
      "Invitation already used",
      "If you’ve already joined " + app.name + ", sign in with your passkey. Otherwise, request a new invitation.",
    ],
    pending: [
      "Setup in progress",
      "Check your Pocket ID account or ask the person who invited you for help.",
    ],
  }[state] || ["Invitation unavailable", "Ask for a new invitation to " + app.name + "."];
  invite = "";
  view(title, copy, state === "expired"
    ? alt("Already joined?", "Sign in", directSignIn)
    : button("Sign in with Pocket ID", directSignIn, true, true));
}
async function directSignIn() {
  account = await request("account", {});
  if (account.signedIn) return load(false);
  return authenticate();
}
async function signOut() {
  await request("/api/webauthn/logout", {});
  account = await request("account", {});
  if (account.signedIn) throw new Error("logout_failed");
}
async function switchAccount() {
  await signOut();
  return authenticate();
}
async function fullLogout() {
  await signOut();
  view(
    "You’re signed out",
    "You’ve signed out of " + app.name + " and Pocket ID on this device.",
    button("Sign in with Pocket ID", directSignIn, true, true),
  );
}
async function authenticate() {
  if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) return recovery();
  const options = await request("/api/webauthn/login/start");
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  await request("/api/webauthn/login/finish", credential.toJSON());
  await load(false);
}
async function enroll() {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) return recovery();
  // Recheck the account immediately before requesting a fresh challenge.
  account = await request("account", {});
  if (!account.resume) return load(false);
  const options = await request("/api/webauthn/register/start");
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
  });
  await request("/api/webauthn/register/finish", credential.toJSON());
  const result = await request("resume", {});
  if (result.next !== "sign_in") return retry();
  confirmEntry();
}
async function accept() {
  await request("accept", { invite, confirmation: account.confirmation, expires: account.expires });
  invite = "";
  enter();
}
function signup() {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON ||
      !window.PublicKeyCredential?.parseRequestOptionsFromJSON ||
      !window.PublicKeyCredential.prototype.toJSON) {
    return view("Open in your browser",
      "Open the original invitation in an up-to-date Safari or Chrome window to create a passkey. Your invitation hasn’t been used.",
      alt("Already a member?", "Sign in", enter));
  }
  const form = node("form");
  for (const [name, title] of [
    ["firstName", "First name"],
    ...(policy.emailRequired ? [["email", "Email"]] : []),
  ]) {
    const label = node("label", title),
      input = node("input");
    Object.assign(input, {
      name,
      placeholder: name === "email" ? "Your email" : "Your first name",
      required: true,
      maxLength: name === "email" ? 254 : 36,
      type: name === "email" ? "email" : "text",
      autocomplete: name === "email" ? "email" : "given-name",
    });
    label.append(input);
    form.append(label);
  }
  const submit = button("Join with Pocket ID", null, true, true);
  submit.type = "submit";
  submit.onclick = null;
  form.append(submit);
  form.onsubmit = (e) => {
    e.preventDefault();
    const fields = Object.fromEntries(new FormData(form));
    fields.firstName = fields.firstName.trim();
    if (!fields.firstName) {
      form.elements.firstName.focus();
      return;
    }
    run(async () => {
      await request("signup", { ...fields, invite });
      invite = "";
      await enroll();
    });
  };
  view(
    "You’re invited",
    "You’ve been invited to " + app.name + ". " + app.intro,
    form,
    alt("Already use Pocket ID?", "Sign in", authenticate),
  );
}
async function load(initial = true) {
  app = await request("config");
  document.querySelector("header span").textContent = app.name;
  account = await request("account", {});
  if (account.resume) return retry();
  if (initial && interrupted)
    return view(
      "Sign-in interrupted",
      "Check that you have access to " + app.name + ", then try signing in again.",
      button("Try again", () => load(false)),
      alt("", "Switch account", switchAccount),
    );
  if (invite) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(invite)) return unavailable();
    policy = await request("inspect", { invite });
    if (!account.signedIn) return signup();
    if (account.enrolled) {
      account = await request("account", {
        invite, continue_session: Boolean(initial && app.continueSession),
      });
      if (account.ticket) return location.replace(app.continueSession + "#" + account.ticket);
    }
  }
  if (!account.signedIn) return login();
  const other = alt("Signed in with Pocket ID.", "Switch account", switchAccount);
  if (initial && signedOut)
    return view(
      "You’re signed out",
      "You’ve left " + app.name + ". Pocket ID is still signed in on this device.",
      button("Continue as " + account.name, () => load(false)),
      alt("", "Sign out of Pocket ID too", fullLogout),
    );
  if (account.member && account.enrolled) return enter();
  if (account.confirmation)
    return view(
      "You’re invited",
      "You’ve been invited to " + app.name + ". " + app.intro,
      button("Continue as " + account.name, accept),
      other,
    );
  if (!account.enrolled)
    return view(
      "Finish setting up",
      "Complete your passkey setup in Pocket ID.",
      button("Open Pocket ID", recovery),
      other,
    );
  view(
    "Access needed",
    "This Pocket ID account doesn’t have access to " +
      app.name +
      ". Ask for an invitation or use another account.",
    button("Use another account", switchAccount),
  );
}
addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});
run(load);
addEventListener("hashchange", () => {
  if (location.hash) location.reload();
});
