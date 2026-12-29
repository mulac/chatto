"""Disposable local integration only. Run as a script with the Hestia checkout on PYTHONPATH."""

import os
import secrets
import subprocess as sp
import time
from dataclasses import replace
from pathlib import Path

import httpx

if __name__ != "__main__":
    raise RuntimeError("Run directly")

key = secrets.token_hex(24)
issuer = "https://localhost:9443"
app = "https://127.0.0.1:9444"
container = (
    sp.check_output(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "-p",
            "127.0.0.1:9143:1411",
            "-e",
            "UI_CONFIG_DISABLED=true",
            "-e",
            "REQUIRE_USER_EMAIL=false",
            "-e",
            "APP_URL=" + issuer,
            "-e",
            "STATIC_API_KEY",
            "-e",
            "ENCRYPTION_KEY",
            "ghcr.io/pocket-id/pocket-id:v2.19.3",
        ],
        env={
            **os.environ,
            "STATIC_API_KEY": key,
            "ENCRYPTION_KEY": secrets.token_hex(16),
        },
    )
    .decode()
    .strip()
)
try:
    p = httpx.Client(
        base_url="http://127.0.0.1:9143",
        headers={"X-API-Key": key, "Host": "localhost:9443"},
        trust_env=False,
    )
    for i in range(40):
        try:
            r = p.get("/.well-known/openid-configuration")
            if r.is_success:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.25)
    print(
        {
            k: v
            for k, v in r.json().items()
            if k
            in (
                "issuer",
                "authorization_endpoint",
                "token_endpoint",
                "jwks_uri",
                "id_token_signing_alg_values_supported",
            )
        }
    )

    def post(url, **kw):
        r = p.post("/api/" + url, json=kw)

        r.raise_for_status()
        return r.json()

    post(
        "signup/setup",
        username="fixture",
        email="fixture@example.invalid",
        firstName="Fixture",
        lastName="Admin",
    )
    p.cookies.clear()
    group = post("user-groups", name="Hestia-users", friendlyName="Hestia users")["id"]

    client = post(
        "oidc/clients",
        name="Hestia",
        callbackURLs=[app + "/auth/callback"],
        pkceEnabled=True,
        skipConsent=True,
        requiresReauthentication=True,
        isGroupRestricted=True,
    )["id"]
    secret = post("oidc/clients/" + client + "/secrets")["secret"]
    assert any(
        v["key"] == "requireUserEmail" and v["value"] == "false"
        for v in p.get("/api/application-configuration").json()
    )
    p.put(
        "/api/oidc/clients/" + client + "/allowed-user-groups",
        json={"userGroupIds": [group]},
    ).raise_for_status()
    second_app = "https://127.0.0.2:9446"
    group2 = post("user-groups", name="Alpholio-users", friendlyName="Alpholio users")[
        "id"
    ]
    client2 = post(
        "oidc/clients",
        name="Alpholio",
        callbackURLs=[second_app + "/auth/callback"],
        pkceEnabled=True,
        skipConsent=True,
        requiresReauthentication=True,
        isGroupRestricted=True,
    )["id"]
    secret2 = post("oidc/clients/" + client2 + "/secrets")["secret"]
    p.put(
        "/api/oidc/clients/" + client2 + "/allowed-user-groups",
        json={"userGroupIds": [group2]},
    ).raise_for_status()
    import ssl
    import tempfile
    import threading
    from contextlib import ExitStack
    from uuid import UUID

    import uvicorn
    from app.auth import Boundary, Config
    from app.main import app as hestia
    from fastapi.testclient import TestClient
    from playwright.sync_api import sync_playwright
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, Response

    import onboarding as join

    with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
        os.environ["HESTIA_DATA_DIR"] = td
        os.environ["HESTIA_STATE_DB"] = td + "/state/user_state.sqlite"
        join.ledger.DATABASE = Path(td) / "db"
        identity = UUID(join.ledger.create(join.ledger.DATABASE))
        from app.db import init_state_db

        init_state_db()
        cert = td + "/crt"
        priv = td + "/priv"
        sp.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                priv,
                "-out",
                cert,
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:127.0.0.2",
            ],
            check=True,
            stderr=sp.DEVNULL,
        )

        def serve(asgi, port):
            server = uvicorn.Server(
                uvicorn.Config(
                    asgi,
                    host="127.0.0.2" if port == 9446 else "127.0.0.1",
                    port=port,
                    ssl_certfile=cert,
                    ssl_ca_certs=cert if port == 9475 else None,
                    ssl_cert_reqs=ssl.CERT_REQUIRED if port == 9475 else ssl.CERT_NONE,
                    ssl_keyfile=priv,
                    access_log=False,
                    log_level="error",
                    lifespan="off",
                )
            )
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            stack.callback(th.join, 3)
            stack.callback(setattr, server, "should_exit", True)

        from app import main

        pack = Path(main.__file__).resolve().parents[1] / "onboarding"
        cfg = join.Settings(
            issuer,
            app,
            UUID(group),
            td + "/db",
            key,
            ledger_id=identity,
            first_name_only=True,
            brand=pack / "hestia",
            grant_key=key,
        )
        service = join.build(
            cfg,
            transport=httpx.HTTPTransport(
                verify=ssl.create_default_context(cafile=cert)
            ),
        )
        operator = secrets.token_hex(32)
        admin = TestClient(
            join.build(replace(cfg, credential=operator), admin=True),
            headers={"Authorization": "Bearer " + operator},
        )
        cfg2 = replace(
            cfg,
            slug="alpholio",
            destination=second_app,
            group=UUID(group2),
            group_name="Alpholio-users",
            brand=pack / "alpholio",
        )
        second_service = join.build(
            cfg2,
            transport=httpx.HTTPTransport(
                verify=ssl.create_default_context(cafile=cert)
            ),
        )
        second_admin = TestClient(
            join.build(replace(cfg2, credential=operator), admin=True),
            headers={"Authorization": "Bearer " + operator},
        )
        invitation = admin.post("/invitations").json()
        url = invitation["url"]

        async def proxy(scope, receive, send):
            req = Request(scope, receive)
            if req.url.path.startswith(cfg2.root):
                return await second_service(scope, receive, send)
            elif req.url.path.startswith(join.ROOT):
                return await service(scope, receive, send)
            else:
                async with httpx.AsyncClient(trust_env=False, verify=False) as c:
                    upstream = await c.request(
                        req.method,
                        "http://127.0.0.1:9143"
                        + req.url.path
                        + ("?" + req.url.query if req.url.query else ""),
                        headers={**req.headers, "accept-encoding": "identity"},
                        content=await req.body(),
                    )
                    resp = Response(upstream.content, upstream.status_code)
                    resp.raw_headers = [
                        (k.lower(), v)
                        for k, v in upstream.headers.raw
                        if k.lower()
                        not in (
                            b"content-length",
                            b"content-encoding",
                            b"transfer-encoding",
                        )
                    ]
            await resp(scope, receive, send)

        serve(proxy, 9443)

        async def example(scope, receive, send):
            await HTMLResponse("<title>Example application</title>")(
                scope, receive, send
            )

        serve(
            Boundary(
                example,
                Config(second_app, issuer, client2, secret2, "Alpholio-users"),
                httpx.AsyncHTTPTransport(
                    verify=ssl.create_default_context(cafile=cert)
                ),
            ),
            9446,
        )
        from app.invitations import Broker

        async def gateway(scope, receive, send):
            scope["headers"] = [
                (k, v) for k, v in scope["headers"] if k != b"authorization"
            ]
            scope["headers"].append((b"authorization", ("Bearer " + operator).encode()))
            await admin.app(scope, receive, send)

        serve(gateway, 9475)
        tls = ssl.create_default_context(cafile=cert)
        tls.load_cert_chain(cert, priv)
        house = Boundary(
            hestia,
            Config(app, issuer, client, secret),
            httpx.AsyncHTTPTransport(verify=ssl.create_default_context(cafile=cert)),
        )
        serve(house, 9444)
        for attempt in range(50):
            try:
                if (
                    httpx.get(app + "/", trust_env=False, verify=cert).status_code
                    == 401
                ):
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Local Hestia did not start")
        pw = stack.enter_context(sync_playwright())
        browser = pw.chromium.launch(
            executable_path="/usr/bin/chromium", args=["--no-sandbox"]
        )
        stack.callback(browser.close)
        page = browser.new_page(ignore_https_errors=True)
        cdp = page.context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        device = cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        page.set_default_timeout(13000)
        page.on(
            "pageerror",
            lambda exc: print(
                "browser error", type(exc).__name__, str(exc).split("?")[0][:80]
            ),
        )
        page.on(
            "response",
            lambda r: (
                print("join response", r.url.split("/")[-1], r.status)
                if "/join/" in r.url and r.status >= 400
                else None
            ),
        )
        page.route(
            app + "/api/v1/**",
            lambda route: (
                route.continue_() if "/profiles" in route.request.url else route.abort()
            ),
        )
        page.route(
            "https://**/*",
            lambda route: (
                route.fallback()
                if route.request.url.startswith((app, issuer, second_app))
                else route.abort()
            ),
        )

        def shot(name):
            output = os.getenv("TEST_SHOTS")
            if not output:
                return
            for w, h in [(360, 800), (390, 844), (430, 932), (1440, 900)]:
                page.set_viewport_size({"width": w, "height": h})
                page.evaluate("document.fonts.ready")
                page.wait_for_timeout(500)
                if page.locator("#panel main h1").count():
                    geometry = page.evaluate("""()=>['#panel','main h1','main p','main button'].map(k=>{
                        const {y,height}=document.querySelector(k).getBoundingClientRect();
                        return [y,height]})""")
                    print("Geometry", name, w, geometry)
                page.screenshot(path=str(Path(output) / f"{name}-{w}.png"))

        def see(title):
            page.get_by_role("heading", name=title, exact=True).wait_for()

        def click(label):
            if label == "Hestia menu":
                page.wait_for_function(
                    """()=>document.querySelector(".hf-body").children.length && !document.querySelector(".hf-body").textContent.includes("Loading searches")"""
                )
            page.get_by_role("button", name=label, exact=True).click()

        def stock(destination):
            page.wait_for_url(issuer + "/interaction?*")
            click("Sign in")
            page.wait_for_url(destination + "/", timeout=20000)
            assert page.request.get(destination + "/auth/session").status == 200

        def signup(name):
            page.get_by_label("First name").fill(name)
            click("Join with Pocket ID")

        # Public app entry routes to the real issuer-hosted login.
        page.goto(app + "/")
        see("Welcome back")
        shot("login")
        # A chat crawler sees the path, never the fragment. No browser cookies.
        preview = pw.request.new_context(
            ignore_https_errors=True, user_agent="WhatsApp/2.0 link preview"
        )
        try:
            for method, headers in [
                ("HEAD", {}),
                ("GET", {}),
                ("GET", {"Sec-Purpose": "prefetch", "Purpose": "prefetch"}),
            ]:
                res = preview.fetch(url, method=method, headers=headers)
                assert res.status == 200 and "set-cookie" not in res.headers
                assert url.split("#")[1] not in res.text()
                assert "no-store" in res.headers["cache-control"]
        finally:
            preview.dispose()

        def invitation_status():
            return next(
                row["status"]
                for row in admin.get("/invitations").json()
                if row["id"] == invitation["id"]
            )

        assert invitation_status() == "active"
        expired = admin.post("/invitations").json()
        join.Store(cfg).query(
            "UPDATE invitations SET expires=0 WHERE id=?", expired["id"]
        )
        page.goto(expired["url"])
        see("This link has expired")
        shot("expired")
        revoked = admin.post("/invitations").json()
        admin.delete("/invitations/" + revoked["id"])
        page.goto(revoked["url"])
        see("Invitation unavailable")
        shot("unavailable")
        page.goto(second_app + "/")
        embedded = browser.new_page(ignore_https_errors=True)
        embedded.add_init_script(
            "Object.defineProperty(window, 'PublicKeyCredential', {value: undefined})"
        )
        embedded.goto(url)
        embedded.get_by_role("heading", name="Open in your browser").wait_for()
        embedded.close()
        assert invitation_status() == "active"
        print("Unsupported browser fallback retained invitation")
        page.goto(url)
        see("You’re invited")
        shot("invite")
        assert invitation_status() == "active"
        cdp.send(
            "WebAuthn.setAutomaticPresenceSimulation",
            {"authenticatorId": device["authenticatorId"], "enabled": False},
        )
        with page.expect_response(
            lambda r: r.url == issuer + "/api/webauthn/register/start"
        ):
            signup("Test")
        me = page.request.get(issuer + "/api/users/me").json()
        house.broker = Broker("https://127.0.0.1:9475", frozenset([me["id"]]), tls)
        assert invitation_status() == "used"
        print("Anonymous preview, prefetch, expiry and first use verified")
        assert not me["email"] and me["username"].startswith("guest")
        page.reload()
        see("Finish setting up")
        shot("retry")
        cdp.send(
            "WebAuthn.setAutomaticPresenceSimulation",
            {"authenticatorId": device["authenticatorId"], "enabled": True},
        )
        for strip in (False, True):
            if strip:
                r = page.request.get(app + "/auth/start", max_redirects=0)
                page.goto(r.headers["location"].replace("&prompt=login", ""))
            else:
                page.goto(app + "/auth/start")
            assert page.url.startswith(issuer + "/interaction")
            with page.expect_response(
                lambda r: r.url == issuer + "/api/webauthn/reauthenticate"
            ) as challenge:
                click("Sign in")
            assert challenge.value.status in (400, 401)
            assert page.request.get(app + "/auth/session").status == 401
            print("Pre-enrollment blocked", strip)
        page.goto(issuer + join.ROOT)
        click("Create passkey")
        see("Passkey ready")
        shot("ready")
        click("Continue to Pocket ID")
        page.wait_for_url(issuer + "/interaction?*")
        page.get_by_text("Cancel", exact=True).click()
        page.wait_for_url(issuer + "/settings/account*")
        assert page.request.get(app + "/auth/session").status == 401
        print("Stock cancel landed on settings, no Hestia session")
        page.goto(url)
        see("Invitation already used")
        click("Sign in with Pocket ID")
        stock(app)
        shot("workspace")
        click("Hestia menu")
        page.get_by_role("button", name="Sign out", exact=True).wait_for()
        click("Invite someone")
        click("Create invitation")
        page.get_by_label("Private invitation link").wait_for()
        assert (
            page.get_by_label("Private invitation link")
            .input_value()
            .startswith(issuer + join.ROOT + "#")
        )
        click("Revoke")
        page.get_by_role("button", name="Revoke").wait_for(state="detached")
        click("Close")
        click("Hestia menu")
        click("New profile")
        page.locator("#profile-title").fill("Personal profile")
        page.locator('[data-act="iconPicker"]').click()
        page.locator('[data-act="iconChoice:paw-print"]').click()
        with page.expect_response(
            lambda r: r.url == app + "/auth/workspace" and r.request.method == "PUT"
        ) as write:
            click("Create profile")
        assert write.value.status == 200
        print(
            "Admin create and revoke through mTLS, workspace write and active session"
        )
        page.reload()
        click("Hestia menu")
        personal = page.locator(".profile-row").filter(has_text="Personal profile")
        personal.locator(".lucide-paw-print").wait_for()
        page.get_by_text("Coastal search", exact=True).wait_for()
        coastal = next(
            item
            for item in page.request.get(app + "/api/v1/profiles").json()["profiles"]
            if item["track"] == "coastal_mum"
        )
        session = page.request.get(app + "/auth/session").json()
        changed = page.request.put(
            app + "/api/v1/profiles/coastal_mum",
            headers={"Origin": app, "X-Hestia-Context": session["context"]},
            data={
                "expected_revision": coastal["revision"],
                "weights": coastal["weights"],
                "label": "Retirement search",
            },
        )
        assert changed.status == 200 and changed.json()["label"] == "Retirement search"
        page.reload()
        click("Hestia menu")
        page.get_by_text("Retirement search", exact=True).wait_for()
        personal.locator(".lucide-paw-print").wait_for()
        page.evaluate("localStorage.removeItem('hestia.device')")
        page.reload()
        page.get_by_role("button", name="Copy workspace", exact=False).click()
        click("Hestia menu")
        personal.locator(".lucide-paw-print").wait_for()
        print("Coastal label, manual icon and same-owner device recovery verified")
        shot("profiles")
        assert page.url == app + "/"
        page.goto(url)
        see("Invitation already used")
        shot("used")
        page.goto(issuer + "/join/alpholio/#" + url.split("#")[1])
        see("Invitation unavailable")
        page.goto(issuer + cfg2.root)
        see("Access needed")
        shot("denied")
        other_invite = second_admin.post("/invitations").json()["url"]
        page.goto(app + "/")
        page.goto(other_invite)
        see("You’re invited")
        page.get_by_text("Continue as Test").wait_for()
        shot("known")
        with page.expect_request(issuer + "/api/webauthn/login/start"):
            click("Switch account")
        print("Switch: one action to passkey")
        page.get_by_text("Continue as Test").wait_for()
        # Stock reauthentication limit is five requests plus one per ten seconds.
        time.sleep(21)
        with page.expect_response(lambda r: r.url.endswith("/accept")) as grant:
            click("Continue as Test")
        print("second app grant", grant.value.status)
        assert grant.value.status == 200
        stock(second_app)
        assert (
            page.request.get(second_app + "/auth/session").json()["subject"] == me["id"]
        )
        groups = page.request.get(issuer + "/api/users/me").json()["userGroups"]
        assert {g["id"] for g in groups} == {group, group2}
        page.goto(other_invite)
        see("Invitation already used")
        page.goto(app + "/")
        click("Hestia menu")
        click("Sign out")
        see("You’re signed out")
        shot("out")
        assert page.request.get(app + "/auth/session").status == 401
        click("Sign out of Pocket ID too")
        page.get_by_text(
            "You’ve signed out of Hestia and Pocket ID on this device."
        ).wait_for()
        assert page.request.get(issuer + "/api/users/me").status == 401
        shot("fullout")
        page.goto(expired["url"])
        see("This link has expired")
        time.sleep(21)
        with page.expect_request(issuer + "/api/webauthn/login/start"):
            click("Sign in")
        print("Expired: one action to passkey")
        stock(app)
        assert page.request.get(app + "/auth/session").json()["subject"] == me["id"]
        print("Returning login and second app verified")
        new_link = admin.post("/invitations").json()["url"]
        current = page.request.get(app + "/auth/session").json()
        with page.expect_response(
            lambda r: r.url == app + "/auth/continue" and r.request.method == "POST"
        ) as resumed:
            page.goto(new_link)
        assert resumed.value.status == 204
        page.wait_for_url(app + "/")
        assert page.request.get(app + "/auth/session").json() == current
        print("Fresh invitation: zero actions, same session; invite reused below")
        click("Hestia menu")
        personal.locator(".lucide-paw-print").wait_for()
        page.get_by_text("Retirement search", exact=True).wait_for()
        assert (
            page.request.post(app + "/auth/logout", headers={"Origin": app}).status
            == 200
        )
        page.goto(issuer + join.ROOT + "#out")
        click("Sign out of Pocket ID too")
        page.get_by_text(
            "You’ve signed out of Hestia and Pocket ID on this device."
        ).wait_for()
        page.goto(new_link)
        cdp.send(
            "WebAuthn.clearCredentials", {"authenticatorId": device["authenticatorId"]}
        )
        signup("Other")
        see("Passkey ready")
        second = page.request.get(issuer + "/api/users/me").json()
        assert second["id"] != me["id"] and second["username"] != me["username"]
        time.sleep(21)
        click("Continue to Pocket ID")
        stock(app)
        assert page.request.get(app + "/auth/session").json()["subject"] == second["id"]
        assert {g["id"] for g in second["userGroups"]} == {group}
        click("Hestia menu")
        page.get_by_role("button", name="Sign out", exact=True).wait_for()
        assert "Personal profile" not in page.locator(".hf-menu").inner_text()
        assert "Retirement search" not in page.locator(".hf-menu").inner_text()
        assert page.locator(".profile-row .lucide-paw-print").count() == 0
        assert "Invite someone" not in page.locator(".hf-menu").inner_text()
        assert (
            page.request.post(
                app + "/auth/invitations",
                headers={"Origin": app, "X-Hestia-CSRF": "fake"},
            ).status
            == 403
        )
        assert (
            page.request.post(app + "/auth/logout", headers={"Origin": app}).status
            == 200
        )
        page.goto(second_app + "/auth/start")
        assert page.url.startswith(
            issuer + "/interaction/error"
        ) or page.url.startswith(second_app + "/auth/callback")
        assert page.request.get(second_app + "/auth/session").status == 401
        print("Switched account and wrong group denied")
finally:
    sp.run(["docker", "stop", container], stdout=sp.DEVNULL, check=True)
