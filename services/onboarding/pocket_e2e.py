"""Disposable local integration only. Run as a script with the Hestia checkout on PYTHONPATH."""

import secrets
import subprocess as sp
import time
from dataclasses import replace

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
            "APP_URL=" + issuer,
            "-e",
            "STATIC_API_KEY=" + key,
            "-e",
            "ENCRYPTION_KEY=" + secrets.token_hex(16),
            "ghcr.io/pocket-id/pocket-id:v2.19.3",
        ]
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
        isGroupRestricted=True,
    )["id"]
    secret = post("oidc/clients/" + client + "/secrets")["secret"]
    print("configured")
    p.put(
        "/api/oidc/clients/" + client + "/allowed-user-groups",
        json={"userGroupIds": [group]},
    ).raise_for_status()
    import os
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
        os.environ["HESTIA_STATE_DB"] = td + "/state.sqlite"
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
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            stderr=sp.DEVNULL,
        )

        def serve(asgi, port):
            server = uvicorn.Server(
                uvicorn.Config(
                    asgi,
                    host="127.0.0.1",
                    port=port,
                    ssl_certfile=cert,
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

        cfg = join.Settings(issuer, app, UUID(group), td + "/db", key)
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
        url = admin.post("/invitations").json()["url"]

        async def proxy(scope, receive, send):
            req = Request(scope, receive)
            if req.url.path == join.ROOT:
                resp = HTMLResponse("<title>Test</title>")
            elif req.url.path.startswith(join.ROOT):
                return await service(scope, receive, send)
            else:
                async with httpx.AsyncClient(trust_env=False) as c:
                    upstream = await c.request(
                        req.method,
                        "http://127.0.0.1:9143"
                        + req.url.path
                        + ("?" + req.url.query if req.url.query else ""),
                        headers=req.headers.raw,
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
        serve(
            Boundary(
                hestia,
                Config(app, issuer, client, secret),
                httpx.AsyncHTTPTransport(
                    verify=ssl.create_default_context(cafile=cert)
                ),
            ),
            9444,
        )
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
        cdp.send(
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
        assert page.request.get(app + "/").status == 401
        page.goto(url)
        assert admin.get("/invitations").json()[0]["status"] == "active"

        def call(action, body={}):
            result = page.evaluate(
                """async ([action,body])=>{if(action!=='resume')body.invite=location.hash.slice(1);
    let r=await fetch(action,{method:'POST',headers:{'Content-Type':'application/json','X-Join':'1'},body:JSON.stringify(body)});
    return [r.status,await r.json()]}""",
                [action, body],
            )
            print(action, result[0])
            return result

        revoked = admin.post("/invitations").json()
        page.goto(revoked["url"])
        assert admin.delete("/invitations/" + revoked["id"]).status_code == 200
        assert call("inspect")[0] == 410
        page.goto(url.split("#")[0] + "#" + "z" * 43)
        assert call("inspect")[0] == 410
        page.goto(url)
        assert call("inspect")[0] == 200
        assert (
            call(
                "signup",
                dict(username="fixture", firstName="Test", email="a@example.invalid"),
            )[0]
            == 409
        )
        assert call("inspect")[0] == 200
        assert (
            call(
                "signup",
                dict(
                    username="guest",
                    firstName="Test",
                    lastName="Member",
                    email="guest@example.invalid",
                ),
            )[0]
            == 201
        )
        assert call("resume")[1]["next"] == "passkey"
        assert (
            page.evaluate("""async ()=>{const r=await fetch('/api/webauthn/register/start');
  const publicKey=PublicKeyCredential.parseCreationOptionsFromJSON(await r.json());
  const controller=new AbortController();controller.abort();
  try {await navigator.credentials.create({publicKey,signal:controller.signal})}
  catch(e){return e.name}}""")
            == "AbortError"
        )
        assert call("resume")[1]["next"] == "passkey"
        assert (
            page.evaluate("""async()=>{const r=await fetch('/api/webauthn/register/start');let x=await r.json();
  const publicKey=PublicKeyCredential.parseCreationOptionsFromJSON(x);
  let cred=await navigator.credentials.create({publicKey});
  let f=await fetch('/api/webauthn/register/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cred.toJSON())});
  return f.status}""")
            == 200
        )
        dest = call("resume")[1]["signIn"]
        assert call("inspect")[0] == 410
        assert sorted(v["status"] for v in admin.get("/invitations").json()) == [
            "revoked",
            "used",
        ]
        for i in range(2):
            page.goto(dest)
            page.wait_for_url(app + "/", timeout=10000)
            assert page.url == app + "/"
            res = page.request.get(app + "/auth/session")
            print(res.status, res.json().keys())
            assert res.status == 200
            assert res.json()["issuer"] == issuer and res.json()["authorized"]
            if i == 0:
                subject = res.json()["subject"]
            else:
                assert res.json()["subject"] == subject
            assert page.request.get(app + "/api/v1/profiles").status == 200
            assert (
                page.request.post(app + "/auth/logout", headers={"Origin": app}).status
                == 200
            )
            assert page.request.get(app + "/auth/session").status == 401
            print("passkey + OIDC session, protected API and local logout OK", i + 1)
        other = post("user-groups", name="another", friendlyName="Other group")["id"]
        p.put(
            "/api/oidc/clients/" + client + "/allowed-user-groups",
            json={"userGroupIds": [other]},
        ).raise_for_status()
        page.goto(dest)
        page.wait_for_timeout(1200)
        assert page.request.get(app + "/auth/session").status == 401
        print("Provider restricted to other group: no Hestia session")
finally:
    sp.run(["docker", "stop", container], stdout=sp.DEVNULL)
