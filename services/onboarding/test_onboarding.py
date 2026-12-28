import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

import onboarding as j


@pytest.fixture
def env(tmp_path):
    cfg = j.Settings(
        "https://id.example",
        "https://house.example",
        uuid4(),
        str(tmp_path / "db"),
        secrets.token_hex(32),
    )
    operator = replace(cfg, credential=secrets.token_hex(32))
    admin = TestClient(
        j.build(operator, admin=True),
        headers={"Authorization": "Bearer " + operator.credential},
    )
    group = {"id": str(cfg.group), "name": j.GROUP}
    user = {"id": str(uuid4()), "userGroups": [group]}
    state = dict(created=0, me=user, credentials=[], groups=[group], failure="")

    def pocket(request):
        path = request.url.path
        if path == "/api/signup-tokens":
            assert request.headers["X-API-Key"] == cfg.credential
            assert "cookie" not in request.headers
            assert (
                request.content
                == httpx.Request(
                    "POST",
                    cfg.issuer,
                    json={
                        "usageLimit": 1,
                        "ttl": "2m",
                        "userGroupIds": [str(cfg.group)],
                    },
                ).content
            )
            if state["failure"] == "mint":
                raise httpx.ReadTimeout("lost")
            return httpx.Response(
                201,
                json=dict(
                    token="internal",
                    usageCount=0,
                    usageLimit=1,
                    userGroups=state["groups"],
                ),
            )
        assert "X-API-Key" not in request.headers
        if path == "/api/signup":
            assert "cookie" not in request.headers and b"internal" in request.content
            if state["failure"] == "reject":
                return httpx.Response(400, json={"email": "private"})
            state["created"] += 1
            if state["failure"] == "lost":
                raise httpx.ReadTimeout("lost")
            return httpx.Response(
                201,
                json=user,
                headers={"Set-Cookie": j.ACCESS + "=opaque; Path=/; Secure; HttpOnly"},
            )
        assert request.headers["cookie"] == j.ACCESS + "=opaque"
        if path == "/api/users/me":
            return httpx.Response(200, json=state["me"])
        assert path == "/api/webauthn/credentials"
        return httpx.Response(200, json=state["credentials"])

    public = TestClient(
        j.build(cfg, transport=httpx.MockTransport(pocket)),
        base_url=cfg.issuer,
        headers={"X-Join": "1", "Origin": cfg.issuer},
    )
    invitation = admin.post("/invitations").json()
    data = dict(
        invite=invitation["url"].split("#")[1],
        firstName="Test",
        email="test@example.invalid",
    )
    state.update(config=cfg, provider=pocket)
    return admin, public, invitation, data, state


def test_admin(env):
    admin, public, invite, data, _ = env
    assert (
        admin.post("/invitations", json={"redirect": "https://other"}).status_code
        == 400
    )
    assert (
        admin.post("/invitations", headers={"Origin": "https://id.example"}).status_code
        == 403
    )
    assert data["invite"] not in admin.get("/invitations").text
    admin.headers.clear()
    for path, method in [
        ("/invitations", "POST"),
        ("/invitations", "GET"),
        ("/invitations/" + invite["id"], "DELETE"),
    ]:
        assert (
            admin.request(
                method,
                path,
                headers={"X-Forwarded-User": "admin", "Authorization": "Bearer user"},
            ).status_code
            == 403
        )
    assert public.get("/invitations").status_code == 404


def test_expiry_and_preview(env, monkeypatch):
    admin, c, invite, d, _ = env
    for i in range(2):
        assert c.get(j.ROOT + "#" + d["invite"]).status_code == 200
        assert (
            c.post(j.ROOT + "inspect", json={"invite": d["invite"]}).status_code == 200
        )
    assert c.post(j.ROOT + "inspect", json={"invite": "z" * 43}).status_code == 410
    assert invite["expiresAt"] - j.now() in (86400, 86399)
    monkeypatch.setattr(j, "now", lambda: invite["expiresAt"])
    assert admin.get("/invitations").json()[0]["status"] == "expired"
    assert c.post(j.ROOT + "signup", json=d).status_code == 410


def test_revoke(env):
    a, c, i, d, _ = env
    assert a.delete("/invitations/" + i["id"]).status_code == 200
    assert a.delete("/invitations/" + i["id"]).status_code == 409
    assert c.post(j.ROOT + "signup", json=d).status_code == 410


def test_csrf_and_injection(env):
    _, c, _, d, _ = env
    for extra in ("username", "userGroupIds", "isAdmin", "sub", "redirect", "token"):
        r = c.post(j.ROOT + "signup", json={**d, extra: "bad"})
        assert r.status_code == 400 and d["invite"] not in r.text
    for headers in [
        {"Origin": "https://other.example"},
        {"Host": "other.example"},
        {"X-Join": ""},
    ]:
        assert c.post(j.ROOT + "signup", headers=headers, json=d).status_code == 403
    assert c.post(j.ROOT + "signup?redirect=evil", json=d).status_code == 400
    c.cookies.set(j.ACCESS, "old")
    assert c.post(j.ROOT + "signup", json=d).status_code == 409


def test_resume(env):
    admin, c, _, d, state = env
    r = c.post(j.ROOT + "signup", json=d)
    assert r.status_code == 201 and "internal" not in r.text
    assert (
        "HttpOnly" in r.headers["set-cookie"]
        and "no-store" in r.headers["cache-control"]
    )
    for _ in range(2):
        assert c.post(j.ROOT + "resume", json={}).json()["next"] == "passkey"
    state["credentials"] = [{"id": "a"}]
    assert (
        c.post(j.ROOT + "resume", json={}).json()["signIn"]
        == "https://house.example/auth/start"
    )
    state["me"]["id"] = str(uuid4())
    assert c.post(j.ROOT + "resume", json={}).status_code == 403
    c.cookies.clear()
    assert c.post(j.ROOT + "resume", json={}).status_code == 401
    assert c.post(j.ROOT + "signup", json=d).status_code == 410
    assert admin.get("/invitations").json()[0]["status"] == "used"
    assert state["created"] == 1


def test_failure(env):
    admin, c, _, d, state = env
    state["groups"] = []
    assert c.post(j.ROOT + "signup", json=d).status_code == 503
    state["groups"] = state["me"]["userGroups"]
    for failure, status in [("mint", 503), ("reject", 409), ("lost", 503), ("", 410)]:
        state["failure"] = failure
        r = c.post(j.ROOT + "signup", json=d)
        assert r.status_code == status and "private" not in r.text
    assert state["created"] == 1
    assert admin.get("/invitations").json()[0]["status"] == "pending"


def test_concurrent(env):
    _, c, _, d, state = env
    with ThreadPoolExecutor(4) as pool:
        results = list(
            pool.map(lambda _: c.post(j.ROOT + "signup", json=d).status_code, range(4))
        )
    assert results.count(201) == state["created"] == 1
    assert set(results) <= {201, 409, 410}


def test_off(monkeypatch):
    monkeypatch.delenv("JOIN_ENABLED", raising=False)
    assert TestClient(j.factory()).get(j.ROOT).status_code == 404


def test_pending_survives_restart(tmp_path):
    from fastapi import HTTPException

    cfg = j.Settings(
        "https://id.example",
        "https://house.example",
        uuid4(),
        str(tmp_path / "db"),
        secrets.token_hex(32),
    )
    store = j.Store(cfg)
    invite = store.issue(cfg)
    token = invite["url"].split("#")[1]
    store.active(token, claim=True)
    restarted = j.Store(cfg)
    assert restarted.records()[0]["status"] == "pending"
    with pytest.raises(HTTPException) as unavailable:
        restarted.active(token, claim=True)
    assert unavailable.value.status_code == 410
    with pytest.raises(HTTPException) as locked:
        restarted.revoke(invite["id"])
    assert locked.value.status_code == 409


@pytest.mark.parametrize(
    "require,verification",
    [("true", "disabled"), ("false", "required"), ("false", "unknown")],
)
def test_provider_policy_drift(tmp_path, require, verification):
    cfg = j.Settings(
        "https://id.example",
        "https://house.example",
        uuid4(),
        str(tmp_path / "db"),
        secrets.token_hex(32),
        True,
    )

    def provider(r):
        assert (
            r.url.path == "/api/application-configuration"
            and "X-API-Key" not in r.headers
        )
        return httpx.Response(
            200,
            json=[
                {"key": "requireUserEmail", "value": require},
                {"key": "emailVerification", "value": verification},
            ],
        )

    store = j.Store(cfg)
    d = {"invite": store.issue(cfg)["url"].split("#")[1], "firstName": "Test"}
    c = TestClient(
        j.build(cfg, transport=httpx.MockTransport(provider)),
        base_url=cfg.issuer,
        headers={"Origin": cfg.issuer, "X-Join": "1"},
    )
    assert c.post(j.ROOT + "signup", json=d).json()["detail"] == "provider_policy"
    assert store.records()[0]["status"] == "active"


def test_default_email_required(env):
    _, c, _, d, _ = env
    del d["email"]
    assert c.post(j.ROOT + "signup", json=d).json()["detail"] == "email_required"


def test_logout_empty_provider_cookie(env):
    _, c, _, d, _ = env
    c.cookies.set(j.ACCESS, "")
    assert c.post(j.ROOT + "signup", json=d).status_code == 201


def test_anonymous_preview(env, tmp_path):
    admin, _, invite, d, state = env
    cfg = state["config"]
    assets = tmp_path / cfg.slug
    assets.mkdir()
    for name in ("Inter.woff2", "SpaceGrotesk_700Bold.ttf"):
        (tmp_path / name).write_bytes(b"fixture")
    for name in ("mark.svg", "art.png", "brand.css"):
        (assets / name).write_bytes(b"fixture")
    (assets / "brand.json").write_text(
        '{"name":"Test","art":"art.png","intro":"Test","returning":"Welcome"}'
    )
    c = TestClient(
        j.build(
            replace(cfg, brand=assets), transport=httpx.MockTransport(state["provider"])
        ),
        base_url=cfg.issuer,
    )
    for method, headers in (
        ("HEAD", {}),
        ("GET", {"User-Agent": "WhatsApp link preview"}),
        ("GET", {"Sec-Purpose": "prefetch"}),
    ):
        response = c.request(method, invite["url"], headers=headers)
        assert response.status_code == 200 and d["invite"] not in response.text
        assert (
            "set-cookie" not in response.headers
            and "sha256-" in response.headers["content-security-policy"]
        )
    assert admin.get("/invitations").json()[0]["status"] == "active"
    headers = {"Origin": cfg.issuer, "X-Join": "1"}
    assert c.post(cfg.root + "signup", headers=headers, json=d).status_code == 201
    c.cookies.clear()
    assert c.post(cfg.root + "signup", headers=headers, json=d).status_code == 410
    assert state["created"] == 1
