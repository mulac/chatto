"""Proof, admission and irreversible provider write boundaries."""

import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

import onboarding as j


@pytest.fixture
def grant(tmp_path):
    cfg = j.Settings(
        "https://id.example",
        "https://second.example",
        uuid4(),
        str(tmp_path / "db"),
        secrets.token_hex(32),
        slug="second",
        group_name="Other-users",
        grant_key=secrets.token_hex(32),
    )
    store = j.Store(cfg)
    state = {
        "subject": str(uuid4()),
        "members": [str(uuid4())],
        "writes": 0,
        "enrolled": True,
    }

    def provider(request):
        path = request.url.path
        if path.startswith("/api/user-groups/"):
            assert (
                request.headers["X-API-Key"] == cfg.grant_key
                and "cookie" not in request.headers
            )
            if request.method == "GET":
                assert path == "/api/user-groups/" + str(cfg.group)
                return httpx.Response(
                    200,
                    json={
                        "id": str(cfg.group),
                        "name": state.get("name", cfg.group_name),
                        "users": [{"id": u} for u in state["members"]],
                    },
                )
            assert path == "/api/user-groups/" + str(cfg.group) + "/users"
            state["writes"] += 1
            state["members"] = json.loads(request.content)["userIds"]
            if state.get("lost"):
                raise httpx.ReadTimeout("lost")
            return httpx.Response(200, json={})
        assert "X-API-Key" not in request.headers
        assert request.headers["cookie"] == j.ACCESS + "=opaque"
        if path == "/api/users/me":
            return httpx.Response(
                200,
                json={
                    "id": state["subject"],
                    "disabled": False,
                    "firstName": "Example",
                    "userGroups": [],
                    "isAdmin": False,
                },
            )
        assert path == "/api/webauthn/credentials"
        return httpx.Response(200, json=[{}] if state["enrolled"] else [])

    client = TestClient(
        j.build(cfg, transport=httpx.MockTransport(provider)),
        base_url=cfg.issuer,
        headers={"Origin": cfg.issuer, "X-Join": "1"},
    )
    client.cookies.set(j.ACCESS, "opaque")

    def issue():
        invite = store.issue(cfg)["url"].split("#")[1]
        data = client.post(cfg.root + "account", json={"invite": invite}).json()
        return {
            "invite": invite,
            "confirmation": data["confirmation"],
            "expires": data["expires"],
        }

    return client, cfg, state, issue


def test_binding_and_app_separation(grant):
    c, cfg, state, issue = grant
    request = issue()
    other = replace(
        cfg, group=uuid4(), slug="first", destination="https://first.example"
    )
    foreign = j.Store(other).issue(other)["url"].split("#")[1]
    assert c.post(cfg.root + "inspect", json={"invite": foreign}).status_code == 410
    for bad in (
        {"invite": foreign},
        {"expires": request["expires"] + 1},
        {"confirmation": "0" * 64},
    ):
        assert c.post(cfg.root + "accept", json={**request, **bad}).status_code == 403
    assert (
        c.post(cfg.root + "accept", json={**request, "group": "admin"}).status_code
        == 400
    )
    state["subject"] = str(uuid4())
    assert c.post(cfg.root + "accept", json=request).status_code == 403
    c.cookies.clear()
    assert c.post(cfg.root + "accept", json=request).status_code == 403
    assert not state["writes"]


def test_single_grant(grant):
    c, cfg, state, issue = grant
    original = set(state["members"])
    request = issue()
    with ThreadPoolExecutor(4) as pool:
        statuses = list(
            pool.map(
                lambda _: c.post(cfg.root + "accept", json=request).status_code,
                range(4),
            )
        )
    assert statuses.count(200) == state["writes"] == 1
    assert set(state["members"]) == original | {state["subject"]}
    assert c.post(cfg.root + "accept", json=request).status_code == 410


def test_fail_closed_ambiguity(grant):
    c, cfg, state, issue = grant
    request = issue()
    state["name"] = "administrators"
    assert c.post(cfg.root + "accept", json=request).status_code == 503
    assert not state["writes"]
    state.update(name=cfg.group_name, lost=True)
    assert c.post(cfg.root + "accept", json=request).status_code == 503
    assert c.post(cfg.root + "accept", json=issue()).status_code == 409
    assert state["writes"] == 1


def test_revocation_and_expiry(grant, monkeypatch):
    c, cfg, state, issue = grant
    request = issue()
    store = j.Store(cfg)
    store.revoke(store.records()[0]["id"])
    assert c.post(cfg.root + "accept", json=request).status_code == 410
    request = issue()
    state["enrolled"] = False
    assert c.post(cfg.root + "accept", json=request).status_code == 403
    state["enrolled"] = True
    monkeypatch.setattr(j, "now", lambda: request["expires"])
    assert c.post(cfg.root + "accept", json=request).status_code == 403
    assert not state["writes"]
