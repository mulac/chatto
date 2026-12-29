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
from origins import require_origin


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
                    "userGroups": state.get("groups", []),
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


def test_resource_lock_across_reconfiguration_and_restore(tmp_path, monkeypatch):
    from fastapi import HTTPException

    import ledger

    path = tmp_path / "shared.sqlite"
    monkeypatch.setattr(ledger, "DATABASE", path)
    identity = ledger.create(path)
    cfg = j.Settings(
        "https://id.example",
        "https://a.example",
        uuid4(),
        str(path),
        secrets.token_hex(32),
        ledger_id=identity,
    )
    variants = [
        cfg,
        replace(cfg, destination="https://b.example"),
        replace(cfg, slug="third", group_name="Renamed"),
    ]

    def issue(c):
        return j.Store(c).issue(c)["url"].split("#")[1]

    tokens = [issue(c) for c in variants]

    def attempt(i):
        try:
            j.Store(variants[i]).active(tokens[i], claim=True)
            return 200
        except HTTPException as error:
            return error.status_code

    with ThreadPoolExecutor(3) as pool:
        assert sorted(pool.map(attempt, range(3))) == [200, 409, 409]
    other = replace(cfg, group=uuid4())
    j.Store(other).active(issue(other), claim=True)
    for c in variants:
        with pytest.raises(HTTPException) as exc:
            j.Store(c).active(issue(c), claim=True)
        assert exc.value.status_code == 409
    with pytest.raises(ValueError):
        j.Store(replace(cfg, database=str(tmp_path / "wrong")))
    with pytest.raises(ValueError):
        j.Store(replace(cfg, ledger_id=uuid4()))
    archive = tmp_path / "backup"
    ledger.snapshot(path, archive)
    recovered = tmp_path / "recovered"
    fresh = ledger.create(recovered, archive)
    assert fresh != identity
    monkeypatch.setattr(ledger, "DATABASE", recovered)
    new = replace(cfg, database=str(recovered), ledger_id=fresh)
    assert not j.Store(new).query("SELECT 1 FROM invitations WHERE state='active'")
    assert (
        len(j.Store(new).query("SELECT 1 FROM invitations WHERE state='pending'")) == 2
    )
    with pytest.raises(HTTPException) as exc:
        j.Store(new).active(issue(new), claim=True)
    assert exc.value.status_code == 409

    pending = j.Store(new).query(
        "SELECT id FROM invitations WHERE resource=? AND state='pending'",
        j.Store(new).resource,
    )[0]["id"]
    ledger.retire(recovered, pending)
    with pytest.raises(ValueError):
        ledger.retire(recovered, pending)
    j.Store(new).active(issue(new), claim=True)


def test_factory_requires_shared_ledger(monkeypatch):
    for key, value in {
        "JOIN_ENABLED": "1",
        "JOIN_ROLE": "admin",
        "JOIN_OPERATOR_KEY": "x" * 32,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("JOIN_SHARED_LOCAL_LEDGER", raising=False)
    with pytest.raises(ValueError, match="shared ledger"):
        j.factory()


@pytest.mark.parametrize(
    "bad",
    [
        "https://ID.example",
        "https://id.example:443",
        "https://id.example:0443",
        "https://id.example:",
        "https://id.example:bad",
        "https://id.example:65536",
        "https://id.example:0",
        "https://id.example.",
        "https://id.example/",
        "https://u@id.example",
        "https://id.example?",
        "https://id.example#",
        "https://%69d.example",
        "https://id.example\\@x",
        "https://id.example\n",
        "http://id.example",
        "https://[::01]",
        "https://[fe80::1%25eth0]",
        "https://127.1",
        "https://0177.0.0.1",
        "https://0x7f000001",
        "https://2130706433",
        "https://é.example",
        "https://bad_host.example",
        "https://xn--.example",
    ],
)
def test_canonical_origin(bad):
    with pytest.raises(ValueError):
        require_origin(bad)


def test_origins():
    for valid in ("https://[::1]:8443", "https://127.0.0.1", "https://xn--9ca.example"):
        require_origin(valid)


def test_one_use_session_comparison(grant, monkeypatch):
    c, cfg, state, issue = grant
    invite = issue()["invite"]
    request = {"invite": invite, "continue_session": True}

    def recognize():
        return c.post(cfg.root + "account", json=request).json()

    assert "ticket" not in recognize()
    state["groups"] = [{"name": cfg.group_name, "id": str(cfg.group)}]
    state["enrolled"] = False
    assert "ticket" not in recognize()
    state["enrolled"] = True
    server = TestClient(c.app, base_url=cfg.issuer, headers={"X-Session-Match": "1"})
    path = cfg.root + "match"

    def check(ticket, **kwargs):
        data = {
            "ticket": ticket,
            "subject": state["subject"],
            "issuer": cfg.issuer,
            "destination": cfg.destination,
            "group": cfg.group_name,
        }
        return server.post(path, json={**data, **kwargs}).json()["matches"]

    ticket = recognize()["ticket"]
    assert c.post(path, json={}).status_code == 403
    assert check(ticket)
    assert not check(ticket)
    for key in ("issuer", "destination", "subject", "group"):
        ticket = recognize()["ticket"]
        assert not check(ticket, **{key: "different"})
        assert not check(ticket)
    ticket = recognize()["ticket"]
    clock = j.time.monotonic()
    monkeypatch.setattr(j.time, "monotonic", lambda: clock + 31)
    assert not check(ticket)
    assert state["writes"] == 0
    j.Store(cfg).active(invite)
