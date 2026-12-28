"""One app per instance. No routes mounted by Chatto's Flux tree."""

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

import ledger
from origins import require_origin

ROOT = "/join/hestia/"
RESUME = "__Host-hestia-join"
ACCESS = "__Host-access_token"
GROUP = "Hestia-users"
DAY = 86400


@dataclass(frozen=True)
class Settings:
    issuer: str
    destination: str
    group: UUID
    database: str
    credential: str
    first_name_only: bool = False
    slug: str = "hestia"
    group_name: str = GROUP
    brand: Path | None = None
    grant_key: str | None = None
    ledger_id: UUID | None = None

    @property
    def root(self):
        return "/join/" + self.slug + "/"

    def __post_init__(self):
        if (
            not re.fullmatch("[a-z][a-z0-9-]{0,31}", self.slug)
            or not self.group_name
            or (self.grant_key is not None and len(self.grant_key.strip()) < 32)
        ):
            raise ValueError("Invalid app policy")
        for url in (self.issuer, self.destination):
            require_origin(url)
        if self.issuer == self.destination or len(self.credential.strip()) < 32:
            raise ValueError("Invalid onboarding configuration")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def now():
    return int(time.time())


class Store:
    def __init__(self, cfg):
        self.path = cfg.database
        self.identity = cfg.ledger_id
        self.resource = digest(json.dumps([cfg.issuer, str(cfg.group)]))
        if self.identity:
            path = Path(self.path)
            if (
                path != ledger.DATABASE
                or path.resolve(strict=True) != path
                or path.stat().st_nlink != 1
            ):
                raise ValueError("Expected dedicated shared ledger")
            self.path = path.as_uri() + "?mode=rw"
            self.query("SELECT resource FROM invitations LIMIT 0")
        self.policy = digest(
            "|".join(
                [cfg.issuer, cfg.destination, str(cfg.group), cfg.root, cfg.group_name]
            )
        )
        if not self.identity:  # isolated development and test fixtures
            self.query(ledger.SCHEMA)
            self.query("SELECT resource FROM invitations LIMIT 0")

    def query(self, sql, *args):
        with closing(sqlite3.connect(self.path, uri=bool(self.identity))) as db, db:
            if self.identity and db.execute("SELECT id FROM ledger").fetchall() != [
                (str(self.identity),)
            ]:
                raise ValueError("Unexpected ledger identity")
            db.row_factory = sqlite3.Row
            return db.execute(sql, args).fetchall()

    def issue(self, cfg):
        token = secrets.token_urlsafe(32)
        id = str(uuid4())
        expires = now() + DAY
        self.query(
            "INSERT INTO invitations VALUES (?,?,?,?,'active',NULL,?)",
            id,
            self.policy,
            digest(token),
            expires,
            self.resource,
        )
        return {
            "id": id,
            "expiresAt": expires,
            "url": cfg.issuer + cfg.root + "#" + token,
        }

    def records(self):
        return [
            dict(row)
            for row in self.query(
                """SELECT id,expires AS expiresAt,
            CASE WHEN state='active' AND expires<=? THEN 'expired' ELSE state END AS status
            FROM invitations WHERE policy=? ORDER BY expires DESC""",
                now(),
                self.policy,
            )
        ]

    def active(self, token, claim=False):
        predicate = "WHERE policy=? AND resource=? AND digest=? AND state='active' AND expires>?"
        sql = (
            "UPDATE invitations SET state='pending' "
            + predicate
            + " AND NOT EXISTS (SELECT 1 FROM invitations WHERE resource=? AND state='pending') RETURNING id"
            if claim
            else "SELECT id FROM invitations " + predicate
        )
        rows = self.query(
            sql,
            self.policy,
            self.resource,
            digest(token),
            now(),
            *([self.resource] if claim else []),
        )
        if not rows:
            if claim and self.query(
                "SELECT 1 FROM invitations WHERE policy=? AND digest=? AND state='active' AND expires>?",
                self.policy,
                digest(token),
                now(),
            ):
                raise HTTPException(409, "busy")
            raise HTTPException(410, "unavailable")
        return rows[0]["id"]

    def revoke(self, id):
        if not self.query(
            """UPDATE invitations SET state='revoked'
            WHERE policy=? AND id=? AND state='active' AND expires>? RETURNING id""",
            self.policy,
            str(id),
            now(),
        ):
            raise HTTPException(409, "not_active")
        return {"status": "revoked"}

    def resolve(self, id, subject=None, marker=""):
        self.query(
            "UPDATE invitations SET state=?,subject=? WHERE id=? AND policy=? AND resource=? AND state='pending'",
            "used" if subject else "active",
            digest(subject + ":" + marker) if subject else None,
            id,
            self.policy,
            self.resource,
        )

    def registered(self, subject, marker):
        return bool(
            self.query(
                "SELECT id FROM invitations WHERE policy=? AND subject=? AND state='used'",
                self.policy,
                digest(subject + ":" + marker),
            )
        )


class Invite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    invite: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Match(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ticket: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    subject: str = Field(min_length=1, max_length=255)
    destination: str
    issuer: str
    group: str


class Recognition(BaseModel):
    continue_session: bool = False
    model_config = ConfigDict(extra="forbid", strict=True)
    invite: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{43}$")


class Acceptance(Invite):
    confirmation: str = Field(pattern="^[a-f0-9]{64}$")
    expires: int


class Signup(Invite):
    firstName: str = Field(min_length=1, max_length=50)
    lastName: str = Field(default="", max_length=50)
    email: str | None = Field(default=None, max_length=254)


def check_group(obj, cfg):
    groups = obj.get("userGroups") or []
    if (
        len(groups) != 1
        or groups[0]["id"] != str(cfg.group)
        or groups[0]["name"] != cfg.group_name
        or obj.get("isAdmin")
    ):
        raise HTTPException(503, "provider_policy")


def build(cfg, admin=False, transport=None):
    store = Store(cfg)
    api = FastAPI(
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )

    @api.exception_handler(RequestValidationError)
    async def invalid(*_):
        return JSONResponse({"detail": "invalid_request"}, 400)

    @api.middleware("http")
    async def security(req: Request, call_next):
        if admin:
            expected = ("Bearer " + cfg.credential).encode()
            allowed = not req.headers.getlist("origin") and secrets.compare_digest(
                req.headers.get("authorization", "").encode(), expected
            )
        else:
            allowed = req.headers.getlist("host") == [urlsplit(cfg.issuer).netloc] and (
                req.method in ("GET", "HEAD")
                or (
                    req.method == "POST"
                    and req.url.path == cfg.root + "match"
                    and "origin" not in req.headers
                    and "cookie" not in req.headers
                    and req.headers.getlist("content-type") == ["application/json"]
                    and req.headers.getlist("x-session-match") == ["1"]
                )
                or (
                    req.url.path != cfg.root + "match"
                    and req.headers.getlist("origin") == [cfg.issuer]
                    and req.headers.getlist("content-type") == ["application/json"]
                    and req.headers.getlist("x-join") == ["1"]
                )
            )
        try:
            if not allowed:
                response = JSONResponse({"detail": "forbidden"}, 403)
            elif req.query_params:
                response = JSONResponse({"detail": "invalid_request"}, 400)
            else:
                response = await call_next(req)
        except (
            httpx.HTTPError,
            sqlite3.Error,
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            IndexError,
        ):
            response = JSONResponse({"detail": "provider_unavailable"}, 503)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": response.headers.get(
                    "Content-Security-Policy",
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                ),
                "X-Content-Type-Options": "nosniff",
            }
        )
        return response

    if admin:

        @api.post("/invitations", status_code=201)
        async def create(request: Request):
            if await request.body():
                raise HTTPException(400, "no_parameters")
            return store.issue(cfg)

        api.get("/invitations")(store.records)

        @api.delete("/invitations/{id}")
        def revoke(id: UUID):
            return store.revoke(id)

        return api

    root = cfg.root
    marker_cookie = "__Host-" + cfg.slug + "-join"
    start = cfg.destination + "/auth/start"

    if cfg.brand:
        from pages import mount

        mount(api, cfg)
    else:

        @api.get(root)
        def info():
            return {"brand": cfg.slug, "signIn": start}

    @api.post(root + "inspect")
    def inspect(body: Invite):
        record = store.query(
            "SELECT state,expires FROM invitations WHERE policy=? AND digest=?",
            store.policy,
            digest(body.invite),
        )
        if record:
            state = record[0]["state"]
            if state == "active" and record[0]["expires"] <= now():
                raise HTTPException(410, "expired")
            if state in ("used", "pending", "revoked"):
                raise HTTPException(410, state)
        store.active(body.invite)
        return {
            "status": "active",
            "signIn": start,
            "emailRequired": not cfg.first_name_only,
        }

    def provider():
        return httpx.Client(
            base_url=cfg.issuer, timeout=8, transport=transport, trust_env=False
        )

    # Confirmation binds the app, private provider cookie, member, bearer link and deadline.
    # A restart invalidates outstanding confirmations. Consumption is a separate atomic CAS.
    signing_key = secrets.token_bytes(32)

    def current(request, client):
        access = request.cookies.get(ACCESS, "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", access):
            return None
        client.cookies.set(ACCESS, access)
        res = client.get("/api/users/me")
        if res.status_code == 401:
            return None
        user = res.raise_for_status().json()
        if user["disabled"] or str(UUID(user["id"])) != user["id"]:
            raise HTTPException(403, "sign_in")
        keys = client.get("/api/webauthn/credentials").raise_for_status().json()
        if not isinstance(keys, list):
            raise HTTPException(503, "provider_policy")
        return user, bool(keys)

    def proof(request, user, invite, expires):
        message = json.dumps(
            [store.policy, request.cookies[ACCESS], user["id"], invite, expires]
        )
        return hmac.new(signing_key, message.encode(), "sha256").hexdigest()

    # Ephemeral equality check only. No account data leaves the issuer and a
    # successful comparison can neither establish a session nor grant access.
    tickets = {}
    lock = Lock()

    @api.post(root + "match")
    def match(body: Match):
        with lock:
            record = tickets.pop(body.ticket, None)
        return {
            "matches": bool(
                record
                and record[0] > time.monotonic()
                and record[1] == body.subject
                and body.destination == cfg.destination
                and body.issuer == cfg.issuer
                and body.group == cfg.group_name
            )
        }

    @api.post(root + "account")
    def account(request: Request, body: Recognition):
        with provider() as client:
            person = current(request, client)
            if not person:
                response = JSONResponse({"signedIn": False})
                if ACCESS in request.cookies:
                    response.delete_cookie(ACCESS, secure=True, httponly=True)
                return response
            user, enrolled = person
            member = any(
                g["id"] == str(cfg.group) and g["name"] == cfg.group_name
                for g in (user["userGroups"] or [])
            )
            info = {
                "signedIn": True,
                "name": user["firstName"] or user["username"],
                "member": member,
                "enrolled": enrolled,
                "resume": not enrolled
                and member
                and store.registered(
                    user["id"], request.cookies.get(marker_cookie, "")
                ),
            }
            if (
                body.invite
                and enrolled
                and not member
                and cfg.grant_key
                and not user["isAdmin"]
            ):
                store.active(body.invite)
                expires = now() + 300
                info.update(
                    expires=expires,
                    confirmation=proof(request, user, body.invite, expires),
                )
            if member and enrolled and body.continue_session and body.invite:
                store.active(body.invite)
                with lock:
                    clock = time.monotonic()
                    for key in list(tickets):
                        if tickets[key][0] <= clock:
                            del tickets[key]
                    if len(tickets) < 4096:
                        info["ticket"] = secrets.token_urlsafe(32)
                        tickets[info["ticket"]] = (clock + 30, user["id"])
            return info

    @api.post(root + "accept")
    def accept(request: Request, body: Acceptance):
        if not cfg.grant_key:
            raise HTTPException(403, "approval_required")
        with provider() as browser:
            person = current(request, browser)
            if not person or not person[1]:
                raise HTTPException(403, "sign_in")
            user = person[0]
            if (
                user["isAdmin"]
                or body.expires <= now()
                or not secrets.compare_digest(
                    proof(request, user, body.invite, body.expires), body.confirmation
                )
            ):
                raise HTTPException(403, "different_account")
            with provider() as operator:
                url = "/api/user-groups/" + str(cfg.group)
                operator.headers["X-API-Key"] = cfg.grant_key
                # v2.19.3 replaces the entire list. Require an exclusive writer for
                # this group, including signup. Never retry an uncertain PUT.
                claim = store.active(body.invite, claim=True)
                try:

                    def members():
                        group = operator.get(url).raise_for_status().json()
                        if (
                            group["id"] != str(cfg.group)
                            or group["name"] != cfg.group_name
                            or group.get("ldapId")
                            or not isinstance(group["users"], list)
                        ):
                            raise HTTPException(503, "provider_policy")
                        return {str(UUID(u["id"])) for u in group["users"]}

                    before = members()
                    if user["id"] in before:
                        raise HTTPException(409, "already_member")
                    if body.expires <= now():
                        raise HTTPException(403, "different_account")
                except Exception:
                    store.resolve(claim)
                    raise
                after = before | {user["id"]}
                operator.put(
                    url + "/users", json={"userIds": sorted(after)}
                ).raise_for_status()
                if members() != after:
                    raise HTTPException(503, "check_account")
                store.resolve(claim, user["id"])
                return {"signIn": start}

    @api.post(root + "signup")
    def signup(body: Signup, request: Request):
        if request.cookies.get(ACCESS):
            raise HTTPException(409, "existing_session")
        details = {
            "firstName": body.firstName.strip(),
            "username": "guest" + secrets.token_hex(16),
        }
        if not details["firstName"]:
            raise HTTPException(400, "invalid_request")
        if cfg.first_name_only:
            if body.email or body.lastName:
                raise HTTPException(400, "invalid_request")
        else:
            if not body.email:
                raise HTTPException(400, "email_required")
            details.update(email=body.email, lastName=body.lastName)
        id = store.active(body.invite, claim=True)
        with provider() as client:
            # No signup has been sent yet. A lost mint response cannot create an account.
            try:
                if cfg.first_name_only:
                    config = (
                        client.get("/api/application-configuration")
                        .raise_for_status()
                        .json()
                    )
                    values = {v["key"]: v["value"] for v in config}
                    if values.get("requireUserEmail") != "false" or values.get(
                        "emailVerification"
                    ) not in ("disabled", "optional"):
                        raise HTTPException(503, "provider_policy")
                    client.cookies.clear()
                minted = (
                    client.post(
                        "/api/signup-tokens",
                        headers={"X-API-Key": cfg.credential},
                        json={
                            "usageLimit": 1,
                            "ttl": "2m",
                            "userGroupIds": [str(cfg.group)],
                        },
                    )
                    .raise_for_status()
                    .json()
                )
                check_group(minted, cfg)
                if (
                    minted["usageLimit"] != 1
                    or minted["usageCount"] != 0
                    or not minted["token"]
                ):
                    raise HTTPException(503, "provider_policy")
            except Exception:
                store.resolve(id)
                raise
            # Never retry ambiguous creation. Pocket consumes before committing the user.
            client.cookies.clear()
            result = client.post(
                "/api/signup",
                json={**details, "token": minted["token"]},
            )
            if result.status_code in (400, 409, 422):
                store.resolve(id)
                raise HTTPException(409, "registration_rejected")
            if result.status_code != 201:
                raise HTTPException(503, "check_account")
            user = result.json()
            subject = str(UUID(user["id"]))
            marker = secrets.token_urlsafe(32)
            store.resolve(id, subject, marker)
            access = result.cookies.get(ACCESS)
            if not access:
                raise HTTPException(503, "check_account")
            response = JSONResponse({"next": "passkey"}, 201)
            response.set_cookie(
                ACCESS, access, secure=True, httponly=True, samesite="lax", path="/"
            )
            response.set_cookie(
                marker_cookie,
                marker,
                max_age=DAY,
                secure=True,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return response

    @api.post(root + "resume")
    def resume(request: Request):
        access = request.cookies.get(ACCESS)
        if (
            not access
            or not access.isascii()
            or any(
                c
                not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
                for c in access
            )
        ):
            raise HTTPException(401, "sign_in")
        with provider() as client:
            client.cookies.set(ACCESS, access)
            me = client.get("/api/users/me")
            if me.status_code in (401, 403):
                raise HTTPException(401, "sign_in")
            user = me.raise_for_status().json()
            if not store.registered(user["id"], request.cookies.get(marker_cookie, "")):
                raise HTTPException(403, "different_account")
            check_group(user, cfg)
            credentials = (
                client.get("/api/webauthn/credentials").raise_for_status().json()
            )
            if not isinstance(credentials, list):
                raise HTTPException(503, "provider_policy")
            return (
                {"next": "sign_in", "signIn": start}
                if credentials
                else {"next": "passkey"}
            )

    return api


def factory():
    if os.getenv("JOIN_ENABLED") != "1":
        return FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    role = os.environ["JOIN_ROLE"]
    credential = {"admin": "JOIN_OPERATOR_KEY", "public": "JOIN_POCKET_KEY"}[role]
    grant_key = os.getenv("JOIN_GRANT_KEY") if role == "public" else None
    if (
        os.getenv("JOIN_EXCLUSIVE_GROUP_WRITER") != "1"
        or os.getenv("JOIN_SHARED_LOCAL_LEDGER") != "1"
    ):
        raise ValueError(
            "All roles require one shared ledger and an exclusive group writer"
        )
    if grant_key and grant_key == os.environ[credential]:
        raise ValueError(
            "Existing-member grants require an exclusive group writer and separate credential"
        )
    return build(
        Settings(
            os.environ["JOIN_ISSUER"],
            os.environ.get("JOIN_DESTINATION") or os.environ["JOIN_HESTIA"],
            UUID(os.environ["JOIN_GROUP_ID"]),
            os.environ["JOIN_DATABASE"],
            os.environ[credential],
            slug=os.getenv("JOIN_APP", "hestia"),
            group_name=os.environ["JOIN_GROUP_NAME"],
            brand=Path(os.environ["JOIN_BRAND"]) if role == "public" else None,
            ledger_id=UUID(os.environ["JOIN_LEDGER_ID"]),
            grant_key=grant_key,
            first_name_only=os.getenv("JOIN_FIRST_NAME_ONLY") == "1",
        ),
        admin=role == "admin",
    )
