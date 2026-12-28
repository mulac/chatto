"""One app per instance. No routes mounted by Chatto's Flux tree."""

import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

ROOT = "/join/hestia/"
RESUME = "__Host-hestia-join"
ACCESS = "__Host-access_token"
GROUP = "Hestia-users"
DAY = 86400


@dataclass(frozen=True)
class Settings:
    issuer: str
    hestia: str
    group: UUID
    database: str
    credential: str
    first_name_only: bool = False

    def __post_init__(self):
        for url in (self.issuer, self.hestia):
            parts = urlsplit(url)
            if (
                not parts.hostname
                or parts.username is not None
                or url != "https://" + parts.netloc
            ):
                raise ValueError("Expected bare HTTPS origin")
        if self.issuer == self.hestia or len(self.credential.strip()) < 32:
            raise ValueError("Invalid onboarding configuration")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def now():
    return int(time.time())


class Store:
    def __init__(self, cfg):
        self.path = cfg.database
        self.policy = digest("|".join([cfg.issuer, cfg.hestia, str(cfg.group), ROOT]))
        self.query("""CREATE TABLE IF NOT EXISTS invitations (
            id TEXT PRIMARY KEY, policy TEXT, digest TEXT UNIQUE, expires INTEGER,
            state TEXT, subject TEXT)""")

    def query(self, sql, *args):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            return db.execute(sql, args).fetchall()

    def issue(self, cfg):
        token = secrets.token_urlsafe(32)
        id = str(uuid4())
        expires = now() + DAY
        self.query(
            "INSERT INTO invitations VALUES (?,?,?,?,'active',NULL)",
            id,
            self.policy,
            digest(token),
            expires,
        )
        return dict(id=id, expiresAt=expires, url=cfg.issuer + ROOT + "#" + token)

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
        predicate = "WHERE policy=? AND digest=? AND state='active' AND expires>?"
        sql = (
            "UPDATE invitations SET state='pending' " + predicate + " RETURNING id"
            if claim
            else "SELECT id FROM invitations " + predicate
        )
        rows = self.query(sql, self.policy, digest(token), now())
        if not rows:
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
            "UPDATE invitations SET state=?,subject=? WHERE id=? AND state='pending'",
            "used" if subject else "active",
            digest(subject + ":" + marker) if subject else None,
            id,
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


class Signup(Invite):
    firstName: str = Field(min_length=1, max_length=50)
    lastName: str = Field(default="", max_length=50)
    email: str | None = Field(default=None, max_length=254)


def check_group(obj, cfg):
    groups = obj.get("userGroups") or []
    if (
        len(groups) != 1
        or groups[0]["id"] != str(cfg.group)
        or groups[0]["name"] != GROUP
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
                req.method == "GET"
                or (
                    req.headers.getlist("origin") == [cfg.issuer]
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
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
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

    start = cfg.hestia + "/auth/start"

    @api.get(ROOT)
    def info():
        return {"brand": "Hestia", "signIn": start}

    @api.post(ROOT + "inspect")
    def inspect(body: Invite):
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

    @api.post(ROOT + "signup")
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
                RESUME,
                marker,
                max_age=DAY,
                secure=True,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return response

    @api.post(ROOT + "resume")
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
            if not store.registered(user["id"], request.cookies.get(RESUME, "")):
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
    return build(
        Settings(
            os.environ["JOIN_ISSUER"],
            os.environ["JOIN_HESTIA"],
            UUID(os.environ["JOIN_GROUP_ID"]),
            os.environ["JOIN_DATABASE"],
            os.environ[credential],
            first_name_only=os.getenv("JOIN_FIRST_NAME_ONLY") == "1",
        ),
        admin=role == "admin",
    )
