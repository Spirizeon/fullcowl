"""OIDC sessions and hashed API tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any

from authlib.integrations.starlette_client import OAuth
from fastapi import HTTPException, Request, status

from .settings import Settings
from .store import Store


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str
    email: str
    name: str
    role: str
    scopes: tuple[str, ...] = ()
    user_id: str | None = None
    is_api_token: bool = False


def hash_token(settings: Settings, token: str) -> str:
    pepper = settings.api_token_pepper.get_secret_value()
    return hashlib.sha256((pepper + token).encode("utf-8")).hexdigest()


def new_api_token() -> str:
    return "fc_" + secrets.token_urlsafe(32)


def build_oauth(settings: Settings) -> OAuth:
    oauth = OAuth()
    if settings.oidc_discovery_url:
        oauth.register(
            name="oidc",
            server_metadata_url=settings.oidc_discovery_url,
            client_id=settings.oidc_client_id,
            client_secret=settings.oidc_client_secret.get_secret_value(),
            client_kwargs={"scope": settings.oidc_scopes},
        )
    return oauth


async def principal_from_request(request: Request, store: Store, settings: Settings) -> Principal:
    authorization = request.headers.get("authorization", "")
    api_key = request.headers.get("x-api-key", "")
    token = ""
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif api_key:
        token = api_key.strip()
    if token:
        row = await store.get_api_token(hash_token(settings, token))
        if not row:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API token")
        scopes = tuple(str(scope) for scope in (row.get("scopes") or []))
        return Principal(
            tenant_id=str(row["tenant_id"]),
            subject=f"api-token:{row['id']}",
            email=f"api-token:{row['name']}",
            name=row["name"],
            role="api",
            scopes=scopes,
            is_api_token=True,
        )

    session = request.session
    user = session.get("user") if hasattr(request, "session") else None
    if user:
        return Principal(
            tenant_id=str(user["tenant_id"]),
            subject=str(user["subject"]),
            email=str(user["email"]),
            name=str(user.get("name") or user["email"]),
            role=str(user.get("role") or "developer"),
            user_id=str(user.get("user_id") or "") or None,
        )
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")


def require_role(*roles: str):
    async def dependency(request: Request) -> Principal:
        principal = request.state.principal
        if principal.is_api_token:
            if "admin" in principal.scopes or any(role in principal.scopes for role in roles):
                return principal
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="token scope denied")
        if principal.role == "admin" or principal.role in roles:
            return principal
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="role denied")
    return dependency


def csrf_token(request: Request) -> str:
    session = request.session
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def verify_csrf(request: Request, submitted: str | None) -> None:
    expected = request.session.get("csrf") if hasattr(request, "session") else None
    if not expected or not submitted or not hmac.compare_digest(str(expected), str(submitted)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="invalid CSRF token")


def session_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "tenant_id": str(user["tenant_id"]),
        "user_id": str(user["id"]),
        "subject": user["subject"],
        "email": user["email"],
        "name": user.get("name") or user["email"],
        "role": user["role"],
    }
