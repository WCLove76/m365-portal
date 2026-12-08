"""Portal sign-in: you and your tech sign in with your own Microsoft accounts (MFA via your tenant)."""
from functools import lru_cache

import time

import msal
from fastapi import Request

from . import db
from .config import get_settings
from .credentials import client_credential


class LoginRequired(Exception):
    pass


@lru_cache
def _app() -> msal.ConfidentialClientApplication:
    s = get_settings()
    return msal.ConfidentialClientApplication(
        s.client_id,
        authority=f"https://login.microsoftonline.com/{s.home_tenant_id}",
        client_credential=client_credential(),
    )


def start_login(request: Request) -> str:
    flow = _app().initiate_auth_code_flow(["User.Read"], redirect_uri=get_settings().redirect_uri)
    request.session["auth_flow"] = flow
    return flow["auth_uri"]


def finish_login(request: Request) -> str | None:
    """Complete sign-in. Returns an error message, or None on success."""
    flow = request.session.pop("auth_flow", None)
    if not flow:
        return "Sign-in session expired. Please try again."
    result = _app().acquire_token_by_auth_code_flow(flow, dict(request.query_params))
    if "error" in result:
        return result.get("error_description", result["error"])
    claims = result.get("id_token_claims", {})
    upn = (claims.get("preferred_username") or "").lower()
    if claims.get("tid") != get_settings().home_tenant_id:
        return "This account is not from the MSP tenant."
    if not role_for(upn):
        return f"{upn} hasn't been added to the portal. Ask an admin to add you under Portal users."
    request.session.clear()  # fresh session on sign-in
    request.session["user"] = {"upn": upn, "name": claims.get("name", upn)}
    request.session["seen"] = int(time.time())
    return None


IDLE_TIMEOUT = 60 * 60  # sign out after an hour without activity (sessions also end after 8 hours)


class AdminRequired(Exception):
    pass


def role_for(upn: str) -> str | None:
    """Admins listed in ALLOWED_USERS (server settings) always win; everyone else comes from Portal users."""
    if upn.lower() in get_settings().allowed_user_set:
        return "admin"
    return db.get_portal_role(upn)


def current_user(request: Request) -> dict:
    user = request.session.get("user")
    if not user:
        raise LoginRequired()
    now = int(time.time())
    if now - request.session.get("seen", 0) > IDLE_TIMEOUT:
        request.session.clear()
        raise LoginRequired()
    request.session["seen"] = now
    role = role_for(user["upn"])  # checked every request, so removing someone takes effect immediately
    if not role:
        request.session.clear()
        raise LoginRequired()
    return {**user, "role": role, "is_admin": role == "admin"}


def require_admin(request: Request) -> dict:
    user = current_user(request)
    if not user["is_admin"]:
        raise AdminRequired()
    return user
