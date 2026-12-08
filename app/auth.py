"""Portal sign-in: you and your tech sign in with your own Microsoft accounts (MFA via your tenant)."""
from functools import lru_cache

import msal
from fastapi import Request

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
    if upn not in get_settings().allowed_user_set:
        return f"{upn} is not on the allowed users list."
    request.session["user"] = {"upn": upn, "name": claims.get("name", upn)}
    return None


def current_user(request: Request) -> dict:
    user = request.session.get("user")
    if not user:
        raise LoginRequired()
    return user
