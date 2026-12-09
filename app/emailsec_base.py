"""Shared pieces for email-security products (Check Point, Proofpoint Essentials; AppRiver if it gets an API).

Each tenant can be linked to one product. Each product module declares FIELDS (what the connection form asks for)
and CAPS (which actions its API supports). Secrets are kept in the portal database encrypted with a key derived from
SESSION_SECRET (so a copied database or backup alone doesn't reveal them). Changing SESSION_SECRET means re-entering
the keys.
"""
import base64
import json
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import db
from .config import get_settings


class ProviderError(Exception):
    pass


PROVIDERS = {"checkpoint": "Check Point Harmony Email", "proofpoint": "Proofpoint Essentials"}


def _fernet() -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"m365-portal", info=b"emailsec-keys").derive(
        get_settings().session_secret.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def module(provider: str):
    if provider == "checkpoint":
        from . import checkpoint
        return checkpoint
    if provider == "proofpoint":
        from . import proofpoint
        return proofpoint
    raise ProviderError(f"Unknown email security product: {provider}")


def _raw(pk: int) -> dict | None:
    raw = db.kv_get(f"emailsec:{pk}")
    return json.loads(raw) if raw else None


def get_config(pk: int) -> dict | None:
    """Flat dict: provider, its fields and secrets, pk, added_by, added. Unreadable secrets come back as None."""
    c = _raw(pk)
    if not c:
        return None
    try:
        mod = module(c["provider"])
    except ProviderError:
        return None
    fields = c.get("fields") or {k: c[k] for k in ("region", "client_id") if k in c}  # 0.28 format
    enc = c.get("secrets_enc") or c.get("secret_enc")
    secrets: dict | None = {}
    if enc:
        try:
            plain = _fernet().decrypt(enc.encode()).decode()
            secrets = json.loads(plain) if c.get("secrets_enc") else {"secret": plain}
        except (InvalidToken, ValueError):
            secrets = None
    cfg = {"provider": c["provider"], **fields, "pk": pk, "added_by": c.get("added_by"), "added": c.get("added")}
    for f in mod.FIELDS:
        if f["kind"] == "secret":
            cfg[f["name"]] = None if secrets is None else secrets.get(f["name"], "")
    cfg["_secrets_ok"] = secrets is not None and all(
        cfg.get(f["name"]) for f in mod.FIELDS if f["kind"] == "secret" and f.get("required"))
    return cfg


def public_config(pk: int) -> dict | None:
    """Same without secret values, for pages."""
    cfg = get_config(pk)
    if not cfg:
        return None
    for f in module(cfg["provider"]).FIELDS:
        if f["kind"] == "secret":
            cfg[f["name"] + "_set"] = bool(cfg.pop(f["name"], None))
    cfg["secret_ok"] = cfg.pop("_secrets_ok")
    return cfg


def save_config(pk: int, provider: str, fields: dict, secrets: dict, added_by: str):
    db.kv_set(f"emailsec:{pk}", json.dumps({
        "provider": provider, "fields": fields,
        "secrets_enc": _fernet().encrypt(json.dumps(secrets).encode()).decode(),
        "added_by": added_by, "added": datetime.now(timezone.utc).isoformat(timespec="seconds")}))


def remove_config(pk: int):
    db.kv_set(f"emailsec:{pk}", "")


def connected(pk: int) -> bool:
    cfg = get_config(pk)
    return bool(cfg and cfg.get("_secrets_ok"))


def caps(provider: str) -> set[str]:
    return set(getattr(module(provider), "CAPS", set()))


def fields(provider: str) -> list[dict]:
    return module(provider).FIELDS
