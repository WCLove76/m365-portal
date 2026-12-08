"""Shared pieces for email-security products (Check Point now; Proofpoint Essentials and AppRiver later).

Each tenant can be linked to one product. Its API key is kept in the portal database encrypted with a key derived
from SESSION_SECRET (so a copied database or backup alone doesn't reveal it). Changing SESSION_SECRET means
re-entering the keys.
"""
import base64
import json

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import db
from .config import get_settings


class ProviderError(Exception):
    pass


PROVIDERS = {"checkpoint": "Check Point Harmony Email"}


def _fernet() -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"m365-portal", info=b"emailsec-keys").derive(
        get_settings().session_secret.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def get_config(pk: int) -> dict | None:
    """{"provider", "region", "client_id", "secret"} or None. secret is None if it can't be decrypted."""
    raw = db.kv_get(f"emailsec:{pk}")
    if not raw:
        return None
    cfg = json.loads(raw)
    try:
        cfg["secret"] = _fernet().decrypt(cfg.pop("secret_enc").encode()).decode()
    except (InvalidToken, KeyError):
        cfg["secret"] = None
    return cfg


def public_config(pk: int) -> dict | None:
    """Same without the secret, for pages."""
    cfg = get_config(pk)
    if cfg:
        cfg["secret_ok"] = cfg.pop("secret") is not None
    return cfg


def save_config(pk: int, provider: str, region: str, client_id: str, secret: str, added_by: str):
    from datetime import datetime, timezone
    db.kv_set(f"emailsec:{pk}", json.dumps({
        "provider": provider, "region": region, "client_id": client_id,
        "secret_enc": _fernet().encrypt(secret.encode()).decode(),
        "added_by": added_by, "added": datetime.now(timezone.utc).isoformat(timespec="seconds")}))


def remove_config(pk: int):
    db.kv_set(f"emailsec:{pk}", "")


def module(provider: str):
    if provider == "checkpoint":
        from . import checkpoint
        return checkpoint
    raise ProviderError(f"Unknown email security product: {provider}")


def connected(pk: int) -> bool:
    cfg = get_config(pk)
    return bool(cfg and cfg.get("secret"))
