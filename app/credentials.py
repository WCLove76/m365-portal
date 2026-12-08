"""Certificate credential shared by portal sign-in and tenant connections."""
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .config import get_settings


@lru_cache
def client_credential() -> dict:
    s = get_settings()
    cert_pem = s.cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(cert_pem)
    return {
        "private_key": s.key_path.read_text(),
        "thumbprint": cert.fingerprint(hashes.SHA1()).hex(),
        "public_certificate": cert_pem.decode(),
    }


def certificate_expiry():
    cert = x509.load_pem_x509_certificate(get_settings().cert_path.read_bytes())
    return cert.not_valid_after_utc


def key_file_warning() -> str | None:
    """Warn about a weak session secret, or a private key other accounts on the server can read."""
    import stat
    if len(get_settings().session_secret) < 32:
        return ("SESSION_SECRET is shorter than 32 characters. Set it to the output of `openssl rand -hex 32` "
                "in the stack's environment variables and redeploy (everyone will need to sign in again).")
    try:
        mode = get_settings().key_path.stat().st_mode
    except OSError:
        return None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        return (f"The certificate's private key is readable by other accounts on the server (mode {oct(mode & 0o777)[2:]}). "
                "On the server run: chmod 600 ~/m365-portal/certs/portal.key")
    return None
