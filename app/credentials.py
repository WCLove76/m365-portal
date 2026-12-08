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
