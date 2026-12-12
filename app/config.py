from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    home_tenant_id: str
    client_id: str
    cert_path: Path = Path("/certs/portal.crt")
    key_path: Path = Path("/certs/portal.key")
    base_url: str = "http://localhost:8080"
    session_secret: str
    allowed_users: str = ""
    data_dir: Path = Path("/data")
    # Session limits
    session_hours: int = 8        # hard limit from sign-in, however busy the session is
    idle_minutes: int = 30        # signed out after this long without a click
    reauth_minutes: int = 15      # dangerous actions need a Microsoft sign-in at most this old
    backup_copy_dir: str = ""  # e.g. /nas: a NAS share mounted into the container; every backup is copied there too
    # Weekly security digest (optional). Sent through Graph from DIGEST_FROM, a mailbox in your own tenant.
    digest_to: str = ""
    digest_from: str = ""
    alert_email_to: str = ""       # defaults to digest_to
    alert_teams_webhook: str = ""  # Teams Workflows "post to a channel when a webhook request is received" URL
    digest_day: str = "mon"        # mon..sun
    digest_hour: int = 7           # local hour, see TZ
    tz: str = "America/New_York"
    # Pax8 partner API (optional), for adding seats to CSP subscriptions bought through Pax8.
    pax8_client_id: str = ""
    pax8_client_secret: str = ""
    uriports_api_key: str = ""
    uriports_rua: str = ""          # your URIports DMARC report address; found from existing records if blank
    # Client reports: your company name and contact line in the report header/footer
    msp_name: str = ""
    msp_contact: str = ""

    @property
    def allowed_user_set(self) -> set[str]:
        return {u.strip().lower() for u in self.allowed_users.split(",") if u.strip()}

    @property
    def redirect_uri(self) -> str:
        return f"{self.base_url.rstrip('/')}/auth/callback"

    @property
    def consent_redirect_uri(self) -> str:
        return f"{self.base_url.rstrip('/')}/tenants/consent-callback"


@lru_cache
def get_settings() -> Settings:
    return Settings()
