"""App-level hardening: cross-site request protection and security headers."""
import secrets
from urllib.parse import urlparse

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

CSP = ("default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
       "form-action 'self' https://login.microsoftonline.com; object-src 'none'")


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}".lower()


class HardeningMiddleware:
    """Rejects state-changing requests from other sites and adds security headers to every response."""

    def __init__(self, app: ASGIApp, base_url: str):
        self.app = app
        self.allowed = _origin(base_url)
        self.https = base_url.startswith("https://")

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        if scope["method"] not in ("GET", "HEAD", "OPTIONS"):
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            source = headers.get("origin") or headers.get("referer")
            if not source or _origin(source) != self.allowed:
                resp = PlainTextResponse(
                    "Blocked: this request didn't come from the portal itself. "
                    "If you're using a new address for the portal, update BASE_URL.", status_code=403)
                return await resp(scope, receive, send)

        # a fresh nonce per response: only <script nonce="..."> blocks the portal wrote itself can run
        nonce = secrets.token_urlsafe(16)
        scope.setdefault("state", {})["csp_nonce"] = nonce

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                extra = {
                    b"content-security-policy": CSP.format(nonce=nonce).encode(),
                    b"x-frame-options": b"DENY",
                    b"x-content-type-options": b"nosniff",
                    b"referrer-policy": b"same-origin",
                    b"permissions-policy": b"camera=(), microphone=(), geolocation=()",
                    b"cache-control": b"no-store",
                }
                if self.https:
                    extra[b"strict-transport-security"] = b"max-age=31536000"
                present = {k.lower() for k, _ in hdrs}
                hdrs += [(k, v) for k, v in extra.items() if k not in present]
                message["headers"] = hdrs
            await send(message)

        await self.app(scope, receive, send_with_headers)
