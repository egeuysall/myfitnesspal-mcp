"""Single-owner OAuth for serving the HTTP transport on a public URL."""

import hashlib
import hmac
import html
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from . import config

# Registration is open to anyone who finds the URL, so only Claude may receive
# codes. Otherwise a stranger's client could send the owner to this login page
# and collect the code.
CLAUDE_REDIRECT_URIS = frozenset(
    {
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
    }
)
MIN_PASSWORD_LENGTH = 16
ACCESS_TOKEN_SECONDS = 60 * 60
REFRESH_TOKEN_SECONDS = 60 * 60 * 24 * 60
CODE_SECONDS = 5 * 60
LOGIN_SECONDS = 10 * 60
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60
MAX_IDLE_CLIENTS = 50
MAX_PENDING_LOGINS = 100
MAX_FORM_BYTES = 8 * 1024

PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


class OwnerProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """Clients and token digests persist so a restart doesn't disconnect Claude.
    Pending logins and codes live minutes, so they stay in memory."""

    def __init__(
        self,
        *,
        password: str,
        issuer_url: str,
        resource_url: str,
        state_path: Path,
        redirect_uris: frozenset[str] = CLAUDE_REDIRECT_URIS,
    ):
        self.password = password.encode()
        self.issuer_url = issuer_url
        self.resource_url = resource_url
        self.state_path = state_path
        self.redirect_uris = redirect_uris
        self.pending: dict[str, tuple[float, str, AuthorizationParams]] = {}
        self.codes: dict[str, AuthorizationCode] = {}
        self.failed_logins: list[float] = []
        saved = json.loads(state_path.read_text()) if state_path.exists() else {}
        self.clients: dict[str, dict] = saved.get("clients", {})
        self.grants: dict[str, dict] = saved.get("grants", {})

    def _save(self) -> None:
        now = time.time()
        self.grants = {
            key: grant
            for key, grant in self.grants.items()
            if grant["refresh_expires"] > now
        }
        descriptor, temp_path = tempfile.mkstemp(
            dir=self.state_path.parent, prefix=".oauth-", suffix=".json"
        )
        try:
            with os.fdopen(descriptor, "w") as handle:
                json.dump({"clients": self.clients, "grants": self.grants}, handle)
            os.replace(temp_path, self.state_path)
        except BaseException:
            os.unlink(temp_path)
            raise

    def _digest(self, token: str) -> str:
        """Keyed by the password, so changing it revokes every issued token."""
        return hmac.new(self.password, token.encode(), hashlib.sha256).hexdigest()

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        saved = self.clients.get(client_id)
        return OAuthClientInformationFull.model_validate(saved) if saved else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        requested = {str(uri) for uri in client_info.redirect_uris or []}
        if not requested or not requested <= self.redirect_uris:
            raise RegistrationError(
                "invalid_redirect_uri", "this server only accepts Claude's callback"
            )
        in_use = {grant["client_id"] for grant in self.grants.values()}
        idle = [client_id for client_id in self.clients if client_id not in in_use]
        for client_id in idle[: max(0, len(idle) - MAX_IDLE_CLIENTS + 1)]:
            del self.clients[client_id]
        self.clients[client_info.client_id] = client_info.model_dump(mode="json")
        self._save()

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if params.resource and params.resource.rstrip("/") != self.resource_url:
            raise AuthorizeError("invalid_target", "unknown resource")
        now = time.time()
        self.pending = {
            key: value for key, value in self.pending.items() if value[0] > now
        }
        while len(self.pending) >= MAX_PENDING_LOGINS:
            del self.pending[next(iter(self.pending))]
        request_id = secrets.token_urlsafe(32)
        self.pending[request_id] = (now + LOGIN_SECONDS, client.client_id, params)
        return f"{self.issuer_url}/login?request={request_id}"

    def locked_out(self) -> bool:
        cutoff = time.time() - LOCKOUT_SECONDS
        self.failed_logins = [at for at in self.failed_logins if at > cutoff]
        return len(self.failed_logins) >= MAX_FAILED_LOGINS

    def pending_login(self, request_id: str) -> tuple[str, AuthorizationParams] | None:
        entry = self.pending.get(request_id)
        if entry is None or entry[0] <= time.time():
            return None
        return entry[1], entry[2]

    def check_password(self, attempt: str) -> bool:
        if hmac.compare_digest(attempt.encode(), self.password):
            return True
        self.failed_logins.append(time.time())
        return False

    def approve(self, request_id: str) -> str:
        _, client_id, params = self.pending.pop(request_id)
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code,
            scopes=params.scopes or [],
            expires_at=time.time() + CODE_SECONDS,
            client_id=client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=self.resource_url,
        )
        return construct_redirect_uri(
            str(params.redirect_uri),
            code=code,
            state=params.state,
            iss=self.issuer_url,
        )

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        if self.codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "authorization code already used")
        return self._issue(client.client_id, authorization_code.scopes)

    def _issue(self, client_id: str, scopes: list[str]) -> OAuthToken:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        now = int(time.time())
        self.grants[self._digest(refresh)] = {
            "client_id": client_id,
            "scopes": scopes,
            "access": self._digest(access),
            "access_expires": now + ACCESS_TOKEN_SECONDS,
            "refresh_expires": now + REFRESH_TOKEN_SECONDS,
        }
        self._save()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_SECONDS,
            refresh_token=refresh,
            scope=" ".join(scopes) or None,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        grant = self.grants.get(self._digest(refresh_token))
        if grant is None or grant["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=grant["client_id"],
            scopes=grant["scopes"],
            expires_at=grant["refresh_expires"],
            resource=self.resource_url,
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        if self.grants.pop(self._digest(refresh_token.token), None) is None:
            raise TokenError("invalid_grant", "refresh token already used")
        return self._issue(client.client_id, scopes or refresh_token.scopes)

    async def load_access_token(self, token: str) -> AccessToken | None:
        digest = self._digest(token)
        for grant in self.grants.values():
            if (
                hmac.compare_digest(grant["access"], digest)
                and grant["access_expires"] > time.time()
            ):
                return AccessToken(
                    token=token,
                    client_id=grant["client_id"],
                    scopes=grant["scopes"],
                    expires_at=grant["access_expires"],
                    resource=self.resource_url,
                )
        return None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        digest = self._digest(token.token)
        self.grants = {
            key: grant
            for key, grant in self.grants.items()
            if digest not in (key, grant["access"])
        }
        self._save()


def login_page(
    request_id: str, redirect_host: str, error: str = "", status: int = 200
) -> HTMLResponse:
    message = f'<p role="alert">{html.escape(error)}</p>' if error else ""
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect MyFitnessPal</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 22rem; margin: 15vh auto; padding: 0 1rem; }}
h1 {{ font-size: 1.25rem; }}
input, button {{ font: inherit; width: 100%; box-sizing: border-box; padding: .6rem; margin-top: .5rem; }}
</style></head><body>
<h1>Connect MyFitnessPal</h1>
<p>This lets the client at <strong>{html.escape(redirect_host)}</strong> read and
change your food diary.</p>
{message}
<form method="post" action="/login">
<input type="hidden" name="request" value="{html.escape(request_id)}">
<label>Server password
<input type="password" name="password" autocomplete="current-password" required autofocus>
</label>
<button type="submit">Allow access</button>
</form></body></html>"""
    return HTMLResponse(body, status_code=status, headers=PAGE_HEADERS)


def _plain(text: str, status: int) -> Response:
    return Response(
        text, status_code=status, headers=PAGE_HEADERS, media_type="text/plain"
    )


async def handle_login(provider: OwnerProvider, request: Request) -> Response:
    if request.method == "POST":
        length = request.headers.get("content-length")
        if length is None or int(length) > MAX_FORM_BYTES:
            return _plain("Request too large.", 413)
        form = await request.form()
    else:
        form = request.query_params
    request_id = str(form.get("request", ""))
    pending = provider.pending_login(request_id)
    if pending is None:
        return _plain("This sign-in expired. Start again from Claude.", 400)
    redirect_host = urlsplit(str(pending[1].redirect_uri)).netloc
    if request.method != "POST":
        return login_page(request_id, redirect_host)
    if provider.locked_out():
        return _plain("Too many wrong passwords. Try again in 15 minutes.", 429)
    if not provider.check_password(str(form.get("password", ""))):
        return login_page(request_id, redirect_host, "Wrong password.", 401)
    return RedirectResponse(
        provider.approve(request_id), status_code=303, headers=PAGE_HEADERS
    )


class RemoteAccess:
    def __init__(self, public_url: str, password: str, state_path: Path):
        public_url = public_url.rstrip("/")
        parts = urlsplit(public_url)
        local = parts.hostname in ("localhost", "127.0.0.1")
        if not parts.netloc or not (
            parts.scheme == "https" or (parts.scheme == "http" and local)
        ):
            raise ValueError("MFP_MCP_PUBLIC_URL must be an https:// origin")
        if parts.path or parts.query or parts.fragment:
            raise ValueError(
                "MFP_MCP_PUBLIC_URL must be an origin without a path, "
                "like https://mfp.example.com"
            )
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"MFP_MCP_PASSWORD must be at least {MIN_PASSWORD_LENGTH} characters"
            )
        self.public_url = public_url
        self.host = parts.netloc
        self.resource_url = f"{public_url}/mcp"
        self.provider = OwnerProvider(
            password=password,
            issuer_url=public_url,
            resource_url=self.resource_url,
            state_path=state_path,
        )

    def server_options(self) -> dict:
        return {
            "auth_server_provider": self.provider,
            "auth": AuthSettings(
                issuer_url=self.public_url,
                resource_server_url=self.resource_url,
                validate_token_resource=True,
                client_registration_options=ClientRegistrationOptions(enabled=True),
                revocation_options=RevocationOptions(enabled=True),
            ),
        }

    def transport_security(self) -> TransportSecuritySettings:
        """Behind a tunnel or proxy the Host header is the public name, which
        the SDK's localhost-only default would reject."""
        return TransportSecuritySettings(
            allowed_hosts=[self.host],
            allowed_origins=[
                self.public_url,
                "https://claude.ai",
                "https://claude.com",
            ],
        )

    def add_login_route(self, server) -> None:
        @server.custom_route("/login", methods=["GET", "POST"])
        async def login(request: Request) -> Response:
            return await handle_login(self.provider, request)


def from_env() -> RemoteAccess | None:
    public_url = config.public_url_env()
    if not public_url:
        return None
    return RemoteAccess(
        public_url, config.password_env() or "", config.data_dir() / "oauth.json"
    )
