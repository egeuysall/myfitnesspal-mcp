import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from mcp.server.mcpserver import MCPServer
from starlette.testclient import TestClient

from myfitnesspal_mcp import remote_auth

PUBLIC = "https://mfp.example.com"
PASSWORD = "correct-horse-battery-staple"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


def make_client(state_path, password=PASSWORD):
    remote = remote_auth.RemoteAccess(PUBLIC, password, state_path)
    server = MCPServer("test", **remote.server_options())
    remote.add_login_route(server)
    app = server.streamable_http_app(transport_security=remote.transport_security())
    return TestClient(app, base_url=PUBLIC, follow_redirects=False)


@pytest.fixture
def client(tmp_path):
    with make_client(tmp_path / "oauth.json") as test_client:
        yield test_client


def register(client, redirect_uri=CALLBACK):
    return client.post(
        "/register",
        json={
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
        },
    )


def start_login(client, client_id, resource=f"{PUBLIC}/mcp"):
    response = client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "state": "abc",
            "resource": resource,
        },
    )
    return response.headers["location"]


def sign_in(client):
    client_id = register(client).json()["client_id"]
    request_id = parse_qs(urlsplit(start_login(client, client_id)).query)["request"][0]
    response = client.post("/login", data={"request": request_id, "password": PASSWORD})
    assert response.status_code == 303
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["state"] == ["abc"]
    return client_id, query["code"][0]


def exchange(client, client_id, code, verifier=VERIFIER):
    return client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
        },
    )


def refresh(client, client_id, token):
    return client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": token,
        },
    )


def initialize(client, token=None):
    headers = {"Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", json=INITIALIZE, headers=headers)


def test_mcp_requires_a_token(client):
    response = initialize(client)
    assert response.status_code == 401
    assert "resource_metadata" in response.headers["www-authenticate"]
    assert initialize(client, "made-up").status_code == 401


def test_full_sign_in_reaches_mcp(client):
    client_id, code = sign_in(client)
    tokens = exchange(client, client_id, code).json()
    assert initialize(client, tokens["access_token"]).status_code == 200


def test_foreign_redirect_uri_is_refused(client):
    assert register(client, "https://evil.example.com/cb").status_code == 400


def test_foreign_resource_gets_no_login_page(client):
    client_id = register(client).json()["client_id"]
    location = start_login(client, client_id, "https://other.example.com/mcp")
    assert "invalid_target" in location


def test_wrong_passwords_lock_out_even_the_right_one(client):
    client_id = register(client).json()["client_id"]
    request_id = parse_qs(urlsplit(start_login(client, client_id)).query)["request"][0]
    for _ in range(remote_auth.MAX_FAILED_LOGINS):
        wrong = client.post("/login", data={"request": request_id, "password": "no"})
        assert wrong.status_code == 401
    right = client.post("/login", data={"request": request_id, "password": PASSWORD})
    assert right.status_code == 429


def test_code_is_single_use_and_needs_the_verifier(client):
    client_id, code = sign_in(client)
    assert exchange(client, client_id, code, "w" * 64).status_code == 400
    assert exchange(client, client_id, code).status_code == 200
    assert exchange(client, client_id, code).status_code == 400


def test_refresh_rotates_both_tokens(client):
    client_id, code = sign_in(client)
    first = exchange(client, client_id, code).json()
    second = refresh(client, client_id, first["refresh_token"]).json()
    assert initialize(client, first["access_token"]).status_code == 401
    assert initialize(client, second["access_token"]).status_code == 200
    assert refresh(client, client_id, first["refresh_token"]).status_code == 400


def test_tokens_survive_restart_until_password_changes(tmp_path):
    path = tmp_path / "oauth.json"
    with make_client(path) as client:
        client_id, code = sign_in(client)
        tokens = exchange(client, client_id, code).json()
    saved = path.read_text()
    assert tokens["access_token"] not in saved
    assert tokens["refresh_token"] not in saved
    assert PASSWORD not in saved
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(saved)["grants"]
    with make_client(path) as client:
        assert initialize(client, tokens["access_token"]).status_code == 200
    with make_client(path, "a-brand-new-password-here") as client:
        assert initialize(client, tokens["access_token"]).status_code == 401


def test_foreign_host_is_refused(client):
    client_id, code = sign_in(client)
    token = exchange(client, client_id, code).json()["access_token"]
    response = client.post(
        "/mcp",
        json=INITIALIZE,
        headers={
            "Host": "evil.example.com",
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
        },
    )
    assert response.status_code == 421


@pytest.mark.parametrize(
    ("url", "password"),
    [
        ("http://mfp.example.com", PASSWORD),
        (f"{PUBLIC}/mcp", PASSWORD),
        (PUBLIC, "short"),
        (PUBLIC, ""),
    ],
)
def test_unsafe_settings_are_refused(tmp_path, url, password):
    with pytest.raises(ValueError):
        remote_auth.RemoteAccess(url, password, tmp_path / "oauth.json")
