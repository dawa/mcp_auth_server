"""Authorization-server and resource-server metadata endpoints."""

from __future__ import annotations

from conftest import asgi_client

from mcp_auth.auth_server.app import build_app
from mcp_auth.config import BASE_SCOPE, CONFIG, SUPPORTED_SCOPES
from mcp_auth.resource_server.server import mcp


async def test_authorization_server_metadata() -> None:
    async with asgi_client(build_app(), CONFIG.as_issuer) as c:
        meta = (await c.get("/.well-known/oauth-authorization-server")).json()
    assert meta["issuer"] == CONFIG.as_issuer
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["client_id_metadata_document_supported"] is True
    assert meta["grant_types_supported"] == ["authorization_code"]
    assert set(meta["scopes_supported"]) == set(SUPPORTED_SCOPES)


async def test_jwks_endpoint() -> None:
    async with asgi_client(build_app(), CONFIG.as_issuer) as c:
        jwks = (await c.get("/jwks")).json()
    key = jwks["keys"][0]
    assert key["kty"] == "RSA"
    assert key["use"] == "sig"
    assert key["alg"] == "RS256"
    assert key["kid"]


async def test_protected_resource_metadata() -> None:
    app = mcp.streamable_http_app()
    async with asgi_client(app, CONFIG.resource_server_base, lifespan=False) as c:
        prm = (await c.get("/.well-known/oauth-protected-resource/mcp")).json()
    assert prm["resource"] == CONFIG.resource_url
    # The authorization server is advertised (trailing slash is normalized by the URL type).
    assert prm["authorization_servers"][0].rstrip("/") == CONFIG.as_issuer
    assert prm["scopes_supported"] == [BASE_SCOPE]


async def test_unauthenticated_request_is_challenged() -> None:
    app = mcp.streamable_http_app()
    async with asgi_client(app, CONFIG.resource_server_base, lifespan=False) as c:
        resp = await c.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Accept": "application/json, text/event-stream"},
        )
    assert resp.status_code == 401
    header = resp.headers["www-authenticate"]
    assert "resource_metadata=" in header
    assert "oauth-protected-resource" in header
