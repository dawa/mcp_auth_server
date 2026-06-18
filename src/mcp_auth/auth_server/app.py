"""Starlette ASGI app implementing a minimal OAuth 2.1 authorization server.

Endpoints:
* ``GET  /.well-known/oauth-authorization-server`` -- RFC 8414 metadata.
* ``GET  /jwks``                                   -- public signing key (JWK Set).
* ``GET  /authorize``                              -- authorization-code request (auto-approved).
* ``POST /token``                                  -- authorization-code -> access-token exchange.

Supported subset: ``authorization_code`` grant, PKCE ``S256`` only, public clients
(``token_endpoint_auth_method = none``), and CIMD client registration. Consent is auto-approved
(headless) for the PoC: the AS "authenticates" a fixed demo subject and immediately issues a code.
"""

from __future__ import annotations

import contextlib
from urllib.parse import urlencode

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp_auth import keys
from mcp_auth.auth_server import cimd
from mcp_auth.auth_server.store import AuthCodeStore
from mcp_auth.auth_server.tokens import mint_access_token, verify_pkce
from mcp_auth.config import CONFIG, DEMO_SUBJECT, SUPPORTED_SCOPES


def _error(status: int, error: str, description: str) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


async def metadata(_: Request) -> JSONResponse:
    """RFC 8414 Authorization Server Metadata."""
    return JSONResponse(
        {
            "issuer": CONFIG.as_issuer,
            "authorization_endpoint": CONFIG.as_authorization_endpoint,
            "token_endpoint": CONFIG.as_token_endpoint,
            "jwks_uri": CONFIG.as_jwks_uri,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": SUPPORTED_SCOPES,
            # Advertise CIMD support so clients prefer it over DCR (MCP spec).
            "client_id_metadata_document_supported": True,
        }
    )


async def jwks(_: Request) -> JSONResponse:
    return JSONResponse(keys.jwks())


def _granted_scope(requested: str | None) -> str:
    """Intersect the requested scopes with what we support (auto-approval policy)."""
    if not requested:
        return ""  # no scope requested -> grant none
    granted = [s for s in requested.split() if s in SUPPORTED_SCOPES]
    return " ".join(granted)


async def authorize(request: Request) -> Response:
    """Authorization endpoint. Validates the request, fetches/validates the CIMD client,
    auto-approves consent, and redirects back with an authorization code."""
    q = request.query_params
    store: AuthCodeStore = request.app.state.store
    http: httpx.AsyncClient = request.app.state.http

    if q.get("response_type") != "code":
        return _error(400, "unsupported_response_type", "only response_type=code is supported")
    if q.get("code_challenge_method") != "S256":
        return _error(400, "invalid_request", "code_challenge_method must be S256")

    code_challenge = q.get("code_challenge")
    client_id = q.get("client_id")
    redirect_uri = q.get("redirect_uri")
    resource = q.get("resource")
    state = q.get("state")

    if not code_challenge:
        return _error(400, "invalid_request", "missing code_challenge")
    if not client_id or not redirect_uri:
        return _error(400, "invalid_request", "missing client_id or redirect_uri")
    # RFC 8707 resource indicator is mandatory in the MCP profile.
    if not resource:
        return _error(400, "invalid_request", "missing resource parameter (RFC 8707)")

    # CIMD: fetch the client's metadata document and validate it + the redirect URI.
    # Errors here concern client identity, so we must NOT redirect — return 400 directly.
    try:
        metadata_doc = await cimd.fetch_and_validate(client_id, http=http)
        cimd.validate_redirect_uri(metadata_doc, redirect_uri)
    except cimd.CimdError as exc:
        return _error(400, "invalid_client", str(exc))

    granted_scope = _granted_scope(q.get("scope"))

    # Auto-approved consent (headless): issue a code for the fixed demo subject.
    code = store.issue(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        resource=resource,
        scope=granted_scope,
        subject=DEMO_SUBJECT,
    )

    params = {"code": code}
    if state is not None:
        params["state"] = state
    return RedirectResponse(url=f"{redirect_uri}?{urlencode(params)}", status_code=302)


async def token(request: Request) -> JSONResponse:
    """Token endpoint: exchange an authorization code (+ PKCE verifier) for an access token."""
    store: AuthCodeStore = request.app.state.store
    form = await request.form()

    if form.get("grant_type") != "authorization_code":
        return _error(400, "unsupported_grant_type", "only authorization_code is supported")

    code = form.get("code")
    code_verifier = form.get("code_verifier")
    redirect_uri = form.get("redirect_uri")
    client_id = form.get("client_id")

    if not all([code, code_verifier, redirect_uri, client_id]):
        return _error(400, "invalid_request", "missing code, code_verifier, redirect_uri, or client_id")

    entry = store.consume(str(code))
    if entry is None:
        return _error(400, "invalid_grant", "authorization code is invalid or expired")
    if entry.client_id != client_id or entry.redirect_uri != redirect_uri:
        return _error(400, "invalid_grant", "client_id or redirect_uri does not match the code")
    if not verify_pkce(str(code_verifier), entry.code_challenge):
        return _error(400, "invalid_grant", "PKCE verification failed")

    # Bind the token's audience to the resource the code was issued for (RFC 8707).
    access_token, expires_in = mint_access_token(
        subject=entry.subject,
        audience=entry.resource,
        scope=entry.scope,
        client_id=entry.client_id,
    )
    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": entry.scope,
        }
    )


def build_app() -> Starlette:
    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette):
        app.state.store = AuthCodeStore()
        # Shared client used to fetch CIMD documents.
        async with httpx.AsyncClient(timeout=5.0) as http:
            app.state.http = http
            yield

    return Starlette(
        routes=[
            Route("/.well-known/oauth-authorization-server", metadata, methods=["GET"]),
            Route("/jwks", jwks, methods=["GET"]),
            Route("/authorize", authorize, methods=["GET"]),
            Route("/token", token, methods=["POST"]),
        ],
        lifespan=lifespan,
    )
