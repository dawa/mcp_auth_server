"""OAuth 2.1 discovery and authorization-code + PKCE handshake for the MCP client.

These functions implement, step by step, what the MCP authorization spec requires of a client:
unauthenticated probe -> parse the ``401`` challenge -> fetch Protected Resource Metadata ->
discover the authorization server -> PKCE authorization-code flow with the RFC 8707 ``resource``
parameter -> obtain an audience-bound access token.

CIMD registration is implicit: the client simply uses its metadata-document URL as the
``client_id``; the authorization server fetches and validates it during ``/authorize``.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from mcp_auth.config import CONFIG

Logger = Callable[[str], None]


def _noop(_: str) -> None:  # default logger
    pass


# --- Data models --------------------------------------------------------------


@dataclass(frozen=True)
class ProtectedResourceMetadata:
    resource: str
    authorization_servers: list[str]
    scopes_supported: list[str]


@dataclass(frozen=True)
class AuthServerMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    code_challenge_methods_supported: list[str]
    client_id_metadata_document_supported: bool
    raw: dict


@dataclass(frozen=True)
class TokenResult:
    access_token: str
    scope: str


# --- PKCE ---------------------------------------------------------------------


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_pkce() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) for the S256 method."""
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


# --- Discovery ----------------------------------------------------------------


def _parse_www_authenticate_param(header: str, key: str) -> str | None:
    match = re.search(rf'{key}="([^"]+)"', header)
    return match.group(1) if match else None


async def discover_resource_metadata_url(http: httpx.AsyncClient, *, log: Logger = _noop) -> str:
    """Probe the MCP endpoint without a token and extract the resource-metadata URL from the
    ``WWW-Authenticate`` header of the ``401`` response (RFC 9728 §5.1)."""
    resp = await http.post(
        CONFIG.mcp_endpoint,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Accept": "application/json, text/event-stream"},
    )
    if resp.status_code != 401:
        raise RuntimeError(f"expected 401 from unauthenticated probe, got {resp.status_code}")
    header = resp.headers.get("www-authenticate", "")
    url = _parse_www_authenticate_param(header, "resource_metadata")
    if not url:
        raise RuntimeError(f"401 did not advertise resource_metadata; header={header!r}")
    log(f"401 challenge -> resource_metadata={url}")
    return url


async def fetch_protected_resource_metadata(
    http: httpx.AsyncClient, url: str, *, log: Logger = _noop
) -> ProtectedResourceMetadata:
    doc = (await http.get(url)).raise_for_status().json()
    prm = ProtectedResourceMetadata(
        resource=doc["resource"],
        authorization_servers=doc["authorization_servers"],
        scopes_supported=doc.get("scopes_supported", []),
    )
    log(f"PRM: resource={prm.resource} as={prm.authorization_servers} scopes={prm.scopes_supported}")
    return prm


def _as_well_known_urls(issuer: str) -> list[str]:
    """Candidate AS-metadata URLs in the spec's priority order (handles path / no-path issuers)."""
    parsed = urlparse(issuer)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    if path:
        return [
            f"{base}/.well-known/oauth-authorization-server{path}",
            f"{base}/.well-known/openid-configuration{path}",
            f"{base}{path}/.well-known/openid-configuration",
        ]
    return [
        f"{base}/.well-known/oauth-authorization-server",
        f"{base}/.well-known/openid-configuration",
    ]


async def discover_authorization_server(
    http: httpx.AsyncClient, issuer: str, *, log: Logger = _noop
) -> AuthServerMetadata:
    """Try the well-known endpoints in order and return the first valid AS metadata."""
    last_error: Exception | None = None
    for url in _as_well_known_urls(issuer):
        try:
            doc = (await http.get(url)).raise_for_status().json()
        except (httpx.HTTPError, ValueError) as exc:
            last_error = exc
            continue
        log(f"AS metadata discovered at {url}")
        meta = AuthServerMetadata(
            issuer=doc["issuer"],
            authorization_endpoint=doc["authorization_endpoint"],
            token_endpoint=doc["token_endpoint"],
            code_challenge_methods_supported=doc.get("code_challenge_methods_supported", []),
            client_id_metadata_document_supported=doc.get("client_id_metadata_document_supported", False),
            raw=doc,
        )
        # PKCE S256 is mandatory in the MCP profile; refuse to proceed without it.
        if "S256" not in meta.code_challenge_methods_supported:
            raise RuntimeError("authorization server does not advertise PKCE S256 support")
        if not meta.client_id_metadata_document_supported:
            log("warning: AS does not advertise client_id_metadata_document_supported")
        return meta
    raise RuntimeError(f"could not discover authorization server metadata for {issuer}: {last_error}")


# --- Authorization-code + PKCE flow ------------------------------------------


async def authorize_and_get_token(
    http: httpx.AsyncClient,
    meta: AuthServerMetadata,
    scopes: list[str],
    *,
    log: Logger = _noop,
) -> TokenResult:
    """Run the authorization-code + PKCE flow for ``scopes`` and return the access token.

    Consent is auto-approved by the AS (headless), so the authorization request responds with
    a redirect we can read directly -- no browser or callback listener required.
    """
    verifier, challenge = make_pkce()
    state = secrets.token_urlsafe(16)

    auth_params = {
        "response_type": "code",
        "client_id": CONFIG.client_id,  # CIMD: client_id is the metadata-document URL
        "redirect_uri": CONFIG.client_redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
        "scope": " ".join(scopes),
        "resource": CONFIG.resource_url,  # RFC 8707 audience binding
    }
    log(f"GET {meta.authorization_endpoint} (scope='{' '.join(scopes)}', resource={CONFIG.resource_url})")
    auth_resp = await http.get(
        meta.authorization_endpoint, params=auth_params, follow_redirects=False
    )
    if auth_resp.status_code != 302:
        raise RuntimeError(f"authorize failed: {auth_resp.status_code} {auth_resp.text}")

    location = auth_resp.headers["location"]
    returned = parse_qs(urlparse(location).query)
    if returned.get("state", [None])[0] != state:
        raise RuntimeError("state mismatch in authorization response (possible CSRF)")
    if "code" not in returned:
        raise RuntimeError(f"no authorization code in redirect: {location}")
    code = returned["code"][0]
    log("received authorization code via redirect")

    token_resp = await http.post(
        meta.token_endpoint,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": CONFIG.client_redirect_uri,
            "client_id": CONFIG.client_id,
            "resource": CONFIG.resource_url,
        },
    )
    if token_resp.status_code != 200:
        raise RuntimeError(f"token exchange failed: {token_resp.status_code} {token_resp.text}")
    body = token_resp.json()
    log(f"access token issued (scope='{body.get('scope')}', expires_in={body.get('expires_in')}s)")
    return TokenResult(access_token=body["access_token"], scope=body.get("scope", ""))
