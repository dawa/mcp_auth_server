"""Shared configuration for the PoC.

Everything runs on http://localhost. This is a deliberate, documented deviation from the
MCP Authorization spec, which mandates HTTPS for authorization-server endpoints and the
CIMD ``client_id`` URL. Localhost redirect URIs are explicitly permitted by the spec.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _host(port: int, path: str = "") -> str:
    return f"http://localhost:{port}{path}"


@dataclass(frozen=True)
class Config:
    # --- Authorization server -------------------------------------------------
    as_port: int = int(os.environ.get("MCP_AS_PORT", "9000"))

    # --- Resource (MCP) server ------------------------------------------------
    rs_port: int = int(os.environ.get("MCP_RS_PORT", "8001"))

    # --- Client CIMD host -----------------------------------------------------
    client_port: int = int(os.environ.get("MCP_CLIENT_PORT", "3000"))

    # --- Tokens ---------------------------------------------------------------
    token_ttl_seconds: int = 300

    @property
    def as_issuer(self) -> str:
        """OAuth issuer identifier for the authorization server (no trailing slash)."""
        return _host(self.as_port)

    @property
    def as_authorization_endpoint(self) -> str:
        return _host(self.as_port, "/authorize")

    @property
    def as_token_endpoint(self) -> str:
        return _host(self.as_port, "/token")

    @property
    def as_jwks_uri(self) -> str:
        return _host(self.as_port, "/jwks")

    @property
    def as_metadata_url(self) -> str:
        return _host(self.as_port, "/.well-known/oauth-authorization-server")

    @property
    def resource_server_base(self) -> str:
        """Base origin of the resource server."""
        return _host(self.rs_port)

    @property
    def resource_url(self) -> str:
        """Canonical resource identifier (RFC 8707 audience) = the MCP endpoint.

        This exact string is what the client sends as the ``resource`` parameter and what
        the resource server requires in the token's ``aud`` claim.
        """
        return _host(self.rs_port, "/mcp")

    @property
    def mcp_endpoint(self) -> str:
        """URL the MCP client connects to (same as the canonical resource URI)."""
        return self.resource_url

    @property
    def client_id(self) -> str:
        """CIMD client_id: an HTTP(S) URL with a path that serves the metadata document."""
        return _host(self.client_port, "/client.json")

    @property
    def client_redirect_uri(self) -> str:
        return _host(self.client_port, "/callback")


# Scopes -----------------------------------------------------------------------
# BASE_SCOPE is enforced globally by the resource server (needed to use it at all).
# PROTECTED_SCOPE is additionally required by the protected tool.
BASE_SCOPE = "mcp:connect"
PROTECTED_SCOPE = "weather:read"
SUPPORTED_SCOPES = [BASE_SCOPE, PROTECTED_SCOPE]

# Demo identity the authorization server "authenticates" (headless auto-approval).
DEMO_SUBJECT = "demo-user"

CONFIG = Config()
