"""FastMCP resource server.

FastMCP, given a ``token_verifier`` and ``AuthSettings`` with a ``resource_server_url``,
automatically:
* serves RFC 9728 Protected Resource Metadata at
  ``/.well-known/oauth-protected-resource/mcp`` (listing the AS and supported scopes), and
* wraps the MCP endpoint so unauthenticated/invalid requests get ``401`` and tokens missing a
  ``required_scopes`` entry get ``403 insufficient_scope`` -- each with a ``WWW-Authenticate``
  header pointing back at the resource metadata.

We additionally enforce a finer-grained scope (``weather:read``) inside the protected tool to
demonstrate per-tool authorization and the spec's step-up flow.
"""

from __future__ import annotations

from pydantic import AnyHttpUrl

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP

from mcp_auth.config import BASE_SCOPE, CONFIG, PROTECTED_SCOPE
from mcp_auth.resource_server.verifier import JwtTokenVerifier


class InsufficientScopeError(Exception):
    """Raised by a tool when the caller's token lacks the required scope.

    The message embeds ``insufficient_scope`` and the missing scope so the client can detect
    it and perform a step-up re-authorization.
    """

    def __init__(self, required_scope: str) -> None:
        super().__init__(f"insufficient_scope: this tool requires the '{required_scope}' scope")
        self.required_scope = required_scope


mcp = FastMCP(
    "Demo Resource Server",
    json_response=True,
    stateless_http=True,
    host="localhost",
    port=CONFIG.rs_port,
    streamable_http_path="/mcp",
    token_verifier=JwtTokenVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(CONFIG.as_issuer),
        resource_server_url=AnyHttpUrl(CONFIG.resource_url),
        # Resource-level gate (also what Protected Resource Metadata advertises).
        required_scopes=[BASE_SCOPE],
    ),
)


@mcp.tool()
async def whoami() -> dict[str, object]:
    """Return the authenticated principal. Requires only the base connect scope."""
    token = get_access_token()
    assert token is not None  # guaranteed: the transport gate already required a valid token
    return {
        "subject": token.subject,
        "client_id": token.client_id,
        "scopes": token.scopes,
    }


@mcp.tool()
async def get_weather(city: str = "London") -> dict[str, str]:
    """Protected tool: return weather for a city. Requires the ``weather:read`` scope."""
    token = get_access_token()
    assert token is not None
    if PROTECTED_SCOPE not in token.scopes:
        raise InsufficientScopeError(PROTECTED_SCOPE)
    return {
        "city": city,
        "temperature": "22C",
        "condition": "Partly cloudy",
        "humidity": "65%",
    }


def main() -> None:
    """Run the resource server over streamable HTTP (used by the orchestrator)."""
    mcp.run(transport="streamable-http")


if __name__ == "__main__":
    main()
