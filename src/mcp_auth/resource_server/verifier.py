"""Access-token verifier for the resource server.

Implements the security-critical half of the MCP resource-server role: every inbound token
is checked for a valid signature (against the authorization server's published JWKS), a live
expiry, the correct issuer, and -- crucially -- that *this* server is the intended audience
(RFC 8707). A token minted for a different resource is rejected, which is what prevents token
reuse across services.
"""

from __future__ import annotations

import jwt
from jwt import PyJWKClient

from mcp.server.auth.provider import AccessToken, TokenVerifier

from mcp_auth import keys
from mcp_auth.config import CONFIG


class JwtTokenVerifier(TokenVerifier):
    """Verifies RS256 JWT access tokens issued by the PoC authorization server."""

    def __init__(
        self,
        *,
        jwks_uri: str | None = None,
        issuer: str | None = None,
        audience: str | None = None,
    ) -> None:
        self.jwks_uri = jwks_uri or CONFIG.as_jwks_uri
        self.issuer = issuer or CONFIG.as_issuer
        # The audience we require equals this server's canonical resource URI.
        self.audience = audience or CONFIG.resource_url
        # PyJWKClient fetches and caches the AS signing keys over HTTP.
        self._jwk_client = PyJWKClient(self.jwks_uri)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=[keys.ALGORITHM],
                audience=self.audience,  # rejects tokens not minted for this resource
                issuer=self.issuer,
                options={"require": ["exp", "aud", "iss"]},
            )
        except Exception:
            # Any failure (bad signature, wrong audience, expired, malformed) -> 401.
            return None

        scopes = claims.get("scope", "").split()
        return AccessToken(
            token=token,
            client_id=claims.get("client_id", claims.get("sub", "unknown")),
            scopes=scopes,
            expires_at=claims.get("exp"),
            resource=self.audience,
            subject=claims.get("sub"),
            claims=claims,
        )
