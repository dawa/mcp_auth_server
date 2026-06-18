"""Access-token minting and PKCE verification."""

from __future__ import annotations

import base64
import hashlib

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from mcp_auth import keys
from mcp_auth.auth_server import tokens
from mcp_auth.config import CONFIG


def _challenge_for(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def test_pkce_roundtrip() -> None:
    verifier = "a-sufficiently-long-code-verifier-value-123456"
    assert tokens.verify_pkce(verifier, _challenge_for(verifier)) is True
    assert tokens.verify_pkce("wrong-verifier", _challenge_for(verifier)) is False


def test_minted_token_claims() -> None:
    token, expires_in = tokens.mint_access_token(
        subject="demo-user",
        audience=CONFIG.resource_url,
        scope="mcp:connect weather:read",
        client_id=CONFIG.client_id,
    )
    public_key = load_pem_public_key(keys.public_key_pem())
    claims = jwt.decode(
        token,
        public_key,
        algorithms=[keys.ALGORITHM],
        audience=CONFIG.resource_url,
        issuer=CONFIG.as_issuer,
    )
    assert claims["aud"] == CONFIG.resource_url
    assert claims["sub"] == "demo-user"
    assert claims["client_id"] == CONFIG.client_id
    assert claims["scope"] == "mcp:connect weather:read"
    assert expires_in == CONFIG.token_ttl_seconds
    assert claims["exp"] > claims["iat"]
