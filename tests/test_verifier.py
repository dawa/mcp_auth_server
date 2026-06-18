"""Resource-server token verification, focusing on audience binding."""

from __future__ import annotations

import time
import types

import jwt
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from mcp_auth import keys
from mcp_auth.config import CONFIG
from mcp_auth.resource_server.verifier import JwtTokenVerifier


def _make_token(*, audience: str, scope: str = "mcp:connect", ttl: int = 300) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": CONFIG.as_issuer,
            "sub": "demo-user",
            "aud": audience,
            "client_id": CONFIG.client_id,
            "scope": scope,
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
        },
        keys.private_key_pem(),
        algorithm=keys.ALGORITHM,
        headers={"kid": keys.KEY_ID},
    )


@pytest.fixture
def verifier() -> JwtTokenVerifier:
    """A verifier whose JWKS lookup is short-circuited to the in-process public key
    (so unit tests need no live authorization server)."""
    v = JwtTokenVerifier()
    public_key = load_pem_public_key(keys.public_key_pem())
    fake_key = types.SimpleNamespace(key=public_key)
    v._jwk_client = types.SimpleNamespace(get_signing_key_from_jwt=lambda _token: fake_key)
    return v


async def test_valid_token_accepted(verifier: JwtTokenVerifier) -> None:
    token = _make_token(audience=CONFIG.resource_url, scope="mcp:connect weather:read")
    result = await verifier.verify_token(token)
    assert result is not None
    assert result.scopes == ["mcp:connect", "weather:read"]
    assert result.subject == "demo-user"
    assert result.client_id == CONFIG.client_id


async def test_wrong_audience_rejected(verifier: JwtTokenVerifier) -> None:
    token = _make_token(audience="http://localhost:8001/some-other-resource")
    assert await verifier.verify_token(token) is None


async def test_expired_token_rejected(verifier: JwtTokenVerifier) -> None:
    token = _make_token(audience=CONFIG.resource_url, ttl=-10)
    assert await verifier.verify_token(token) is None


async def test_garbage_token_rejected(verifier: JwtTokenVerifier) -> None:
    assert await verifier.verify_token("not.a.jwt") is None
