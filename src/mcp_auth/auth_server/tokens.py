"""Access-token minting and PKCE verification for the authorization server.

Access tokens are self-contained RS256 JWTs. The ``aud`` claim is set to the canonical
resource URI the client requested via the ``resource`` parameter (RFC 8707), which is how
the resource server later proves a token was minted for it specifically.
"""

from __future__ import annotations

import base64
import hashlib
import time

import jwt

from mcp_auth import keys
from mcp_auth.config import CONFIG


def _b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    """Verify an S256 PKCE challenge: BASE64URL(SHA256(verifier)) == challenge."""
    expected = _b64url_no_pad(hashlib.sha256(code_verifier.encode("ascii")).digest())
    # Constant-time compare to avoid leaking timing information.
    import hmac

    return hmac.compare_digest(expected, code_challenge)


def mint_access_token(*, subject: str, audience: str, scope: str, client_id: str) -> tuple[str, int]:
    """Mint a signed access token bound to ``audience``.

    Returns the encoded JWT and its lifetime in seconds.
    """
    now = int(time.time())
    expires_in = CONFIG.token_ttl_seconds
    payload = {
        "iss": CONFIG.as_issuer,
        "sub": subject,
        "aud": audience,
        "client_id": client_id,
        "scope": scope,
        "iat": now,
        "nbf": now,
        "exp": now + expires_in,
    }
    token = jwt.encode(
        payload,
        keys.private_key_pem(),
        algorithm=keys.ALGORITHM,
        headers={"kid": keys.KEY_ID},
    )
    return token, expires_in
