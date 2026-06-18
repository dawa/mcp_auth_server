"""RSA signing key for the authorization server.

The key is generated once per process and shared between the AS (which signs access
tokens) and its JWKS endpoint (which publishes the public half so the resource server can
verify signatures). A stable ``kid`` ties the two together.

For a PoC an in-memory ephemeral key is sufficient; a real deployment would load a
persisted key from a secrets manager.
"""

from __future__ import annotations

import json
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_ID = "mcp-auth-poc-key-1"
ALGORITHM = "RS256"


@lru_cache(maxsize=1)
def _keypair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_key_pem() -> bytes:
    return _keypair().private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_pem() -> bytes:
    return _keypair().public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def jwks() -> dict[str, list[dict[str, str]]]:
    """Public key as a JWK Set for the AS ``/jwks`` endpoint."""
    # PyJWT renders the public key as a JWK; we add the routing fields a verifier needs.
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_keypair().public_key()))
    jwk.update({"kid": KEY_ID, "use": "sig", "alg": ALGORITHM})
    return {"keys": [jwk]}
