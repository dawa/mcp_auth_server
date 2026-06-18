"""In-memory store of issued authorization codes.

A code is single-use and short-lived. It captures everything the token endpoint must later
re-verify: the PKCE challenge, the resource (audience), the granted scope, the redirect URI,
and the client it was issued to. Process-local and non-persistent — sufficient for a PoC.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from threading import Lock

# Authorization codes expire quickly; they are exchanged immediately by the client.
CODE_TTL_SECONDS = 60


@dataclass(frozen=True)
class AuthCode:
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    scope: str
    subject: str
    created_at: float


class AuthCodeStore:
    def __init__(self) -> None:
        self._codes: dict[str, AuthCode] = {}
        self._lock = Lock()

    def issue(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        scope: str,
        subject: str,
    ) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._codes[code] = AuthCode(
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                resource=resource,
                scope=scope,
                subject=subject,
                created_at=time.monotonic(),
            )
        return code

    def consume(self, code: str) -> AuthCode | None:
        """Atomically remove and return a code, or None if missing/expired."""
        with self._lock:
            entry = self._codes.pop(code, None)
        if entry is None:
            return None
        if time.monotonic() - entry.created_at > CODE_TTL_SECONDS:
            return None
        return entry
