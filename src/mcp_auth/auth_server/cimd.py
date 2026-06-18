"""Client ID Metadata Documents (CIMD) handling.

Implements draft-ietf-oauth-client-id-metadata-document-00 as used by the MCP authorization
spec: when a ``client_id`` is an HTTP(S) URL, the authorization server fetches that URL,
which must return a JSON metadata document describing the client. The server then validates
that the document genuinely belongs to that URL and that the requested redirect URI is one
the client published.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

# Required members per the MCP spec's CIMD section.
REQUIRED_FIELDS = ("client_id", "client_name", "redirect_uris")

# SSRF guard for this local PoC: the AS only fetches metadata from localhost. A real
# deployment would enforce an allowlist / block private address ranges per the draft's
# security considerations.
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class CimdError(Exception):
    """Raised when a client metadata document is missing, malformed, or untrusted."""


@dataclass(frozen=True)
class ClientMetadata:
    client_id: str
    client_name: str
    redirect_uris: list[str]
    raw: dict


def _is_url_client_id(client_id: str) -> bool:
    parsed = urlparse(client_id)
    return parsed.scheme in ("http", "https") and bool(parsed.path) and parsed.path != "/"


def _guard_ssrf(client_id: str) -> None:
    host = urlparse(client_id).hostname
    if host not in ALLOWED_HOSTS:
        raise CimdError(f"refusing to fetch CIMD from untrusted host: {host!r}")


async def fetch_and_validate(client_id: str, *, http: httpx.AsyncClient) -> ClientMetadata:
    """Fetch the metadata document at ``client_id`` and validate it.

    Validates: the client_id is a URL, the fetch succeeds and is JSON, all required fields
    are present, and the document's ``client_id`` exactly matches the URL it was fetched from.
    """
    if not _is_url_client_id(client_id):
        raise CimdError("client_id is not an https URL with a path component")
    _guard_ssrf(client_id)

    try:
        resp = await http.get(client_id, headers={"Accept": "application/json"})
        resp.raise_for_status()
        doc = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise CimdError(f"could not fetch/parse CIMD: {exc}") from exc

    if not isinstance(doc, dict):
        raise CimdError("CIMD document is not a JSON object")

    missing = [f for f in REQUIRED_FIELDS if f not in doc]
    if missing:
        raise CimdError(f"CIMD document missing required fields: {missing}")

    if doc["client_id"] != client_id:
        raise CimdError("CIMD document client_id does not match the fetch URL")

    redirect_uris = doc["redirect_uris"]
    if not isinstance(redirect_uris, list) or not all(isinstance(u, str) for u in redirect_uris):
        raise CimdError("CIMD redirect_uris must be a list of strings")

    return ClientMetadata(
        client_id=doc["client_id"],
        client_name=doc["client_name"],
        redirect_uris=redirect_uris,
        raw=doc,
    )


def validate_redirect_uri(metadata: ClientMetadata, redirect_uri: str) -> None:
    """Exact-match the requested redirect URI against the client's published list."""
    if redirect_uri not in metadata.redirect_uris:
        raise CimdError("redirect_uri is not registered in the client metadata document")
