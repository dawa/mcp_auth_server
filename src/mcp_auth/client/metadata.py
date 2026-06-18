"""The client's Client ID Metadata Document and a tiny server that hosts it.

For CIMD, the client's ``client_id`` is the URL where this document lives. During the
authorization request the authorization server fetches that URL, so the document must be
reachable before the client calls ``/authorize``. This module builds the document and a
minimal Starlette app to serve it at ``/client.json``.
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_auth.config import CONFIG


def client_metadata_document() -> dict[str, object]:
    """The CIMD document. ``client_id`` MUST equal the URL this is served from."""
    return {
        "client_id": CONFIG.client_id,
        "client_name": "MCP Auth PoC Client",
        "redirect_uris": [CONFIG.client_redirect_uri],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }


def build_metadata_app() -> Starlette:
    async def serve_document(_: Request) -> JSONResponse:
        return JSONResponse(client_metadata_document())

    return Starlette(routes=[Route("/client.json", serve_document, methods=["GET"])])
