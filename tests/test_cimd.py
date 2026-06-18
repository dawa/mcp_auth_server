"""Client ID Metadata Document fetching and validation."""

from __future__ import annotations

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_auth.auth_server import cimd
from mcp_auth.client.metadata import build_metadata_app, client_metadata_document
from mcp_auth.config import CONFIG


def _client_for(app: Starlette) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost")


def _app_serving(doc: dict) -> Starlette:
    async def serve(_: object) -> JSONResponse:
        return JSONResponse(doc)

    return Starlette(routes=[Route("/client.json", serve, methods=["GET"])])


async def test_valid_document_passes() -> None:
    async with _client_for(build_metadata_app()) as http:
        meta = await cimd.fetch_and_validate(CONFIG.client_id, http=http)
    assert meta.client_id == CONFIG.client_id
    assert CONFIG.client_redirect_uri in meta.redirect_uris


async def test_non_url_client_id_rejected() -> None:
    async with _client_for(build_metadata_app()) as http:
        with pytest.raises(cimd.CimdError):
            await cimd.fetch_and_validate("not-a-url", http=http)


async def test_untrusted_host_rejected_ssrf() -> None:
    async with _client_for(build_metadata_app()) as http:
        with pytest.raises(cimd.CimdError):
            await cimd.fetch_and_validate("http://evil.example.com/client.json", http=http)


async def test_client_id_must_match_url() -> None:
    doc = dict(client_metadata_document(), client_id="http://localhost:3000/different.json")
    async with _client_for(_app_serving(doc)) as http:
        with pytest.raises(cimd.CimdError):
            await cimd.fetch_and_validate(CONFIG.client_id, http=http)


async def test_missing_required_field_rejected() -> None:
    doc = client_metadata_document()
    del doc["redirect_uris"]
    async with _client_for(_app_serving(doc)) as http:
        with pytest.raises(cimd.CimdError):
            await cimd.fetch_and_validate(CONFIG.client_id, http=http)


async def test_unregistered_redirect_uri_rejected() -> None:
    async with _client_for(build_metadata_app()) as http:
        meta = await cimd.fetch_and_validate(CONFIG.client_id, http=http)
    with pytest.raises(cimd.CimdError):
        cimd.validate_redirect_uri(meta, "http://localhost:3000/evil-callback")
