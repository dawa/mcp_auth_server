"""Shared test helpers."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator

import httpx
from asgi_lifespan import LifespanManager
from starlette.applications import Starlette


@contextlib.asynccontextmanager
async def asgi_client(
    app: Starlette, base_url: str, *, lifespan: bool = True
) -> AsyncIterator[httpx.AsyncClient]:
    """An httpx client wired to an ASGI app.

    ``lifespan=False`` skips startup/shutdown -- useful for the FastMCP app, whose
    streamable session manager can only be started once per process and is not needed for
    routes (metadata, auth challenges) that never reach the MCP session.
    """
    transport = httpx.ASGITransport(app=app)
    if not lifespan:
        async with httpx.AsyncClient(transport=transport, base_url=base_url) as client:
            yield client
        return
    async with LifespanManager(app):
        async with httpx.AsyncClient(transport=transport, base_url=base_url) as client:
            yield client
