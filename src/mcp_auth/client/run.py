"""One-command MCP client.

Runs the full journey end to end and prints a readable trace:

1. Host the CIMD metadata document (so the AS can fetch it).
2. Probe the MCP server -> parse the 401 -> fetch PRM -> discover the AS.
3. Obtain an access token for the base scope and call an unprotected tool.
4. Call the protected tool, hit ``insufficient_scope``, perform a step-up re-authorization
   for the extra scope, and retry successfully.
"""

from __future__ import annotations

import asyncio
import threading
import time

import httpx
import uvicorn

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.types import CallToolResult

from mcp_auth.client import flow
from mcp_auth.client.metadata import build_metadata_app
from mcp_auth.config import BASE_SCOPE, CONFIG, PROTECTED_SCOPE


def _log(msg: str) -> None:
    print(f"  [client] {msg}")


class _BackgroundServer:
    """Run a uvicorn server in a daemon thread for the lifetime of a ``with`` block."""

    def __init__(self, app: object, port: int) -> None:
        config = uvicorn.Config(app, host="localhost", port=port, log_level="warning")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "_BackgroundServer":
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("CIMD metadata server failed to start")
            time.sleep(0.05)
        return self

    def __exit__(self, *_: object) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)


def _render(result: CallToolResult) -> str:
    if result.structuredContent:
        return str(result.structuredContent)
    return " ".join(getattr(c, "text", "") for c in result.content)


async def _call_tool(token: str, name: str, arguments: dict[str, object]) -> CallToolResult:
    headers = {"Authorization": f"Bearer {token}"}
    async with streamablehttp_client(CONFIG.mcp_endpoint, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(name, arguments)


async def run_client() -> None:
    print("\n=== MCP Authorization PoC: client run ===\n")
    async with httpx.AsyncClient(timeout=10.0) as http:
        # 1. Discovery: 401 -> PRM -> AS metadata.
        print("[1] Discovery")
        resource_metadata_url = await flow.discover_resource_metadata_url(http, log=_log)
        prm = await flow.fetch_protected_resource_metadata(http, resource_metadata_url, log=_log)
        as_meta = await flow.discover_authorization_server(http, prm.authorization_servers[0], log=_log)

        # 2. Initial authorization for the scopes the resource advertises (the base scope).
        print("\n[2] Authorization (CIMD + PKCE) for base scope")
        base_scopes = prm.scopes_supported or [BASE_SCOPE]
        token = await flow.authorize_and_get_token(http, as_meta, base_scopes, log=_log)

        # 3. Call the unprotected tool.
        print("\n[3] Call unprotected tool 'whoami'")
        whoami = await _call_tool(token.access_token, "whoami", {})
        _log(f"whoami -> {_render(whoami)}")

        # 4. Call the protected tool; expect insufficient_scope, then step up.
        print("\n[4] Call protected tool 'get_weather' (expect insufficient scope)")
        weather = await _call_tool(token.access_token, "get_weather", {"city": "Lisbon"})
        if weather.isError and "insufficient_scope" in _render(weather):
            _log(f"rejected: {_render(weather)}")
            print("\n[5] Step-up re-authorization for the extra scope")
            stepped = await flow.authorize_and_get_token(
                http, as_meta, [BASE_SCOPE, PROTECTED_SCOPE], log=_log
            )
            print("\n[6] Retry 'get_weather' with stepped-up token")
            weather = await _call_tool(stepped.access_token, "get_weather", {"city": "Lisbon"})
            if weather.isError:
                raise RuntimeError(f"protected tool still failing after step-up: {_render(weather)}")
            _log(f"get_weather -> {_render(weather)}")
        elif weather.isError:
            raise RuntimeError(f"unexpected error from get_weather: {_render(weather)}")
        else:
            _log(f"get_weather -> {_render(weather)} (token already had the scope)")

    print("\n=== Success: full CIMD + OAuth 2.1 + step-up flow completed ===\n")


def run_client_blocking() -> None:
    """Host the CIMD document and run the client flow to completion (blocking)."""
    # The CIMD document must be reachable by the AS before /authorize is called.
    with _BackgroundServer(build_metadata_app(), CONFIG.client_port):
        asyncio.run(run_client())


def main() -> None:
    run_client_blocking()


if __name__ == "__main__":
    main()
