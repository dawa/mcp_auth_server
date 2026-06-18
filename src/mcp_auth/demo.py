"""Single-command orchestrator.

Starts the authorization server and the resource server as subprocesses, waits for both to
become healthy, runs the client end-to-end, then tears everything down. This is what
``scripts/run.sh`` (and ``mcp-auth-demo``) invoke.
"""

from __future__ import annotations

import subprocess
import sys
import time

import httpx

from mcp_auth.client.run import run_client_blocking
from mcp_auth.config import CONFIG


def _wait_until_healthy(url: str, *, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    last: str = ""
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=2.0)
            if resp.status_code == 200:
                return
            last = f"status {resp.status_code}"
        except httpx.HTTPError as exc:
            last = str(exc)
        time.sleep(0.2)
    raise RuntimeError(f"service at {url} never became healthy ({last})")


def _spawn(module: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-m", module])


def main() -> int:
    prm_url = f"{CONFIG.resource_server_base}/.well-known/oauth-protected-resource/mcp"
    procs: list[subprocess.Popen] = []
    try:
        print("Starting authorization server and resource server...")
        procs.append(_spawn("mcp_auth.auth_server"))
        procs.append(_spawn("mcp_auth.resource_server.server"))

        _wait_until_healthy(CONFIG.as_metadata_url)
        _wait_until_healthy(prm_url)
        print("Both servers healthy.\n")

        run_client_blocking()
        return 0
    except Exception as exc:  # surface failures with a non-zero exit
        print(f"\nDEMO FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
