#!/usr/bin/env bash
# Single-command demo: starts the authorization server + resource server, then runs the
# CIMD-driven MCP client end-to-end and tears everything down.
set -euo pipefail

cd "$(dirname "$0")/.."

# Prefer the project venv if present; otherwise fall back to `uv run`.
if [[ -x ".venv/bin/python" ]]; then
  exec .venv/bin/python -m mcp_auth.demo
else
  exec uv run python -m mcp_auth.demo
fi
