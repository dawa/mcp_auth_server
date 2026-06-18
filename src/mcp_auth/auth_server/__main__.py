"""Run the authorization server: ``python -m mcp_auth.auth_server``."""

import uvicorn

from mcp_auth.auth_server.app import build_app
from mcp_auth.config import CONFIG

if __name__ == "__main__":
    uvicorn.run(build_app(), host="localhost", port=CONFIG.as_port, log_level="warning")
