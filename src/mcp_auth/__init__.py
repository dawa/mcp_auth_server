"""Local proof of concept for the MCP Authorization spec (2025-11-25).

Three cooperating pieces:

* ``auth_server``     -- a minimal custom OAuth 2.1 authorization server (CIMD-aware).
* ``resource_server`` -- a FastMCP server acting as an OAuth 2.1 resource server.
* ``client``          -- a one-command MCP client that registers via Client ID Metadata
                         Documents and drives the full OAuth handshake.
"""

__all__ = ["config"]
