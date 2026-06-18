"""Minimal custom OAuth 2.1 authorization server (CIMD-aware) for the PoC."""

from mcp_auth.auth_server.app import build_app

__all__ = ["build_app"]
