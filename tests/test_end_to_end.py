"""Full single-command integration test.

Runs the actual orchestrator (`python -m mcp_auth.demo`), which starts the authorization
server and resource server, then drives the CIMD + OAuth 2.1 + step-up client flow against
them. Asserts the whole journey completes successfully.
"""

from __future__ import annotations

import subprocess
import sys


def test_demo_runs_end_to_end() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "mcp_auth.demo"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    # Key milestones of the handshake.
    assert "401 challenge -> resource_metadata=" in output
    assert "AS metadata discovered" in output
    assert "insufficient_scope" in output  # protected tool rejected before step-up
    assert "Step-up re-authorization" in output
    assert "Success: full CIMD + OAuth 2.1 + step-up flow completed" in output
