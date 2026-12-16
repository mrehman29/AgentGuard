"""AgentGuard MCP server entry point for stdio transport (PLAN.md section 9, C.1).

Logs to stderr only so that stdout remains clean for MCP JSON-RPC protocol messages.

No API key is needed: whoever can start this process runs as the local user, with
access to the code, settings and databases, so it is trusted. Its session ids
belong to no client and have no client cap; session and global caps apply.
"""

from collections.abc import AsyncIterator
import logging
from pathlib import Path
import sys
from typing import Any, BinaryIO

import anyio
from mcp.server.stdio import stdio_server

# Ensure project root is on sys.path so app can be imported when run from any directory (C-15)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.mcp_server import mcp
from core import audit, auth, budget_store, limits, secrets
from core.config import aget_settings, get_settings
from core.providers import aclose_clients
from core.redaction import install_log_redaction

logger = logging.getLogger(__name__)


class BoundedStdin:
    """Async line reader capping each JSON-RPC line at max_bytes before decoding."""

    def __init__(self, stream: BinaryIO, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes

    def __aiter__(self) -> AsyncIterator[str]:
        return self

    async def __anext__(self) -> str:
        raw = await anyio.to_thread.run_sync(self._stream.readline, self._max_bytes + 1)
        if not raw:
            raise StopAsyncIteration
        if len(raw) > self._max_bytes:
            logger.warning(
                "Stdio MCP refused: request line exceeds MAX_REQUEST_BODY_BYTES (%d)",
                self._max_bytes,
            )
            raise StopAsyncIteration
        return raw.decode("utf-8", errors="replace")


async def arun_stdio(
    stdin_stream: BinaryIO | None = None,
    stdout: Any = None,
) -> None:
    """Run the MCP stdio server with a bounded stdin line reader."""
    install_log_redaction()
    await anyio.to_thread.run_sync(secrets.check_secret_permissions_at_startup)
    settings = await aget_settings()  # also fetches any key kept in a secret manager
    bounded_stdin: Any = BoundedStdin(stdin_stream or sys.stdin.buffer, settings.max_request_body_bytes)
    try:
        async with stdio_server(stdin=bounded_stdin, stdout=stdout) as (read_stream, write_stream):
            await mcp._mcp_server.run(
                read_stream,
                write_stream,
                mcp._mcp_server.create_initialization_options(),
            )
    finally:
        await aclose_clients()


if __name__ == "__main__":
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    install_log_redaction()
    settings = get_settings()
    audit.warn_if_unbounded_input(settings)
    budget_store.get_tracker()
    limits.check_store_at_startup()
    auth.mark_stdio()
    anyio.run(arun_stdio)
