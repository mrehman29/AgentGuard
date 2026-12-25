"""Platform support checks for AgentGuard."""

from __future__ import annotations

import sys
from types import ModuleType

UNSUPPORTED_PLATFORM_MESSAGE = (
    "AgentGuard requires POSIX file locking (fcntl) on Linux or macOS; "
    "Windows is not supported."
)


def require_posix_locking(fcntl_module: ModuleType | None = None) -> ModuleType:
    """Return the POSIX ``fcntl`` module or raise a clear startup error."""
    if fcntl_module is None:
        if sys.platform == "win32":
            raise RuntimeError(UNSUPPORTED_PLATFORM_MESSAGE)
        try:
            import fcntl as fcntl_module
        except ImportError as exc:
            raise RuntimeError(UNSUPPORTED_PLATFORM_MESSAGE) from exc
    return fcntl_module
