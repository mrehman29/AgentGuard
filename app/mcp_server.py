"""AgentGuard MCP server (PLAN.md sections 2, 5, 9, C.1).

Exposes FastMCP tools for policy checking, sandboxed execution, and budget status.
"""

import asyncio
from contextlib import suppress
import json
import logging
import re
import sqlite3
from pathlib import Path
from typing import Any

import mcp as mcp_sdk
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.server import Settings as FastMCPSettings
from mcp.server.transport_security import TransportSecuritySettings

from core import audit, auth, budget_store, guard_core, limits
from core.budget_store import only_dots, session_key
from core.pipeline import execute_guarded
from core.config import (
    DEFAULT_ALLOWED_ORIGINS,
    DEFAULT_MCP_ALLOWED_HOSTS,
    ConfigError,
    Settings,
    aget_settings,
    get_settings_without_secrets,
)
from core.schemas import GuardEvaluation, error_block

logger = logging.getLogger(__name__)

# DNS rebinding protection enabled with loopback allowed hosts & origins (C-02)
_transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=list(DEFAULT_MCP_ALLOWED_HOSTS),
    allowed_origins=list(DEFAULT_ALLOWED_ORIGINS),
)


def sync_transport_security(settings: Settings) -> None:
    """Keep both _transport_security and mcp.settings.transport_security in sync."""
    hosts = list(settings.mcp_allowed_hosts)
    origins = list(settings.mcp_allowed_origins)
    _transport_security.allowed_hosts[:] = hosts
    _transport_security.allowed_origins[:] = origins
    if mcp.settings.transport_security is not None:
        mcp.settings.transport_security.allowed_hosts[:] = hosts
        mcp.settings.transport_security.allowed_origins[:] = origins


def _listed(value: str, allowed: list[str]) -> bool:
    """The SDK's rule: an exact entry, or an "entry:*" with anything after the colon."""
    return value in allowed or any(
        entry.endswith(":*") and value.startswith(entry[:-1]) for entry in allowed
    )


async def allows_host(host: str) -> bool:
    # Case-sensitive: matches the MCP SDK's TransportSecurityMiddleware.
    settings = get_settings_without_secrets()
    sync_transport_security(settings)
    return _listed(host, list(settings.mcp_allowed_hosts))


async def allows_origin(origin: str) -> bool:
    # Case-sensitive: matches the MCP SDK's TransportSecurityMiddleware.
    settings = get_settings_without_secrets()
    sync_transport_security(settings)
    return _listed(origin, list(settings.mcp_allowed_origins))


class _WithholdSdkDetails(logging.Filter):
    """Replace an MCP SDK log message with where it came from.

    The SDK writes request headers (which may hold a misplaced key), session ids
    and parts of bodies into messages. What is said differs between versions, so
    records are chosen by their logger, never by their text.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        # Parts of the SDK log through the root logger, which others share.
        if record.name == "root" and not Path(record.pathname).is_relative_to(_SDK_DIR):
            return True
        error = record.exc_info[0] if record.exc_info else None
        record.msg = "MCP SDK message, details withheld: source=%s.%s error=%s"
        record.args = (
            record.module, record.funcName, "none" if error is None else error.__name__
        )
        record.exc_info = record.exc_text = record.stack_info = None
        return True


_SDK_DIR = Path(mcp_sdk.__file__).parent
_withhold = _WithholdSdkDetails()


def _withhold_sdk_log_details() -> None:
    """Filter the root logger and every logger of the SDK's server side.

    A logger's filter does not cover its children, so each is named. Importing
    FastMCP has made them all.
    """
    names = [
        name for name in logging.root.manager.loggerDict
        if name.startswith(("mcp.server.", "mcp.shared."))
    ]
    for name in ["", *names]:
        logging.getLogger(name).addFilter(_withhold)  # adding twice does nothing


_withhold_sdk_log_details()

# FastMCP would open a .env in the working directory, past the checks of core.config
# (#93). AgentGuard's settings come only from there, and every FastMCP setting is an
# argument below or the SDK's default. FastMCP takes no such option, so it is set on
# the SDK's class, before the first instance.
FastMCPSettings.model_config["env_file"] = None

mcp = FastMCP(
    "AgentGuard",
    transport_security=_transport_security,
    streamable_http_path="/",
)


SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _is_session_id(val: Any) -> bool:
    return (
        isinstance(val, str)
        and SESSION_ID_PATTERN.fullmatch(val) is not None
        and not only_dots(val)
    )


def _validate_session_id(val: Any) -> str:
    if not _is_session_id(val):
        raise ValueError("session_id must match ^[A-Za-z0-9_.-]{1,64}$ and not be only dots")
    return val


def _safe_session_id(val: Any) -> str:
    return val if _is_session_id(val) else "invalid"


def _caller() -> auth.Principal | None:
    """Who made this tool call, from the call's own HTTP request. None: refuse.

    Without a request the caller is local only in a process marked as stdio.
    An HTTP request is local or a client only if AuthMiddleware said so.
    """
    try:
        request = mcp.get_context().request_context.request
    except (LookupError, ValueError):
        request = None
    if request is None:
        principal = auth.LOCAL if auth.is_stdio() else None
    else:
        principal = getattr(request, "scope", {}).get(auth.PRINCIPAL_SCOPE_KEY)
    if principal is None:
        auth.log_refusal(
            getattr(request, "scope", {}), 401, "tool call without an identified caller"
        )
    return principal


async def _record_refusal(
    tracker: budget_store.SessionBudgetTracker,
    tr: audit.DecisionTrace,
    guard: GuardEvaluation,
    session_id: str,
    label: str,
) -> None:
    """Record a decision that is not going to be screened. A ledger error is ignored:
    the caller is refused either way.
    """
    try:
        await tracker.arecord(
            audit.decision_entry(tr, guard, session_id=session_id, source="mcp", label=label)
        )
    except Exception:
        logger.warning("ledger update failed")


def _safe_trace(
    request_id: str, tool_name: Any, args: Any, *, raw: str | None = None
) -> audit.DecisionTrace:
    try:
        return audit.trace(request_id, tool_name, args, raw=raw)
    except ConfigError:
        return audit.trace(request_id, tool_name, args, raw=raw, store_input=False)


def _reply(guard: GuardEvaluation, request_id: str) -> dict[str, Any]:
    return {**guard.model_dump(), "request_id": request_id}


def _unidentified() -> dict[str, Any]:
    return error_block("Authentication required.").model_dump()


async def _check_stdio_rate_limit(principal: auth.Principal, tool: str) -> str | None:
    """Enforce per-client rate limits on stdio MCP calls (HTTP MCP uses McpLimitMiddleware)."""
    if not auth.is_stdio():
        return None
    key = limits.client_key(principal)
    try:
        decision = await limits.rate_limiter.acheck_and_consume(key)
    except (sqlite3.Error, limits.LimitsStoreError, ConfigError):
        logger.exception("MCP %s limits unavailable", tool)
        return "Guard error. Failing closed."
    if not decision.allowed:
        logger.warning("MCP %s refused: rate limit exceeded (client=%s)", tool, key)
        return "Rate limit exceeded. Try again later."
    return None


def _validate_arg_str(val: str, name: str, max_len: int = 20_000) -> str:
    if not isinstance(val, str):
        raise TypeError(f"{name} must be text")
    if len(val) > max_len:
        raise ValueError(f"{name} exceeds maximum length of {max_len}")
    try:
        val.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return val


@mcp.tool()
async def guard_check_action(
    tool_name: str, args_json: str, session_id: str = "default"
) -> dict[str, Any]:
    """Screen an action before execution without running code."""
    principal = _caller()
    if principal is None:
        return _unidentified()
    client = principal.namespace
    request_id = audit.new_request_id()
    if refusal := await _check_stdio_rate_limit(principal, "guard_check_action"):
        return _reply(error_block(refusal), request_id)
    try:
        tracker = budget_store.get_tracker()
    except Exception:
        logger.exception("MCP guard_check_action budget tracker unavailable")
        return _reply(error_block("Guard error. Failing closed."), request_id)

    try:
        tool_name = _validate_arg_str(tool_name, "tool_name", max_len=64)
        args_json = _validate_arg_str(args_json, "args_json", max_len=20_000)
        session_id = _validate_session_id(session_id)
        args = json.loads(args_json)
        if not isinstance(args, dict):
            raise ValueError("args_json must be a JSON object")
    except Exception as exc:
        guard = error_block(f"Invalid request: {exc}.")
        # The received text, hashed as it came.
        tr = _safe_trace(request_id, tool_name, None, raw=args_json if isinstance(args_json, str) else None)
        await _record_refusal(
            tracker, tr, guard, session_key(client, _safe_session_id(session_id)), "check"
        )
        return _reply(guard, request_id)

    try:
        tr = audit.trace(request_id, tool_name, args)
    except ConfigError:
        logger.warning("MCP guard_check_action invalid config during trace")
        tr = audit.trace(request_id, tool_name, args, store_input=False)
        guard = error_block("Guard error. Failing closed.")
        await _record_refusal(tracker, tr, guard, session_key(client, session_id), "check")
        return _reply(guard, request_id)
    try:
        eval_result = await guard_core.evaluate_action(
            tool_name=tool_name,
            args=args,
            session_id=session_key(client, session_id),
            source="mcp",
            label="check",
            record=True,
            trace=tr,
        )
        return {**auth.public_guard(eval_result, principal).model_dump(), "request_id": request_id}
    except Exception:
        logger.exception("MCP guard_check_action failed")
        guard = error_block("Guard error. Failing closed.")
        await _record_refusal(tracker, tr, guard, session_key(client, session_id), "check")
        return _reply(guard, request_id)


@mcp.tool()
async def guard_execute_sandbox(
    code: str, session_id: str = "default", provider: str | None = None
) -> dict[str, Any]:
    """Execute Python code in the sandbox through the guarded pipeline."""
    principal = _caller()
    if principal is None:
        return _unidentified()
    client = principal.namespace
    request_id = audit.new_request_id()
    if refusal := await _check_stdio_rate_limit(principal, "guard_execute_sandbox"):
        return _reply(error_block(refusal), request_id)
    try:
        tracker = budget_store.get_tracker()
    except Exception:
        logger.exception("MCP guard_execute_sandbox budget tracker unavailable")
        return _reply(error_block("Guard error. Failing closed."), request_id)

    try:
        code = _validate_arg_str(code, "code", max_len=20_000)
        session_id = _validate_session_id(session_id)
        if provider is not None:
            provider = _validate_arg_str(provider, "provider", max_len=32)
    except Exception as exc:
        guard = error_block(f"Invalid request: {exc}.")
        tr = _safe_trace(request_id, "execute_python", None, raw=code if isinstance(code, str) else None)
        await _record_refusal(
            tracker, tr, guard, session_key(client, _safe_session_id(session_id)), "execute"
        )
        return _reply(guard, request_id)

    try:
        tr = audit.trace(request_id, "execute_python", {"code": code})
    except ConfigError:
        logger.warning("MCP guard_execute_sandbox invalid config during trace")
        tr = audit.trace(request_id, "execute_python", {"code": code}, store_input=False)
        guard = error_block("Guard error. Failing closed.")
        await _record_refusal(tracker, tr, guard, session_key(client, session_id), "execute")
        return _reply(guard, request_id)

    try:
        # Before the lease: nothing may fail between taking it and the block that returns it.
        settings = await aget_settings()
    except ConfigError:
        logger.warning("MCP guard_execute_sandbox invalid config")
        guard = error_block("Guard error. Failing closed.")
        await _record_refusal(tracker, tr, guard, session_key(client, session_id), "execute")
        return _reply(guard, request_id)

    key = limits.client_key(principal)
    try:
        lease_id = await limits.acquire_lease_cancellable(
            limits.run_limiter, key, settings=settings
        )
    except (sqlite3.Error, limits.LimitsStoreError):
        logger.exception("MCP guard_execute_sandbox limits store unavailable")
        return _reply(error_block("Guard error. Failing closed."), request_id)
    if lease_id is None:
        logger.warning(
            "MCP guard_execute_sandbox refused: concurrent run limit exceeded (client=%s)",
            key,
        )
        return _reply(error_block("Too many concurrent runs for this client."), request_id)

    ttl_sec = settings.run_lease_ttl_sec
    heartbeat = asyncio.create_task(
        limits.run_lease_heartbeat(limits.run_limiter, lease_id, ttl_sec)
    )
    try:
        result = await execute_guarded(
            intent="MCP sandbox execution",
            tool_name="execute_python",
            args={"code": code},
            session_id=session_key(client, session_id),
            provider=provider,
            source="mcp",
            label="execute",
            trace=tr,
        )
        return {**auth.public_result(result, principal).model_dump(), "request_id": request_id}
    except Exception:
        logger.exception("MCP guard_execute_sandbox failed")
        return _reply(error_block("Guard error. Failing closed."), request_id)
    finally:
        if not heartbeat.done():
            heartbeat.cancel()
        with suppress(asyncio.CancelledError):
            await heartbeat
        try:
            await asyncio.shield(limits.run_limiter.arelease(lease_id))
        except Exception:
            logger.exception("Failed to release MCP run lease %s", lease_id)


@mcp.tool()
async def guard_get_budget_status(session_id: str = "default") -> dict[str, Any]:
    """Get the current budget status for a session."""
    principal = _caller()
    if principal is None:
        return {"error": "Authentication required."}
    client = principal.namespace
    if refusal := await _check_stdio_rate_limit(principal, "guard_get_budget_status"):
        return {"error": refusal}
    try:
        tracker = budget_store.get_tracker()
    except Exception:
        logger.exception("MCP guard_get_budget_status budget tracker unavailable")
        return {"error": "Guard error. Failing closed."}

    if not _is_session_id(session_id):
        request_id = audit.new_request_id()
        guard = error_block("Invalid session_id")
        tr = _safe_trace(
            request_id, "guard_get_budget_status", None,
            raw=session_id if isinstance(session_id, str) else None,
        )
        await _record_refusal(tracker, tr, guard, session_key(client, "invalid"), "budget")
        return {"error": "Invalid session_id", "session_id": "invalid"}

    try:
        status = await tracker.acheck_budget(session_key(client, session_id))
        return auth.public_budget(status, principal).model_dump()
    except Exception:
        logger.exception("MCP check_budget failed")
        return {"error": "Guard error. Failing closed."}
