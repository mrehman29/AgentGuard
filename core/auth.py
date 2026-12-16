"""API keys, console sessions and the identity of each caller.

Keys are managed with `python -m core.auth`. Only a salted scrypt hash of a key
and a SHA-256 of a console session token are stored, in AUTH_DB_PATH. A client
is a key name; the ledger keeps its sessions apart (core.budget_store) and
applies its cap. Local callers (stdio MCP, AUTH_MODE=disabled) have no client.
"""

import argparse
import asyncio
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import sqlite3
import stat
import sys
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache, partial
from pathlib import Path
from typing import Any, TypeVar

from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from starlette._utils import get_route_path  # the path the router matches
from starlette.responses import JSONResponse, PlainTextResponse, Response

from core.budget_store import client_refusal, only_dots, split_session_key, to_nano
from core.config import NANO_PER_GBP, get_settings_without_secrets
from core.schemas import (
    BudgetStatus,
    GuardEvaluation,
    LedgerEntry,
    LedgerView,
    PipelineStepResult,
    Stage,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")

ROLES = ("admin", "client")
LOCAL_NAME = "local"
RESERVED_NAMES = (LOCAL_NAME, "invalid")
NAME_PATTERN = re.compile(r"[a-z0-9_.-]{1,32}")
KEY_PATTERN = re.compile(r"ag_([0-9a-f]{12})_[A-Za-z0-9_-]{43}")
TOKEN_PATTERN = re.compile(r"ags_[A-Za-z0-9_-]{43}")

COOKIE_NAME = "agentguard_session"
SECURE_COOKIE_NAME = "__Host-agentguard_session"
CSRF_HEADER = "x-csrf-token"
CONSOLE_HEADER = "x-requested-with"
CONSOLE_HEADER_VALUE = "AgentGuard"
# How deep a request path is followed when expiring a repeated session cookie.
MAX_EXPIRED_SEGMENTS = 8
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9_.~-]{1,64}")
PRINCIPAL_SCOPE_KEY = "agentguard.principal"
# The console session token, set only when the cookie identified the caller.
SESSION_SCOPE_KEY = "agentguard.session"
LOGIN_PATH = "/api/auth/login"
# Reachable without credentials, as are /static/* and POST LOGIN_PATH.
# Everything else is refused by default.
PUBLIC_PATHS = frozenset({"/", "/health"})
PUBLIC_PREFIX = "/static/"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
FORWARDING_HEADERS = (b"forwarded", b"x-forwarded-for", b"x-real-ip")

SCHEMA_VERSION = 1
BUSY_TIMEOUT_SEC = 5.0
SCRYPT_SLOTS = 4  # scrypt runs at once; one for each key id
SLOT_WAIT_SEC = 1.0
VERIFIED_CACHE_SIZE = 1024
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}

_SCHEMA = (
    """CREATE TABLE api_keys (
        key_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        salt BLOB NOT NULL,
        hash BLOB NOT NULL,
        created_at REAL NOT NULL,
        revoked_at REAL
    )""",
    """CREATE TABLE console_sessions (
        token_hash TEXT PRIMARY KEY,
        key_id TEXT NOT NULL,
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )""",
)


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    namespace: str | None  # the client id; None: a trusted local caller

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


LOCAL = Principal(name=LOCAL_NAME, role="admin", namespace=None)


class AuthBusy(RuntimeError):
    """No scrypt slot became free in time. Try again."""


class AuthStoreError(RuntimeError):
    """The key database cannot be used safely."""


def is_client_name(name: str) -> bool:
    return (
        NAME_PATTERN.fullmatch(name) is not None
        and name not in RESERVED_NAMES
        and not only_dots(name)
    )


# --- stdio trust ---

_stdio = False


def mark_stdio() -> None:
    """Trust tool calls that carry no HTTP request. Only app/mcp_stdio.py calls this."""
    global _stdio
    _stdio = True


def is_stdio() -> bool:
    return _stdio


# --- the key database ---

_create_lock = threading.Lock()


def _prepare_file(path: Path) -> None:
    """Create the database for its owner only, or tighten a looser one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never open and close an existing database here: closing any descriptor of
    # a file drops this process's SQLite locks on it.
    with _create_lock:
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            try:
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)
    for suffix in ("", "-wal", "-shm", "-journal"):
        file = path.with_name(path.name + suffix)
        try:
            mode = stat.S_IMODE(file.stat().st_mode)
            if mode & 0o077:
                file.chmod(mode & 0o700)
                if stat.S_IMODE(file.stat().st_mode) & 0o077:
                    raise AuthStoreError(f"{file} must be readable by its owner only")
        except FileNotFoundError:
            if not suffix:
                raise


def _state(db: sqlite3.Connection) -> tuple[int, int]:
    """(schema version, number of schema objects), read in one statement."""
    return db.execute(
        "SELECT (SELECT user_version FROM pragma_user_version),"
        " (SELECT COUNT(*) FROM sqlite_master)"
    ).fetchone()


_Layout = dict[str, list[tuple[Any, ...]]]


def _layout(db: sqlite3.Connection) -> _Layout:
    """The columns of our tables: name, type, NOT NULL, default, place in the key."""
    found: _Layout = {}
    for table, *column in db.execute(
        "SELECT m.name, c.name, c.type, c.\"notnull\", c.dflt_value, c.pk"
        " FROM sqlite_master AS m, pragma_table_info(m.name) AS c"
        " WHERE m.type = 'table' AND m.name IN ('api_keys', 'console_sessions')"
        " ORDER BY m.name, c.cid"
    ):
        found.setdefault(table, []).append(tuple(column))
    return found


@cache
def _expected_layout() -> _Layout:
    with closing(sqlite3.connect(":memory:")) as db:
        for statement in _SCHEMA:
            db.execute(statement)
        return _layout(db)


def _check_layout(db: sqlite3.Connection) -> None:
    """Refuse a database of our version whose tables are not ours. Changes nothing."""
    found = _layout(db)
    for table, columns in _expected_layout().items():
        if table not in found:
            raise AuthStoreError(f"the key database has no {table} table")
        if found[table] != columns:
            raise AuthStoreError(f"the key database has an incompatible {table} table")


def _unknown(version: int) -> AuthStoreError:
    return AuthStoreError(
        f"the key database has an unknown layout (user_version {version});"
        f" this version of AgentGuard reads {SCHEMA_VERSION}"
    )


def _create_schema(db: sqlite3.Connection) -> None:
    """Make an empty database current, in one transaction. Refuse any other."""
    deadline = time.monotonic() + BUSY_TIMEOUT_SEC
    while True:
        try:
            version, objects = _state(db)
            if version == SCHEMA_VERSION:
                return
            if version != 0 or objects:
                raise _unknown(version)
            # Can report "locked" at once, ignoring the busy timeout.
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            version, objects = _state(db)
            if version == 0 and not objects:
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise _unknown(version)
            db.execute("COMMIT")
            return
        except sqlite3.OperationalError as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            if "locked" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


@contextmanager
def _database() -> Iterator[sqlite3.Connection]:
    path = get_settings_without_secrets().auth_db_path
    _prepare_file(path)
    db = sqlite3.connect(path, timeout=BUSY_TIMEOUT_SEC, isolation_level=None)
    try:
        if _state(db)[0] != SCHEMA_VERSION:
            _create_schema(db)
        _check_layout(db)
        yield db
    finally:
        db.close()  # rolls back anything not committed


@contextmanager
def _write_transaction() -> Iterator[sqlite3.Connection]:
    with _database() as db:
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.execute("COMMIT")


# --- keys ---


def _hash(key: str, salt: bytes) -> bytes:
    return hashlib.scrypt(key.encode(), salt=salt, **_SCRYPT)


def create_key(name: str, role: str) -> str:
    """Store a new key's hash and return the key, which is not kept anywhere."""
    if not is_client_name(name):
        raise ValueError(
            "name must match [a-z0-9_.-]{1,32}, not be only dots, and not be 'local' or 'invalid'"
        )
    if role not in ROLES:
        raise ValueError(f"role must be one of: {', '.join(ROLES)}")
    key_id = secrets.token_hex(6)
    key = f"ag_{key_id}_{secrets.token_urlsafe(32)}"
    salt = secrets.token_bytes(16)
    digest = _hash(key, salt)
    with _write_transaction() as db:
        other = db.execute(
            "SELECT role FROM api_keys WHERE name = ? AND revoked_at IS NULL AND role != ?",
            (name, role),
        ).fetchone()
        if other is not None:
            raise ValueError(f"{name} already has an active {other[0]} key")
        db.execute(
            "INSERT INTO api_keys (key_id, name, role, salt, hash, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (key_id, name, role, salt, digest, time.time()),
        )
    return key


def revoke(key_id: str | None = None, name: str | None = None) -> int:
    """Revoke one key, or every key of a name, and end their console sessions.

    Returns how many keys were revoked.
    """
    if (key_id is None) == (name is None):
        raise ValueError("give a key id or a name")
    if key_id is not None:
        value: str | None = key_id
        revoke_keys = "UPDATE api_keys SET revoked_at = ? WHERE key_id = ? AND revoked_at IS NULL"
        end_sessions = (
            "DELETE FROM console_sessions WHERE key_id IN"
            " (SELECT key_id FROM api_keys WHERE key_id = ?)"
        )
    else:
        value = name
        revoke_keys = "UPDATE api_keys SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL"
        end_sessions = (
            "DELETE FROM console_sessions WHERE key_id IN"
            " (SELECT key_id FROM api_keys WHERE name = ?)"
        )
    with _write_transaction() as db:
        count = db.execute(revoke_keys, (time.time(), value)).rowcount
        db.execute(end_sessions, (value,))
    return count


def list_keys() -> list[tuple[str, str, str, bool]]:
    """(key id, name, role, active) in creation order."""
    with _database() as db:
        rows = db.execute(
            "SELECT key_id, name, role, revoked_at IS NULL FROM api_keys"
            " ORDER BY created_at, rowid"
        ).fetchall()
    return [(key_id, name, role, bool(active)) for key_id, name, role, active in rows]


def _key_names() -> list[str]:
    # Disabled mode may have no key database, and listing must not make one.
    if not get_settings_without_secrets().auth_db_path.exists():
        return []
    with _database() as db:
        return [row[0] for row in db.execute("SELECT DISTINCT name FROM api_keys")]


async def key_names() -> list[str]:
    """Every name that has or had a key. No ids, roles or hashes."""
    return await _run(_read_pool, _key_names)


def end_sessions() -> int:
    """End every console session. Returns how many there were."""
    with _write_transaction() as db:
        return db.execute("DELETE FROM console_sessions").rowcount


# --- verification ---

# Separate pools, so scrypt runs and a blocked write never delay the read that
# identifies a caller whose key is already verified.
_read_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="agentguard-auth-read")
_write_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="agentguard-auth-write")
_scrypt_pool = ThreadPoolExecutor(
    max_workers=SCRYPT_SLOTS, thread_name_prefix="agentguard-auth-scrypt"
)


async def _run(pool: ThreadPoolExecutor, func: Callable[..., T], *args: Any) -> T:
    return await asyncio.get_running_loop().run_in_executor(pool, partial(func, *args))


class _Slots:
    """The scrypt limits of one event loop."""

    def __init__(self) -> None:
        self.total = asyncio.Semaphore(SCRYPT_SLOTS)
        # Only ids found in the database, so this cannot grow beyond them.
        self.per_key: dict[str, asyncio.Lock] = {}


_slots: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _Slots]" = (
    weakref.WeakKeyDictionary()
)

# (key id, SHA-256 of the key) -> the stored hash it matched. Saves scrypt only:
# the key's row is still read on every request, so revocation is immediate.
_verified: "OrderedDict[tuple[str, bytes], bytes]" = OrderedDict()
_verified_lock = threading.Lock()


def _is_verified(seen: tuple[str, bytes], stored: bytes) -> bool:
    with _verified_lock:
        if _verified.get(seen) != stored:
            return False
        _verified.move_to_end(seen)
        return True


def _remember(seen: tuple[str, bytes], stored: bytes) -> None:
    with _verified_lock:
        _verified[seen] = stored
        _verified.move_to_end(seen)
        while len(_verified) > VERIFIED_CACHE_SIZE:
            _verified.popitem(last=False)


def _check_secret(key: str, salt: bytes, seen: tuple[str, bytes], stored: bytes) -> bool:
    if not hmac.compare_digest(_hash(key, salt), stored):
        return False
    # Before the slot is freed, so whoever waited for it finds this.
    _remember(seen, stored)
    return True


async def _matches(key_id: str, key: str, salt: bytes, stored: bytes) -> bool:
    """Compare a key with its stored hash, within the scrypt limits."""
    seen = (key_id, hashlib.sha256(key.encode()).digest())
    if _is_verified(seen, stored):
        return True
    loop = asyncio.get_running_loop()
    slots = _slots.setdefault(loop, _Slots())
    per_key = slots.per_key.setdefault(key_id, asyncio.Lock())
    try:
        # Only waiting for a slot is timed: no ledger call runs under a timeout.
        async with asyncio.timeout(SLOT_WAIT_SEC):
            await per_key.acquire()
            try:
                await slots.total.acquire()
            except BaseException:
                per_key.release()
                raise
    except TimeoutError:
        raise AuthBusy("no scrypt slot is free") from None

    def release() -> None:
        slots.total.release()
        per_key.release()

    if _is_verified(seen, stored):  # verified while this call waited
        release()
        return True
    try:
        work = _scrypt_pool.submit(_check_secret, key, salt, seen, stored)
    except BaseException:
        release()
        raise

    def finished(_: Any) -> None:
        # In the worker thread. A cancelled caller's slot is freed only now.
        try:
            loop.call_soon_threadsafe(release)
        except RuntimeError:
            pass  # the loop has closed, and its slots with it

    work.add_done_callback(finished)
    return await asyncio.wrap_future(work)


def _key_row(key_id: str) -> tuple[str, str, bytes, bytes] | None:
    with _database() as db:
        return db.execute(
            "SELECT name, role, salt, hash FROM api_keys"
            " WHERE key_id = ? AND revoked_at IS NULL",
            (key_id,),
        ).fetchone()


async def verify_key(key: str) -> Principal | None:
    """The key's owner, or None. Raises AuthBusy if it cannot be checked now."""
    match = KEY_PATTERN.fullmatch(key)
    if match is None:
        return None
    key_id = match[1]
    row = await _run(_read_pool, _key_row, key_id)
    if row is None:
        return None
    name, role, salt, stored = row
    if not await _matches(key_id, key, salt, stored):
        return None
    # Read again: the key may have been revoked while it was being checked.
    if await _run(_read_pool, _key_row, key_id) is None:
        return None
    return Principal(name=name, role=role, namespace=name)


# --- console sessions ---


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _insert_session(token_hash: str, key_id: str, replaced: Sequence[str]) -> bool:
    """Add a session for an active key and delete the sessions it replaces."""
    lifetime = get_settings_without_secrets().console_session_hours * 3600
    with _write_transaction() as db:
        now = time.time()
        db.execute("DELETE FROM console_sessions WHERE expires_at <= ?", (now,))
        added = db.execute(
            "INSERT INTO console_sessions (token_hash, key_id, created_at, expires_at)"
            " SELECT ?, key_id, ?, ? FROM api_keys WHERE key_id = ? AND revoked_at IS NULL",
            (token_hash, now, now + lifetime, key_id),
        ).rowcount
        if added != 1:
            return False
        db.executemany(
            "DELETE FROM console_sessions WHERE token_hash = ?", [(old,) for old in replaced]
        )
        return True


def _session_row(token_hash: str) -> tuple[str, str] | None:
    with _database() as db:
        return db.execute(
            "SELECT k.name, k.role FROM console_sessions s JOIN api_keys k USING (key_id)"
            " WHERE s.token_hash = ? AND s.expires_at > ? AND k.revoked_at IS NULL",
            (token_hash, time.time()),
        ).fetchone()


def _delete_session(token_hash: str) -> None:
    with _write_transaction() as db:
        db.execute(
            "DELETE FROM console_sessions WHERE token_hash = ? OR expires_at <= ?",
            (token_hash, time.time()),
        )


async def open_console_session(
    key: str, replaced: Sequence[str] = ()
) -> tuple[str, Principal] | None:
    """Exchange a key for a new session token, or None. Raises AuthBusy.

    `replaced` are the session cookies sent with the sign-in. Their sessions end
    only if it succeeds; what they hold changes nothing else about it.
    """
    principal = await verify_key(key)
    if principal is None:
        return None
    token = f"ags_{secrets.token_urlsafe(32)}"
    key_id = key.split("_", 2)[1]
    old = [_token_hash(value) for value in set(replaced) if TOKEN_PATTERN.fullmatch(value)]
    if not await _run(_write_pool, _insert_session, _token_hash(token), key_id, old):
        return None
    return token, principal


async def verify_console_session(token: str) -> Principal | None:
    if TOKEN_PATTERN.fullmatch(token) is None:
        return None
    row = await _run(_read_pool, _session_row, _token_hash(token))
    if row is None:
        return None
    name, role = row
    return Principal(name=name, role=role, namespace=name)


async def close_console_session(token: str) -> None:
    if TOKEN_PATTERN.fullmatch(token) is not None:
        await _run(_write_pool, _delete_session, _token_hash(token))


def csrf_token(token: str) -> str:
    """Derived from the session token, so nothing more is stored."""
    return hmac.new(token.encode(), b"agentguard-csrf", hashlib.sha256).hexdigest()


def cookie_name(scheme: str) -> str:
    return SECURE_COOKIE_NAME if scheme == "https" else COOKIE_NAME


def _active_keys() -> int:
    with _database() as db:
        return db.execute("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL").fetchone()[0]


async def check_store_at_startup() -> None:
    """Create or check the key database. A failure stops the server."""
    if not await _run(_write_pool, _active_keys):
        logger.warning(
            "No active API key, so every request that needs one is refused."
            " Create one with: python -m core.auth create <name> --role admin"
        )


# --- what each caller may see ---


_GLOBAL_FIELDS = (
    "global_spent_gbp", "global_cap_gbp",
    *(f"global_{window}_{figure}_gbp" for window in ("daily", "monthly")
      for figure in ("spent", "reserved", "cap")),
)


def public_budget(status: BudgetStatus, principal: Principal) -> BudgetStatus:
    """A budget as the caller may see it: bare session id; global figures, global
    alerts and model blocks, which any caller's calls can cause, for admins.

    For others is_exceeded and remaining_gbp are worked out again from the session
    and client caps alone, so that they do not tell when the global cap is reached.
    """
    changes: dict[str, Any] = {"session_id": split_session_key(status.session_id)[1]}
    if not principal.is_admin:
        changes.update(dict.fromkeys(_GLOBAL_FIELDS), blocked_models=None)
        changes["alerts"] = [alert for alert in status.alerts if alert.scope != "global"]
        own = [(status.spent_gbp, status.reserved_gbp, status.cap_gbp)]
        for window in ("daily", "monthly"):
            cap = getattr(status, f"client_{window}_cap_gbp")
            if cap is not None:
                own.append((
                    getattr(status, f"client_{window}_spent_gbp") or 0.0,
                    getattr(status, f"client_{window}_reserved_gbp") or 0.0,
                    cap,
                ))
        if status.client_cap_gbp is not None and len(own) == 1:  # a status made before #39
            own.append((status.client_spent_gbp or 0.0, status.client_reserved_gbp or 0.0,
                        status.client_cap_gbp))
        # In whole nano-pounds, as the ledger counts them.
        figures = [tuple(to_nano(value) for value in limit) for limit in own]
        changes["is_exceeded"] = any(spent >= cap for spent, _, cap in figures)
        changes["remaining_gbp"] = max(
            0, min(cap - spent - reserved for spent, reserved, cap in figures)
        ) / NANO_PER_GBP
    return status.model_copy(update=changes)


def public_guard(guard: GuardEvaluation, principal: Principal) -> GuardEvaluation:
    """A verdict as the caller may see it: a client's budget refusals are its own."""
    if principal.is_admin or guard.stage is not Stage.BUDGET:
        return guard
    return guard.model_copy(update={"reason": client_refusal(guard.reason)})


def public_result(result: PipelineStepResult, principal: Principal) -> PipelineStepResult:
    changes: dict[str, Any] = {
        "guard": public_guard(result.guard, principal),
        "budget": public_budget(result.budget, principal),
    }
    if result.output_guard is not None:
        changes["output_guard"] = public_guard(result.output_guard, principal)
    return result.model_copy(update=changes)


def public_ledger(entries: list[LedgerEntry]) -> list[LedgerView]:
    """Entries with bare session ids, each naming its client.

    The caller passes only entries that the reader may see.
    """
    views = []
    for entry in entries:
        client, bare = split_session_key(entry.session_id)
        views.append(
            LedgerView(
                **entry.model_dump(exclude={"session_id"}),
                session_id=bare,
                client=client or LOCAL_NAME,
            )
        )
    return views


# --- HTTP ---


def _area(path: str) -> str:
    """A fixed label for logs: a request path can contain anything, even a key."""
    for area in (
        "/mcp", "/api/run", "/api/budget", "/api/ledger", "/api/audit", "/api/config", "/api/auth",
        "/api/clients", "/api/model-settings", "/health",
    ):
        if path == area or path.startswith(area + "/"):
            return area
    return "other"


def _peer(scope: Any) -> str:
    """The peer's address, only if it is one. An IPv6 zone is free text: dropped."""
    try:
        return str(ipaddress.ip_address(ipaddress.ip_address(scope["client"][0]).packed))
    except (KeyError, IndexError, TypeError, ValueError):
        return "unknown"


def log_refusal(scope: Any, status: int, reason: str) -> None:
    """One line. Never headers, cookies, bodies, query strings or the raw path."""
    method = scope.get("method")
    logger.warning(
        "refused request: time=%s status=%d reason=%s method=%s area=%s peer=%s",
        datetime.now(UTC).isoformat(timespec="seconds"),
        status,
        reason,
        method if method in SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"} else "other",
        _area(get_route_path(scope)) if "path" in scope else "other",
        _peer(scope),
    )


def _is_loopback(scope: Any) -> bool:
    """A direct loopback peer: forwarded requests are refused, whatever they claim."""
    if any(name.lower() in FORWARDING_HEADERS for name, _ in scope.get("headers", [])):
        return False
    try:
        address = ipaddress.ip_address(scope["client"][0])
    except (KeyError, IndexError, TypeError, ValueError):
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


def _header_values(scope: Any, name: str) -> list[str]:
    wanted = name.encode("latin-1")
    return [
        value.decode("latin-1")
        for key, value in scope.get("headers", [])
        if key.lower() == wanted
    ]


def session_cookies(scope: Any) -> list[str]:
    """The value of every cookie sent under the console session's name."""
    # Not http.cookies: one odd cookie from another local app would make it drop
    # every cookie in the header.
    wanted = cookie_name(scope.get("scheme", "http"))
    values = []
    for header in _header_values(scope, "cookie"):
        for part in header.split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name == wanted:
                values.append(value)
    return values


def _cookie_paths(path: str) -> list[str]:
    """The cookie Path values under which a browser could have sent one here."""
    paths = ["/"]
    prefix = ""
    for segment in path.split("/")[1 : MAX_EXPIRED_SEGMENTS + 1]:
        # Anything else could change the meaning of the Set-Cookie header.
        if _PATH_SEGMENT.fullmatch(segment) is None:
            break
        prefix += f"/{segment}"
        paths += [prefix, f"{prefix}/"]
    return paths


def _expiring_cookies(scope: Any, send: Any) -> Any:
    """Send, first telling the browser to drop the session cookie.

    These come before the response's own headers, so a sign-in's new cookie
    survives them. A cookie set with a Domain attribute is not reached.
    """
    expired = Response()
    scheme = scope.get("scheme", "http")
    for path in _cookie_paths(scope.get("path", "/")):
        expired.delete_cookie(
            cookie_name(scheme),
            path=path,
            httponly=True,
            samesite="strict",
            secure=scheme == "https",
        )
    cookies = [header for header in expired.raw_headers if header[0] == b"set-cookie"]

    async def sender(message: Any) -> None:
        if message["type"] == "http.response.start":
            message = {**message, "headers": [*cookies, *message.get("headers", [])]}
        await send(message)

    return sender


@dataclass(frozen=True)
class _Identity:
    principal: Principal | None = None
    token: str | None = None  # the console session, if the cookie was used
    status: int = 0  # of the refusal, if principal is None
    reason: str = ""
    always: bool = False  # refuse on public paths too
    repeated_cookie: bool = False  # sent more than once: expire it


async def _identify(scope: Any, mcp: bool) -> _Identity:
    if get_settings_without_secrets().auth_mode == "disabled":
        if _is_loopback(scope):
            return _Identity(LOCAL)
        return _Identity(status=403, reason="not a direct loopback request", always=True)

    authorization = _header_values(scope, "authorization")
    if authorization:
        # A bad header never falls back to the cookie.
        scheme, _, key = authorization[0].partition(" ")
        if len(authorization) != 1 or scheme.lower() != "bearer":
            return _Identity(status=401, reason="unsupported authorization")
        principal = await verify_key(key.strip())
        if principal is None:
            return _Identity(status=401, reason="unknown or revoked key")
        return _Identity(principal)

    tokens = [] if mcp else session_cookies(scope)
    if not tokens:
        return _Identity(status=401, reason="no credentials")
    if len(tokens) > 1:
        # Another server on this host can set one: neither is trusted.
        return _Identity(
            status=401, reason="session cookie sent more than once", repeated_cookie=True
        )
    token = tokens[0]
    principal = await verify_console_session(token)
    if principal is None:
        return _Identity(status=401, reason="invalid or expired console session")
    return _Identity(principal, token=token)


_DETAILS = {401: "Authentication required.", 403: "Forbidden."}


async def _refuse(scope: Any, receive: Any, send: Any, status: int, reason: str) -> None:
    log_refusal(scope, status, reason)
    response = JSONResponse(
        {"detail": _DETAILS.get(status, "Service unavailable.")},
        status_code=status,
        headers={"WWW-Authenticate": "Bearer"} if status == 401 else None,
    )
    await response(scope, receive, send)


def is_mcp_path(path: str) -> bool:
    return path == "/mcp" or path.startswith("/mcp/")


class AuthMiddleware:
    """Pure ASGI: identify the caller, and refuse the request if that fails.

    /mcp takes only a bearer key. Other paths take a bearer key or the console
    cookie. An unsafe method outside /mcp also needs the CSRF token (cookie) or
    the X-Requested-With header (anything else, and sign-in).
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            log_refusal(scope, 403, "unsupported connection type")
            return await send({"type": "websocket.close", "code": 1008})

        path = get_route_path(scope)
        method = scope.get("method")
        mcp = is_mcp_path(path)
        login = path == LOGIN_PATH and method == "POST"
        public = login or path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIX)

        try:
            identity = await _identify(scope, mcp)
        except AuthBusy:
            identity = _Identity(status=503, reason="key check busy")
        except Exception as exc:
            # The type only: a message can hold a path or a setting's value.
            logger.error("authentication unavailable: %s", type(exc).__name__)
            identity = _Identity(status=503, reason="authentication unavailable", always=True)

        if identity.repeated_cookie:
            send = _expiring_cookies(scope, send)

        principal = identity.principal
        if principal is None and (identity.always or not public):
            if path == "/favicon.ico" and identity.reason == "no credentials":
                # Every anonymous page load asks for it: not worth a log line.
                response = PlainTextResponse("Not Found", status_code=404)
                return await response(scope, receive, send)
            return await _refuse(scope, receive, send, identity.status, identity.reason)

        if method not in SAFE_METHODS and not mcp and (login or principal is not None):
            if identity.token is not None and not login:
                sent = _header_values(scope, CSRF_HEADER)
                if len(sent) != 1 or not hmac.compare_digest(
                    sent[0].encode("latin-1"), csrf_token(identity.token).encode()
                ):
                    return await _refuse(scope, receive, send, 403, "missing or wrong CSRF token")
            elif _header_values(scope, CONSOLE_HEADER) != [CONSOLE_HEADER_VALUE]:
                return await _refuse(
                    scope, receive, send, 403, "missing X-Requested-With header"
                )

        scope = dict(scope)
        # Always overwritten, so nothing earlier can supply an identity.
        scope[PRINCIPAL_SCOPE_KEY] = principal
        scope[SESSION_SCOPE_KEY] = identity.token
        if principal is not None and principal.namespace is not None:
            # The MCP SDK then ties each MCP session to the client that opened it.
            scope["user"] = AuthenticatedUser(
                AccessToken(token="", client_id=principal.name, scopes=[principal.role])
            )
        await self.app(scope, receive, send)


# --- command line ---


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m core.auth", description="Manage AgentGuard API keys."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="create a key and print it once")
    create.add_argument("name", help="client name; keys with one name share a budget")
    create.add_argument("--role", choices=ROLES, default="client")
    remove = commands.add_parser("revoke", help="revoke keys and end their console sessions")
    target = remove.add_mutually_exclusive_group(required=True)
    target.add_argument("--id", dest="key_id", help="key id, as shown by list")
    target.add_argument("--name", help="every key of this client")
    commands.add_parser("list", help="list key ids, names, roles and states")
    commands.add_parser("end-sessions", help="end every console session")
    args = parser.parse_args(argv)

    try:
        if args.command == "create":
            key = create_key(args.name, args.role)
            print(f"Key for {args.name} ({args.role}). It is shown only now:", file=sys.stderr)
            print(key)
        elif args.command == "revoke":
            count = revoke(key_id=args.key_id, name=args.name)
            print(f"revoked {count} key(s)")
            return 0 if count else 1
        elif args.command == "end-sessions":
            print(f"ended {end_sessions()} console session(s)")
        else:
            for key_id, name, role, active in list_keys():
                print(f"{key_id}  {name}  {role}  {'active' if active else 'revoked'}")
    except (ValueError, AuthStoreError, sqlite3.Error, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
