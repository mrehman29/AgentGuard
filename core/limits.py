"""Per-client rate limits, concurrent-run leases, and cross-process sandbox slots.

All state is ephemeral and stored separately from the financial/audit ledger and
the auth database (LIMITS_DB_PATH and its sibling sandbox_slots/ directory).
"""

import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager
from dataclasses import dataclass
from functools import cache, partial
import errno
import logging
import math
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time
from typing import Any, TypeVar
from uuid import uuid4

from core import auth
from core.config import Settings, aget_settings, get_settings, get_settings_without_secrets
from core.platform import require_posix_locking

fcntl = require_posix_locking()

logger = logging.getLogger(__name__)

T = TypeVar("T")

SCHEMA_VERSION = 1
BUSY_TIMEOUT_SEC = 5.0
_POLL_MIN_SEC = 0.025
_POLL_MAX_SEC = 0.050

_SCHEMA = (
    """CREATE TABLE rate_buckets (
        client_key TEXT PRIMARY KEY,
        tokens REAL NOT NULL,
        updated_at REAL NOT NULL
    )""",
    """CREATE TABLE active_runs (
        lease_id TEXT PRIMARY KEY,
        client_key TEXT NOT NULL,
        pid INTEGER NOT NULL,
        expires_at REAL NOT NULL
    )""",
    "CREATE INDEX active_runs_client ON active_runs (client_key, expires_at)",
)

_create_lock = threading.Lock()
_limits_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="agentguard-limits")


class LimitsStoreError(RuntimeError):
    """Raised when the ephemeral limits database is unusable or misconfigured."""


class SandboxBusyError(RuntimeError):
    """Raised when all cross-process sandbox container slots remain busy."""


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after_sec: int = 0


def client_key(principal: auth.Principal) -> str:
    """Return the rate/concurrency isolation key for an authenticated or local caller."""
    return principal.namespace if principal.namespace is not None else auth.LOCAL_NAME


async def _run(func: Callable[..., T], *args: Any) -> T:
    return await asyncio.get_running_loop().run_in_executor(_limits_pool, partial(func, *args))


def _prepare_file(path: Path) -> None:
    """Create the limits database for its owner only, or tighten a looser one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _create_lock:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
    for suffix in ("", "-wal", "-shm", "-journal"):
        file = path.with_name(path.name + suffix)
        try:
            mode = stat.S_IMODE(file.stat().st_mode)
            if mode & 0o077:
                file.chmod(mode & 0o700)
                if stat.S_IMODE(file.stat().st_mode) & 0o077:
                    raise LimitsStoreError(f"{file} must be readable by its owner only")
        except FileNotFoundError:
            if not suffix:
                raise


def _state(db: sqlite3.Connection) -> tuple[int, int]:
    return db.execute(
        "SELECT (SELECT user_version FROM pragma_user_version),"
        " (SELECT COUNT(*) FROM sqlite_master)"
    ).fetchone()


_Layout = dict[str, list[tuple[Any, ...]]]


def _layout(db: sqlite3.Connection) -> _Layout:
    found: _Layout = {}
    for table, *column in db.execute(
        "SELECT m.name, c.name, c.type, c.\"notnull\", c.dflt_value, c.pk"
        " FROM sqlite_master AS m, pragma_table_info(m.name) AS c"
        " WHERE m.type = 'table' AND m.name IN ('rate_buckets', 'active_runs')"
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
    found = _layout(db)
    for table, columns in _expected_layout().items():
        if table not in found:
            raise LimitsStoreError(f"the limits database has no {table} table")
        if found[table] != columns:
            raise LimitsStoreError(f"the limits database has an incompatible {table} table")


def _unknown(version: int) -> LimitsStoreError:
    return LimitsStoreError(
        f"the limits database has an unknown layout (user_version {version});"
        f" this version of AgentGuard reads {SCHEMA_VERSION}"
    )


def _create_schema(db: sqlite3.Connection) -> None:
    deadline = time.monotonic() + BUSY_TIMEOUT_SEC
    while True:
        try:
            version, objects = _state(db)
            if version == SCHEMA_VERSION:
                return
            if version != 0 or objects:
                raise _unknown(version)
            # WAL switch can fail immediately with "database is locked" under concurrent startup.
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
def _database(path: Path | None = None) -> Iterator[sqlite3.Connection]:
    db_path = path if path is not None else get_settings_without_secrets().limits_db_path
    _prepare_file(db_path)
    db = sqlite3.connect(db_path, timeout=BUSY_TIMEOUT_SEC, isolation_level=None)
    try:
        if _state(db)[0] != SCHEMA_VERSION:
            _create_schema(db)
        _check_layout(db)
        yield db
    finally:
        db.close()


def check_store_at_startup(path: Path | None = None) -> None:
    """Initialize and verify the limits database at process startup."""
    with _database(path):
        pass


async def acheck_store_at_startup(path: Path | None = None) -> None:
    """Async wrapper for check_store_at_startup()."""
    await _run(check_store_at_startup, path)


class RateLimiter:
    """Per-client token-bucket rate limiter backed by LIMITS_DB_PATH."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = db_path
        self._clock = clock

    def check_and_consume_sync(
        self, key: str, *, settings: Settings | None = None
    ) -> RateLimitDecision:
        cfg = settings or get_settings()
        capacity = float(cfg.rate_limit_burst)
        refill_per_sec = cfg.rate_limit_rpm / 60.0
        now = self._clock()
        with _database(self._db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT tokens, updated_at FROM rate_buckets WHERE client_key = ?",
                    (key,),
                ).fetchone()
                if row is None:
                    tokens = capacity
                else:
                    stored_tokens, updated_at = float(row[0]), float(row[1])
                    elapsed = max(0.0, now - updated_at)
                    tokens = min(capacity, stored_tokens + elapsed * refill_per_sec)

                if tokens >= 1.0:
                    remaining = tokens - 1.0
                    db.execute(
                        "INSERT INTO rate_buckets (client_key, tokens, updated_at)"
                        " VALUES (?, ?, ?)"
                        " ON CONFLICT(client_key) DO UPDATE SET"
                        " tokens = excluded.tokens, updated_at = excluded.updated_at",
                        (key, remaining, now),
                    )
                    db.execute("COMMIT")
                    return RateLimitDecision(allowed=True, retry_after_sec=0)

                retry_after = max(1, math.ceil((1.0 - tokens) / refill_per_sec))
                db.execute("ROLLBACK")
                return RateLimitDecision(allowed=False, retry_after_sec=retry_after)
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    async def acheck_and_consume(
        self, key: str, *, settings: Settings | None = None
    ) -> RateLimitDecision:
        settings = settings or get_settings_without_secrets()
        return await _run(partial(self.check_and_consume_sync, key, settings=settings))


class RunConcurrencyLimiter:
    """Per-client concurrent-run lease limiter backed by LIMITS_DB_PATH."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = db_path
        self._clock = clock

    def acquire_sync(self, key: str, *, settings: Settings | None = None) -> str | None:
        cfg = settings or get_settings()
        lease_id = uuid4().hex
        pid = os.getpid()
        with _database(self._db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = self._clock()
                expires_at = now + cfg.run_lease_ttl_sec
                db.execute("DELETE FROM active_runs WHERE expires_at <= ?", (now,))
                count = db.execute(
                    "SELECT COUNT(*) FROM active_runs WHERE client_key = ?",
                    (key,),
                ).fetchone()[0]
                if count >= cfg.max_concurrent_runs_per_client:
                    db.execute("ROLLBACK")
                    return None
                db.execute(
                    "INSERT INTO active_runs (lease_id, client_key, pid, expires_at)"
                    " VALUES (?, ?, ?, ?)",
                    (lease_id, key, pid, expires_at),
                )
                db.execute("COMMIT")
                return lease_id
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def release_sync(self, lease_id: str) -> None:
        with _database(self._db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM active_runs WHERE lease_id = ?", (lease_id,))
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def renew_sync(
        self,
        lease_id: str,
        ttl_sec: float | None = None,
        *,
        settings: Settings | None = None,
    ) -> bool:
        ttl = ttl_sec if ttl_sec is not None else (settings or get_settings()).run_lease_ttl_sec
        with _database(self._db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                expires_at = self._clock() + ttl
                cur = db.execute(
                    "UPDATE active_runs SET expires_at = ? WHERE lease_id = ?",
                    (expires_at, lease_id),
                )
                db.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    async def aacquire(self, key: str, *, settings: Settings | None = None) -> str | None:
        settings = settings or await aget_settings()
        return await _run(partial(self.acquire_sync, key, settings=settings))

    async def arelease(self, lease_id: str) -> None:
        await _run(self.release_sync, lease_id)

    async def arenew(
        self,
        lease_id: str,
        ttl_sec: float | None = None,
        *,
        settings: Settings | None = None,
    ) -> bool:
        if ttl_sec is None:
            settings = settings or await aget_settings()
        return await _run(partial(self.renew_sync, lease_id, ttl_sec, settings=settings))


async def acquire_lease_cancellable(
    limiter: RunConcurrencyLimiter,
    key: str,
    *,
    settings: Settings | None = None,
) -> str | None:
    """Acquire a run lease without leaking it if cancelled while waiting on the executor."""
    task = asyncio.create_task(limiter.aacquire(key, settings=settings))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            lease_id = await task
        except BaseException:
            lease_id = None
        if lease_id is not None:
            try:
                await asyncio.shield(limiter.arelease(lease_id))
            except Exception:
                logger.exception("Failed to release cancelled run lease %s", lease_id)
        raise


def lease_heartbeat_interval(ttl_sec: float) -> float:
    """Renewal cadence for an active run lease."""
    return min(30.0, max(0.005, ttl_sec / 3.0))


async def run_lease_heartbeat(
    limiter: RunConcurrencyLimiter,
    lease_id: str,
    ttl_sec: float,
) -> None:
    """Periodically renew an active run lease until cancelled or the row is gone."""
    interval = lease_heartbeat_interval(ttl_sec)
    while True:
        await asyncio.sleep(interval)
        try:
            if not await limiter.arenew(lease_id, ttl_sec):
                return
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Failed to renew run lease %s", lease_id)


class SandboxSlotPool:
    """Cross-process sandbox container slot pool backed by fcntl.flock lockfiles."""

    def __init__(self, *, slots_dir: Path | None = None) -> None:
        self._slots_dir = slots_dir

    def _try_acquire_slot(self, directory: Path, max_slots: int) -> tuple[int, int] | None:
        start = secrets.randbelow(max_slots)
        for offset in range(max_slots):
            slot = (start + offset) % max_slots
            slot_path = directory / f"slot-{slot}.lock"
            fd = os.open(slot_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return slot, fd
            except OSError as exc:
                os.close(fd)
                if exc.errno in (errno.EAGAIN, errno.EACCES):
                    continue
                raise
        return None

    @asynccontextmanager
    async def acquire(self, *, settings: Settings | None = None) -> AsyncIterator[int]:
        cfg = settings or await aget_settings()
        directory = self._slots_dir or (cfg.limits_db_path.parent / "sandbox_slots")
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)

        max_slots = cfg.sandbox_max_containers
        deadline = time.monotonic() + cfg.sandbox_slot_wait_sec
        acquired: tuple[int, int] | None = None

        while True:
            acquired = self._try_acquire_slot(directory, max_slots)
            if acquired is not None:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SandboxBusyError("sandbox container limit reached; try again later.")
            jitter = _POLL_MIN_SEC + secrets.randbelow(26) * 0.001
            await asyncio.sleep(min(remaining, jitter))

        slot, fd = acquired
        try:
            yield slot
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


rate_limiter = RateLimiter()
run_limiter = RunConcurrencyLimiter()
sandbox_slot_pool = SandboxSlotPool()
