"""Storage management for AgentGuard: schema migrations, retention, and backups."""

import argparse
import json
import logging
import os
import random
import shutil
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from core.config import NANO_PER_GBP, ConfigError, amount_nano, get_settings_without_secrets
from core.platform import require_posix_locking
from core.schemas import OwaspTag, Stage

fcntl = require_posix_locking()

logger = logging.getLogger(__name__)

CURRENT_SCHEMA_VERSION = 6

# An upgrade needs the ledger to itself. A starting process refuses after this long
# if others keep the ledger open, and waits this long for another one's upgrade
# or restore to end.
UPGRADE_REFUSE_SEC = 5.0
UPGRADE_WAIT_SEC = 120.0

# One retention transaction removes at most this many entries and this many usage
# rows, so how long it holds the write lock does not grow with the ledger.
RETENTION_BATCH_ROWS = 500
# Between two of them. A writer that is waiting sleeps up to 100 ms between tries
# (SQLite's busy handler), so a longer gap lets every waiter try while the lock is free.
RETENTION_PAUSE_SEC = 0.125
# Writers that keep a ledger busy leave only brief gaps, which a prune using
# SQLite's own back-off can miss for good. It asks this often instead, and gives
# up only after this long without once getting the lock.
RETENTION_POLL_SEC = 0.001
RETENTION_LOCK_WAIT_SEC = 60.0
# A reset or a write-off changes at most this many usage rows in one transaction, and
# then lets go of the write lock for this long, so that calls get in between. Shorter
# than a prune's pause: every writer of the ledger asks each millisecond (#59), and an
# HTTP request is waiting for a reset.
BULK_BATCH_ROWS = 5000
BULK_PAUSE_SEC = 0.02
# How long an upgrade, or the repair of a current ledger at start, asks for the
# write lock (see begin_immediate). Shorter than UPGRADE_WAIT_SEC, so that a start
# waiting for another one's upgrade outwaits it.
MIGRATE_LOCK_WAIT_SEC = 30.0

_V1_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        candidates_tokens INTEGER NOT NULL,
        thoughts_tokens INTEGER NOT NULL,
        cost_gbp REAL NOT NULL,
        cleared INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS usage_session ON usage (session_id, cleared)",
    """CREATE TABLE IF NOT EXISTS reservations (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        amount_gbp REAL NOT NULL,
        expires_at REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS session_caps (
        session_id TEXT PRIMARY KEY,
        cap_gbp REAL NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry TEXT NOT NULL
    )""",
)

# Columns added by schema v2. The rate columns are nullable with no default: NULL
# marks a reservation made before v2, and zero is a rate like any other.
_V2_COLUMNS = (
    ("usage", "created_at", "REAL NOT NULL DEFAULT 0.0"),
    ("usage", "client_id", "TEXT DEFAULT NULL"),
    ("usage", "summary", "INTEGER NOT NULL DEFAULT 0"),
    ("entries", "created_at", "REAL NOT NULL DEFAULT 0.0"),
    ("entries", "client_id", "TEXT DEFAULT NULL"),
    ("reservations", "client_id", "TEXT DEFAULT NULL"),
    ("reservations", "input_cost_per_1m_usd", "REAL"),
    ("reservations", "output_cost_per_1m_usd", "REAL"),
    ("reservations", "usd_to_gbp", "REAL"),
)

_RATE_COLUMNS = ("input_cost_per_1m_usd", "output_cost_per_1m_usd", "usd_to_gbp")

# Schema v3: money in whole nano-pounds, estimated and written-off spend, and
# model blocks. The tables are rebuilt, because their money columns change type.
_V3_TABLES = {
    "usage": """CREATE TABLE {name} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        candidates_tokens INTEGER NOT NULL,
        thoughts_tokens INTEGER NOT NULL,
        cost_nano INTEGER NOT NULL,
        cleared INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL DEFAULT 0.0,
        client_id TEXT DEFAULT NULL,
        summary INTEGER NOT NULL DEFAULT 0,
        estimated INTEGER NOT NULL DEFAULT 0,
        written_off_at REAL
    )""",
    # measured_nano: the part of an unsettled amount that the provider reported.
    "reservations": """CREATE TABLE {name} (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        amount_nano INTEGER NOT NULL,
        expires_at REAL NOT NULL,
        client_id TEXT DEFAULT NULL,
        input_cost_per_1m_usd REAL,
        output_cost_per_1m_usd REAL,
        usd_to_gbp REAL,
        cleared INTEGER NOT NULL DEFAULT 0,
        provider TEXT,
        model TEXT,
        input_bound_tokens INTEGER,
        output_bound_tokens INTEGER,
        measured_nano INTEGER,
        written_off_at REAL
    )""",
    "session_caps": """CREATE TABLE {name} (
        session_id TEXT PRIMARY KEY,
        cap_nano INTEGER NOT NULL
    )""",
}

_MODEL_BLOCKS = """CREATE TABLE IF NOT EXISTS model_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    reserved_nano INTEGER NOT NULL,
    charged_nano INTEGER NOT NULL,
    input_bound_tokens INTEGER,
    input_tokens INTEGER NOT NULL,
    output_bound_tokens INTEGER,
    output_tokens INTEGER NOT NULL,
    created_at REAL NOT NULL,
    cleared_at REAL
)"""

_V3_INDEXES = (
    "CREATE INDEX IF NOT EXISTS usage_session ON usage (session_id, cleared, estimated)",
    "CREATE INDEX IF NOT EXISTS usage_client ON usage (client_id, cleared)",
    # What retention may fold. Written-off rows stay for ever, so they are left out:
    # a prune would otherwise read all of them again in every batch.
    "CREATE INDEX IF NOT EXISTS usage_created_at ON usage (created_at)"
    " WHERE written_off_at IS NULL",
    "CREATE INDEX IF NOT EXISTS entries_client_id ON entries (client_id, id DESC)",
    "CREATE INDEX IF NOT EXISTS entries_created_at ON entries (created_at)",
    "CREATE INDEX IF NOT EXISTS reservations_session ON reservations (session_id)",
    "CREATE INDEX IF NOT EXISTS reservations_client_id ON reservations (client_id)",
    "CREATE INDEX IF NOT EXISTS reservations_expires_at ON reservations (expires_at)",
    # Finds a group's summary row without reading the group's other rows. A group
    # is a month (created_at) since schema v5; v3 and v4 named the same index
    # without it, and the upgrade replaces it.
    "CREATE INDEX IF NOT EXISTS usage_summary"
    # (written_off_at only so that the index alone answers the search for doubles.)
    " ON usage (session_id, cleared, client_id, estimated, created_at, written_off_at)"
    " WHERE summary = 1 AND written_off_at IS NULL",
    # What a write-off may mark, so that it holds the write lock only briefly.
    "CREATE INDEX IF NOT EXISTS usage_estimated ON usage (created_at, cost_nano)"
    " WHERE estimated = 1 AND written_off_at IS NULL",
    "CREATE INDEX IF NOT EXISTS model_blocks_open ON model_blocks (provider, model)"
    " WHERE cleared_at IS NULL",
)

# Schema v4: the audit trail. Nullable columns of the same row as the entry, so the
# verdict and its audit data are one insert. Old entries keep nulls: nothing recorded
# these, and inventing them would be false.
_V4_ENTRY_COLUMNS = (
    ("request_id", "TEXT"),
    ("stage", "TEXT"),
    ("risk_score", "INTEGER"),
    ("owasp_tag", "TEXT"),
    ("reason", "TEXT"),
    ("model", "TEXT"),
    ("input_sha256", "TEXT"),
    ("screened_input", "TEXT"),
    ("input_truncated", "INTEGER NOT NULL DEFAULT 0"),
)
_V4_INDEX = (
    "CREATE INDEX IF NOT EXISTS entries_request_id ON entries (request_id)"
    " WHERE request_id IS NOT NULL"
)
# Only apply_retention opens the window, inside one write transaction that never
# commits it: no other connection sees it open, and a kill rolls it back.
_RETENTION_WINDOW = (
    "CREATE TABLE IF NOT EXISTS retention_window"
    " (id INTEGER PRIMARY KEY CHECK (id = 1), cutoff REAL NOT NULL)"
)
# Written without IF NOT EXISTS: SQLite keeps this text in sqlite_master, and open
# compares it. entries_no_replace is needed: INSERT OR REPLACE gets past a delete
# trigger alone.
_TRIGGERS = {
    "entries_no_update": (
        "CREATE TRIGGER entries_no_update BEFORE UPDATE ON entries"
        " BEGIN SELECT RAISE(ABORT, 'audit entries cannot be changed'); END"
    ),
    "entries_no_replace": (
        "CREATE TRIGGER entries_no_replace BEFORE INSERT ON entries"
        " WHEN EXISTS (SELECT 1 FROM entries WHERE id = NEW.id)"
        " BEGIN SELECT RAISE(ABORT, 'audit entries cannot be replaced'); END"
    ),
    "entries_no_delete": (
        "CREATE TRIGGER entries_no_delete BEFORE DELETE ON entries"
        " WHEN NOT EXISTS (SELECT 1 FROM retention_window"
        " WHERE OLD.created_at > 0 AND OLD.created_at < cutoff)"
        " BEGIN SELECT RAISE(ABORT, 'audit entries are removed only by retention'); END"
    ),
}

# What a restorable backup must hold. Version 0 and 1 are the v1.0 layout.
_BASE_COLUMNS = {
    "usage": {
        "id", "session_id", "prompt_tokens", "candidates_tokens",
        "thoughts_tokens", "cost_gbp", "cleared",
    },
    "reservations": {"id", "session_id", "amount_gbp", "expires_at"},
    "session_caps": {"session_id", "cap_gbp"},
    "entries": {"id", "entry"},
}

# Schema v5: budget periods (#39). A reservation's creation time places its spend,
# once expired, in a UTC day and month. Older reservations get 0.0: in no period.
_V5_RESERVATION_COLUMN = ("created_at", "REAL NOT NULL DEFAULT 0.0")
_V5_INDEXES = (
    "CREATE INDEX IF NOT EXISTS usage_client_created ON usage (client_id, cleared, created_at)",
    "CREATE INDEX IF NOT EXISTS reservations_created_at ON reservations (created_at)",
    # What retention may fold. Since summaries carry their month (created_at > 0),
    # usage_created_at holds them too, and a prune would read past all of them.
    "CREATE INDEX IF NOT EXISTS usage_prunable ON usage (created_at)"
    " WHERE written_off_at IS NULL AND summary = 0",
)
# Kept by ledgers from before #92, and read by nothing since usage_totals (v6): each
# only made the ledger larger and its writes dearer.
_DROPPED_INDEXES = ("usage_counted", "usage_counted_created")
# Admin overrides of the caps, and of the alert threshold (cap_nano holds the
# percentage for scope 'alert'). No row: the environment's value.
_BUDGET_LIMITS = """CREATE TABLE IF NOT EXISTS budget_limits (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    period TEXT NOT NULL,
    cap_nano INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    updated_by TEXT,
    PRIMARY KEY (scope, target, period)
)"""
# One row per alert raised: a cap's alert is recorded once per period and threshold.
_BUDGET_ALERTS = """CREATE TABLE IF NOT EXISTS budget_alerts (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    window TEXT NOT NULL,
    period_key TEXT NOT NULL,
    threshold_pct INTEGER NOT NULL,
    triggered_at REAL NOT NULL,
    PRIMARY KEY (scope, target, window, period_key, threshold_pct)
)"""
_V5_TABLES = {
    "budget_limits": {"scope", "target", "period", "cap_nano", "updated_at", "updated_by"},
    "budget_alerts": {"scope", "target", "window", "period_key", "threshold_pct", "triggered_at"},
}

# Schema v6 (#59): the totals of usage, kept by triggers, so that what a reservation
# or a commit reads under the write lock does not grow with the ledger. One row per
# (scope, target, day): scope 'global' (target '*', every row, cleared or not),
# 'client' (target client_id, rows not cleared) and 'session' (target session_id,
# rows not cleared, day -1: no period). day is the UTC day number of created_at.
# Amounts exclude written-off rows, as the caps do; tokens are kept for sessions
# only, the one scope that reads them. The CHECKs turn an integer overflow, which
# SQLite's + would make a float, into an error. Written without IF NOT EXISTS:
# SQLite keeps this text in sqlite_master, and open compares it.
_USAGE_TOTALS = """CREATE TABLE usage_totals (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    day INTEGER NOT NULL,
    cost_nano INTEGER NOT NULL CHECK (typeof(cost_nano) = 'integer'),
    estimated_nano INTEGER NOT NULL CHECK (typeof(estimated_nano) = 'integer'),
    prompt_tokens INTEGER NOT NULL CHECK (typeof(prompt_tokens) = 'integer'),
    candidates_tokens INTEGER NOT NULL CHECK (typeof(candidates_tokens) = 'integer'),
    thoughts_tokens INTEGER NOT NULL CHECK (typeof(thoughts_tokens) = 'integer'),
    rows INTEGER NOT NULL CHECK (typeof(rows) = 'integer'),
    PRIMARY KEY (scope, target, day)
) WITHOUT ROWID"""
_TOTALS_COLUMNS = (
    "scope", "target", "day", "cost_nano", "estimated_nano",
    "prompt_tokens", "candidates_tokens", "thoughts_tokens", "rows",
)
SECONDS_PER_DAY = 86400
# The UTC day number of a time: floor(t / 86400). Division can round up to the next
# whole number just before midnight; the comparison takes that back.
_DAY_SQL = "(CAST({t} / 86400 AS INTEGER) - (CAST({t} / 86400 AS INTEGER) * 86400 > {t}))"


def _day_of(timestamp: float) -> int:
    """The UTC day number of timestamp, exactly as _DAY_SQL computes it."""
    day = int(timestamp / SECONDS_PER_DAY)  # toward zero, as CAST
    return day - (day * SECONDS_PER_DAY > timestamp)


def _contribution(row: str, sign: str) -> str:
    """The UPSERTs that add (sign "") or subtract (sign "-") one usage row's part."""
    day = _DAY_SQL.format(t=f"{row}.created_at")
    cost = f"CASE WHEN {row}.written_off_at IS NULL THEN {row}.cost_nano ELSE 0 END"
    estimated = (
        f"CASE WHEN {row}.estimated = 1 AND {row}.written_off_at IS NULL"
        f" THEN {row}.cost_nano ELSE 0 END"
    )
    tokens = (
        f"{sign}{row}.prompt_tokens, {sign}{row}.candidates_tokens,"
        f" {sign}{row}.thoughts_tokens"
    )
    statements = []
    # The WHERE of each says when the row counts in that scope.
    for scope, target, when, day_of, token_sums in (
        ("global", "'*'", "1", day, "0, 0, 0"),
        ("client", f"{row}.client_id", f"{row}.client_id IS NOT NULL AND {row}.cleared = 0",
         day, "0, 0, 0"),
        ("session", f"{row}.session_id", f"{row}.cleared = 0", "-1", tokens),
    ):
        statements.append(
            "INSERT INTO usage_totals (scope, target, day, cost_nano, estimated_nano,"
            " prompt_tokens, candidates_tokens, thoughts_tokens, rows)"
            f" SELECT '{scope}', {target}, {day_of}, {sign}({cost}), {sign}({estimated}),"
            f" {token_sums}, {sign}1 WHERE {when}"
            " ON CONFLICT (scope, target, day) DO UPDATE SET"
            " cost_nano = cost_nano + excluded.cost_nano,"
            " estimated_nano = estimated_nano + excluded.estimated_nano,"
            " prompt_tokens = prompt_tokens + excluded.prompt_tokens,"
            " candidates_tokens = candidates_tokens + excluded.candidates_tokens,"
            " thoughts_tokens = thoughts_tokens + excluded.thoughts_tokens,"
            " rows = rows + excluded.rows;"
        )
    return " ".join(statements)


# The three that keep usage_totals, and two guards. INSERT OR REPLACE, and UPDATE OR
# REPLACE of an id, would remove the row that had the id without a delete trigger
# (recursive_triggers is off), so they are refused. usage_no_rekey names no column:
# SQLite does not fire BEFORE UPDATE OF id for SET rowid or SET _rowid_.
# Written without IF NOT EXISTS, and compared at open, like _TRIGGERS.
_USAGE_MAINTAINERS = ("usage_totals_insert", "usage_totals_update", "usage_totals_delete")
_USAGE_TRIGGERS = {
    "usage_totals_insert": (
        "CREATE TRIGGER usage_totals_insert AFTER INSERT ON usage"
        f" BEGIN {_contribution('NEW', '')} END"
    ),
    "usage_totals_update": (
        "CREATE TRIGGER usage_totals_update AFTER UPDATE OF session_id, client_id,"
        " prompt_tokens, candidates_tokens, thoughts_tokens, cost_nano, cleared,"
        " created_at, estimated, written_off_at ON usage"
        f" BEGIN {_contribution('OLD', '-')} {_contribution('NEW', '')} END"
    ),
    "usage_totals_delete": (
        "CREATE TRIGGER usage_totals_delete AFTER DELETE ON usage"
        f" BEGIN {_contribution('OLD', '-')} END"
    ),
    "usage_no_replace": (
        "CREATE TRIGGER usage_no_replace BEFORE INSERT ON usage"
        " WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM usage WHERE id = NEW.id)"
        " BEGIN SELECT RAISE(ABORT, 'usage rows cannot be replaced'); END"
    ),
    "usage_no_rekey": (
        "CREATE TRIGGER usage_no_rekey BEFORE UPDATE ON usage"
        " WHEN NEW.id IS NOT OLD.id"
        " BEGIN SELECT RAISE(ABORT, 'usage row ids cannot be changed'); END"
    ),
}

# What usage_totals must hold: the same parts, added up from the rows.
_COUNTED = "CASE WHEN written_off_at IS NULL THEN cost_nano ELSE 0 END"
_ESTIMATED = "CASE WHEN estimated = 1 AND written_off_at IS NULL THEN cost_nano ELSE 0 END"
_EXPECTED_TOTALS = (
    f"SELECT 'global', '*', {_DAY_SQL.format(t='created_at')} AS d,"
    f" SUM({_COUNTED}), SUM({_ESTIMATED}), 0, 0, 0, COUNT(*) FROM usage GROUP BY d"
    " UNION ALL"
    f" SELECT 'client', client_id, {_DAY_SQL.format(t='created_at')} AS d,"
    f" SUM({_COUNTED}), SUM({_ESTIMATED}), 0, 0, 0, COUNT(*) FROM usage"
    " WHERE client_id IS NOT NULL AND cleared = 0 GROUP BY client_id, d"
    " UNION ALL"
    f" SELECT 'session', session_id, -1, SUM({_COUNTED}), SUM({_ESTIMATED}),"
    " SUM(prompt_tokens), SUM(candidates_tokens), SUM(thoughts_tokens), COUNT(*)"
    " FROM usage WHERE cleared = 0 GROUP BY session_id"
)

_SIDECARS = ("-wal", "-shm", "-journal")


class LedgerInUse(RuntimeError):
    """Another process holds the ledger, or it is being restored."""


class PruneRunning(RuntimeError):
    """A prune of this ledger is already running."""


@dataclass(frozen=True)
class RetentionStats:
    entries_pruned: int
    usage_pruned: int
    cost_archived_gbp: float


def lock_path(db_path: Path | str) -> Path:
    path = Path(db_path).resolve()
    return path.with_name(f"{path.name}.lock")


def acquire_ledger_lock(db_path: Path | str, *, exclusive: bool = False, timeout: float = 0.0) -> int:
    """Lock the ledger's lock file and return its descriptor. Closing it unlocks.

    Every user of a ledger holds it shared for as long as it has the ledger open;
    restore holds it exclusive. The file is never deleted: that would let two
    processes lock different files.
    """
    fd = os.open(lock_path(db_path), os.O_RDWR | os.O_CREAT, 0o600)
    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                holder = "another process" if exclusive else "a restore"
                raise LedgerInUse(
                    f"Ledger is currently locked by a running process ({holder}): {db_path}"
                ) from None
            time.sleep(0.02)
        except BaseException:
            os.close(fd)
            raise


@contextmanager
def ledger_lock(db_path: Path | str, *, exclusive: bool = False, timeout: float = 0.0) -> Iterator[None]:
    fd = acquire_ledger_lock(db_path, exclusive=exclusive, timeout=timeout)
    try:
        yield
    finally:
        os.close(fd)


def prune_lock_path(db_path: Path | str) -> Path:
    path = Path(db_path).resolve()
    return path.with_name(f"{path.name}.prune.lock")


@contextmanager
def _only_prune(conn: sqlite3.Connection) -> Iterator[None]:
    """Hold the ledger's prune lock, or raise PruneRunning at once.

    Two prunes would take turns at the write lock and leave callers no gap. Like
    the ledger's lock file, this one is never deleted. Its lock ends with the
    descriptor, so also when the process is killed.
    """
    db_file = _get_db_file_path(conn)
    if db_file is None:  # in memory: no other connection can reach it
        yield
        return
    fd = os.open(prune_lock_path(db_file), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PruneRunning(
                f"A prune is already running on this ledger; this one changed nothing: {db_file}"
            ) from None
        yield
    finally:
        os.close(fd)


def begin_immediate(
    conn: sqlite3.Connection,
    wait_sec: float,
    stop: threading.Event | None = None,
    poll_sec: float | None = None,
) -> bool:
    """BEGIN IMMEDIATE, asking for the write lock every poll_sec (by default
    RETENTION_POLL_SEC, read now) until wait_sec has passed. False if stop was set
    first.

    SQLite's own busy handler sleeps up to 100 ms between tries, and so keeps missing
    the brief gaps that writers who never pause leave: every writer of the ledger
    asks this way instead. On giving up it raises "database is locked", as the busy
    timeout does. The connection's busy_timeout is put back for later statements.
    """
    poll = RETENTION_POLL_SEC if poll_sec is None else poll_sec
    (busy_timeout,) = conn.execute("PRAGMA busy_timeout").fetchone()
    deadline = time.monotonic() + wait_sec
    try:
        conn.execute("PRAGMA busy_timeout = 0")  # no back-off: a miss returns at once
        try:
            while stop is None or not stop.is_set():
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    return True
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc) or time.monotonic() >= deadline:
                        raise
                if stop is None:
                    time.sleep(poll)
                else:
                    stop.wait(poll)
            return False
        finally:
            conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout)}")
    except BaseException:
        _roll_back(conn)  # the lock may have been taken before the error
        raise


@contextmanager
def _write_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """BEGIN IMMEDIATE (polled, up to MIGRATE_LOCK_WAIT_SEC), then COMMIT, or roll
    back and raise the first error.
    """
    begin_immediate(conn, MIGRATE_LOCK_WAIT_SEC)
    with _commit_or_roll_back(conn):
        yield


@contextmanager
def _commit_or_roll_back(conn: sqlite3.Connection) -> Iterator[None]:
    """End the transaction already begun on conn."""
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        _roll_back(conn)
        raise


def _roll_back(conn: sqlite3.Connection) -> None:
    """Roll back while another error is being raised, without hiding it."""
    # SQLite has already rolled back after some errors (full disk, I/O, interrupt).
    if conn.in_transaction:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            logger.exception("rollback failed")


def get_schema_version(conn: sqlite3.Connection) -> int:
    cursor = conn.execute("PRAGMA user_version")
    row = cursor.fetchone()
    return int(row[0]) if row else 0


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    cursor = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table_name,)
    )
    return cursor.fetchone() is not None


def _columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})")}


def _get_db_file_path(conn: sqlite3.Connection) -> Path | None:
    for row in conn.execute("PRAGMA database_list").fetchall():
        if row[1] == "main" and row[2]:
            return Path(row[2])
    return None


def _private_temp(dest: Path) -> Path:
    """A new empty file beside dest, readable by its owner only from the start."""
    tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}_{time.time_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)  # whatever the umask
    finally:
        os.close(fd)
    return tmp


def _remove_sidecars(db_path: Path) -> None:
    """A journal left beside a replaced database would be applied to the new file."""
    for suffix in _SIDECARS:
        db_path.with_name(db_path.name + suffix).unlink(missing_ok=True)


# How long a restore waits for a backup file that another program has locked.
BACKUP_LOCK_WAIT_SEC = 10.0


def _copy_database(source: sqlite3.Connection, target: sqlite3.Connection) -> None:
    source.backup(target)


def _snapshot(source: sqlite3.Connection, dest: Path, *, overwrite: bool) -> None:
    """Write a complete copy of source to dest, which appears all at once, mode 0600.

    Without overwrite, an existing dest raises FileExistsError and is untouched.
    """
    if not overwrite and dest.exists():
        raise FileExistsError(f"File already exists and will not be overwritten: {dest}")
    tmp = _private_temp(dest)
    try:
        target = sqlite3.connect(tmp, timeout=10.0)
        try:
            _copy_database(source, target)
        finally:
            target.close()
        if overwrite:
            _remove_sidecars(dest)
            os.replace(tmp, dest)
        else:
            if not dest.exists():
                _remove_sidecars(dest)
            os.link(tmp, dest)  # atomic, and fails if dest exists
    finally:
        tmp.unlink(missing_ok=True)
        _remove_sidecars(tmp)


def _backup_before_upgrade(db_file: Path, version: int) -> Path:
    """Copy the database to <db>.v5.bak, .v4.bak, .v3.bak or .v2.bak (.v1.bak for an
    older ledger), or to a new name if that one is taken.
    """
    bak_path = db_file.with_name(
        f"{db_file.name}.v{version if version in (2, 3, 4, 5) else 1}.bak"
    )
    # A second connection: backing up from the one holding BEGIN IMMEDIATE deadlocks.
    source = sqlite3.connect(db_file, timeout=10.0)
    try:
        try:
            _snapshot(source, bak_path, overwrite=False)
        except FileExistsError:
            bak_path = bak_path.with_name(f"{bak_path.name}.{time.time_ns()}")
            _snapshot(source, bak_path, overwrite=False)
    finally:
        source.close()
    logger.warning("backed up the ledger to %s before upgrading it", bak_path)
    return bak_path


def _entry_timestamp(entry_json: str) -> float:
    """0.0 (kept for ever) if the entry holds no readable time."""
    try:
        return datetime.fromisoformat(json.loads(entry_json)["time"]).timestamp()
    except (ValueError, TypeError, KeyError):
        return 0.0


def _add_v2_columns(conn: sqlite3.Connection) -> None:
    for table, column, definition in _V2_COLUMNS:
        if column not in _columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    _check_rate_columns(conn)


def _check_rate_columns(conn: sqlite3.Connection) -> None:
    for _, name, _, not_null, default, _ in conn.execute("PRAGMA table_info(reservations)"):
        if name in _RATE_COLUMNS and (not_null or default is not None):
            raise ValueError(
                f"Column reservations.{name} must be nullable with no default."
                " This database was migrated by an unreleased build; restore its .v1.bak copy."
            )


def _defined_columns(table: str) -> set[str]:
    lines = _V3_TABLES[table].split("(", 1)[1].strip().splitlines()[:-1]
    return {line.split()[0] for line in lines}


def _is_current(conn: sqlite3.Connection) -> bool:
    """Nothing to change. Reads only, so a start under load needs no write lock."""
    if get_schema_version(conn) != CURRENT_SCHEMA_VERSION:
        return False
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
    wanted = (
        {statement.split()[5] for statement in (*_V3_INDEXES, *_V5_INDEXES)}
        | {"model_blocks", "retention_window", "entries_request_id", *_V5_TABLES}
    )
    if not names.isdisjoint(_DROPPED_INDEXES):
        return False
    if not wanted <= names or any(
        not _defined_columns(table) <= _columns(conn, table) for table in _V3_TABLES
    ):
        return False
    if not {name for name, _ in _V4_ENTRY_COLUMNS} <= _columns(conn, "entries"):
        return False
    if _V5_RESERVATION_COLUMN[0] not in _columns(conn, "reservations"):
        return False
    if not _summary_index_current(conn):
        return False
    if _usage_totals_problems(conn):
        return False
    _check_rate_columns(conn)
    return not _triggers_to_create(conn)


def _add_v3_indexes(conn: sqlite3.Connection) -> None:
    conn.execute(_MODEL_BLOCKS)
    for statement in _V3_INDEXES:
        conn.execute(statement)


def _normal_sql(sql: str) -> str:
    return " ".join(sql.split())


def _triggers_to_create(conn: sqlite3.Connection) -> list[str]:
    """Names of our triggers that are missing. Raises if one was altered."""
    found = dict(
        conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'").fetchall()
    )
    missing = []
    for name, ddl in _TRIGGERS.items():
        if name not in found:
            missing.append(name)
        elif _normal_sql(found[name] or "") != _normal_sql(ddl):
            raise ValueError(
                f"The ledger's trigger {name} was altered, so audit entries are not protected."
                " Restore the ledger from a backup, or drop the trigger and start again."
            )
    return missing


def _add_v4(conn: sqlite3.Connection, *, upgrading: bool) -> None:
    """Idempotent. The triggers come last: earlier steps may update entries."""
    present = _columns(conn, "entries")
    for column, definition in _V4_ENTRY_COLUMNS:
        if column not in present:
            conn.execute(f"ALTER TABLE entries ADD COLUMN {column} {definition}")
    conn.execute(_RETENTION_WINDOW)
    conn.execute(_V4_INDEX)
    for name in _triggers_to_create(conn):
        if not upgrading:
            logger.error("the audit trigger %s was missing; it is created again", name)
        conn.execute(_TRIGGERS[name])


def _summary_index_current(conn: sqlite3.Connection) -> bool:
    return any(row[2] == "created_at" for row in conn.execute("PRAGMA index_info(usage_summary)"))


def _add_v5(conn: sqlite3.Connection) -> None:
    """Idempotent: budget periods, limits and alerts."""
    column, definition = _V5_RESERVATION_COLUMN
    if column not in _columns(conn, "reservations"):
        conn.execute(f"ALTER TABLE reservations ADD COLUMN {column} {definition}")
    if not _summary_index_current(conn):
        conn.execute("DROP INDEX IF EXISTS usage_summary")
        conn.execute(next(s for s in _V3_INDEXES if " usage_summary" in s))
    for statement in _V5_INDEXES:
        conn.execute(statement)
    for name in _DROPPED_INDEXES:
        conn.execute(f"DROP INDEX IF EXISTS {name}")
    conn.execute(_BUDGET_LIMITS)
    conn.execute(_BUDGET_ALERTS)


def rebuild_usage_totals(conn: sqlite3.Connection) -> None:
    """Add usage_totals up again from the usage rows, in the caller's transaction.

    Refuses a row whose amount or token count is not a whole number: totals of
    those would not be exact. One pass over usage.
    """
    found = conn.execute(
        "SELECT id FROM usage WHERE typeof(cost_nano) != 'integer'"
        " OR typeof(prompt_tokens) != 'integer' OR typeof(candidates_tokens) != 'integer'"
        " OR typeof(thoughts_tokens) != 'integer' LIMIT 1"
    ).fetchone()
    if found is not None:
        raise ValueError(
            f"usage row {found[0]} holds a non-integer amount or token count, so the"
            " ledger's totals cannot be built. Correct that row (whole nano-pounds and"
            " tokens), or restore the ledger from a backup, then start again."
        )
    conn.execute("DELETE FROM usage_totals")
    conn.execute(f"INSERT INTO usage_totals ({', '.join(_TOTALS_COLUMNS)}) {_EXPECTED_TOTALS}")


# (key, kept, expected) of each key that differs.
Drift = list[tuple[tuple, tuple | None, tuple | None]]


def usage_totals_drift(conn: sqlite3.Connection) -> Drift:
    """Where usage_totals differs from the totals of the usage rows: (key, kept,
    expected) for each key, sorted. Empty when exact. Reads only.

    A kept key with no rows and nothing in it (left by a reset, until the next prune)
    is not a difference; one with no rows but an amount is.
    """
    columns = ", ".join(_TOTALS_COLUMNS)
    kept = {row[:3]: row[3:] for row in conn.execute(f"SELECT {columns} FROM usage_totals")}
    expected = {row[:3]: row[3:] for row in conn.execute(_EXPECTED_TOTALS)}
    empty = (0,) * (len(_TOTALS_COLUMNS) - 3)
    drift = []
    for key in sorted(kept.keys() | expected.keys(), key=repr):
        have, want = kept.get(key), expected.get(key)
        if want is None and have == empty:
            continue
        if have != want:
            drift.append((key, have, want))
    return drift


def direct_totals(
    conn: sqlite3.Connection, column: str | None, value: str = "", since: float | None = None
) -> tuple[int, int, int, int, int]:
    """(spent, estimated, prompt, candidates, thoughts tokens) of the usage rows of a
    session or a client, or of the whole ledger without a column, added up from the
    rows themselves: the sums the ledger made before schema v6, kept to check
    usage_totals against. Tokens are 0 for the whole ledger. Reads every row counted.

    An oracle for tests, scripts and checks: the product never calls it. Budget code
    reads usage_totals, whose cost does not grow with the ledger.
    """
    if column is None:
        period, args = ("", ()) if since is None else (" AND created_at >= ?", (since,))
        (spent,) = conn.execute(
            "SELECT COALESCE(SUM(cost_nano), 0) FROM usage"
            f" WHERE written_off_at IS NULL{period}",
            args,
        ).fetchone()
        (estimated,) = conn.execute(
            "SELECT COALESCE(SUM(cost_nano), 0) FROM usage INDEXED BY usage_estimated"
            f" WHERE estimated = 1 AND written_off_at IS NULL{period}",
            args,
        ).fetchone()
        return spent, estimated, 0, 0, 0
    if column not in ("session_id", "client_id"):
        raise ValueError(f"no totals by {column}")
    period, args2 = "", (value,)
    if since is not None:
        period, args2 = " AND created_at >= ?", (value, since)
    prompt, candidates, thoughts, spent, estimated = conn.execute(
        "SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(candidates_tokens), 0),"
        " COALESCE(SUM(thoughts_tokens), 0),"
        " COALESCE(SUM(cost_nano) FILTER (WHERE written_off_at IS NULL), 0),"
        " COALESCE(SUM(cost_nano)"
        " FILTER (WHERE estimated = 1 AND written_off_at IS NULL), 0)"
        f" FROM usage WHERE {column} = ? AND cleared = 0{period}",
        args2,
    ).fetchone()
    return spent, estimated, prompt, candidates, thoughts


def _usage_totals_problems(conn: sqlite3.Connection) -> list[str]:
    """Why usage_totals cannot be trusted: its table or a trigger missing or changed.
    Reads only.
    """
    found = dict(conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE (type = 'table' AND name = 'usage_totals')"
        " OR (type = 'trigger' AND tbl_name = 'usage')"
    ).fetchall())
    problems = []
    for name, ddl in (("usage_totals", _USAGE_TOTALS), *_USAGE_TRIGGERS.items()):
        if name not in found:
            problems.append(f"{name} is missing")
        elif _normal_sql(found[name] or "") != _normal_sql(ddl):
            problems.append(f"{name} was altered")
    return problems


def _add_v6(conn: sqlite3.Connection, *, upgrading: bool) -> None:
    """Idempotent: usage_totals and its triggers. On an upgrade the totals are always
    built from the rows; on a current ledger only if the table or a trigger is
    missing or was altered, which is then logged.
    """
    if sqlite3.sqlite_version_info < (3, 30, 0):  # FILTER on an aggregate
        raise ValueError(
            f"The ledger needs SQLite 3.30 or later; this Python has {sqlite3.sqlite_version}."
        )
    problems = _usage_totals_problems(conn)
    if not upgrading and not problems:
        return
    if problems == ["usage_no_rekey is missing"] and not upgrading:
        # A version 6 ledger from before #92 has never had it: nothing was damaged.
        logger.warning(
            "the ledger has no usage_no_rekey guard; it is added, and the usage totals"
            " are added up again from the usage rows"
        )
    elif problems and not upgrading:
        logger.error(
            "the ledger's usage totals cannot be trusted (%s); they are added up again"
            " from the usage rows", "; ".join(problems),
        )
    _recreate_usage_totals(conn)


def _recreate_usage_totals(conn: sqlite3.Connection) -> None:
    """Make usage_totals and its triggers as this version defines them, and add the
    totals up from the rows, in the caller's transaction. Reads every usage row.
    """
    table = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'usage_totals'"
    ).fetchone()
    if table is not None and _normal_sql(table[0] or "") != _normal_sql(_USAGE_TOTALS):
        conn.execute("DROP TABLE usage_totals")
        table = None
    if table is None:
        conn.execute(_USAGE_TOTALS)
    for name in _USAGE_TRIGGERS:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    rebuild_usage_totals(conn)
    for ddl in _USAGE_TRIGGERS.values():
        conn.execute(ddl)


def check_usage_totals(conn: sqlite3.Connection) -> tuple[list[str], Drift]:
    """What is wrong with the table and triggers of the usage totals, and where the
    totals differ from the rows. Both empty when exact. Takes no write lock.

    One read transaction, so that writers at work do not look like a difference.
    """
    conn.execute("BEGIN")
    with _commit_or_roll_back(conn):
        problems = _usage_totals_problems(conn)
        if any(problem.split()[0] == "usage_totals" for problem in problems):
            return problems, []  # no table to compare
        return problems, usage_totals_drift(conn)


def repair_usage_totals(conn: sqlite3.Connection) -> None:
    """Recreate the usage totals and their triggers from the usage rows, which are not
    changed. One write transaction that reads every row: calls wait for it.
    """
    begin_immediate(conn, RETENTION_LOCK_WAIT_SEC)
    with _commit_or_roll_back(conn):
        _recreate_usage_totals(conn)
    problems, drift = check_usage_totals(conn)
    if problems or drift:
        raise ValueError(
            "the usage totals are still not those of the rows after a repair:"
            f" {'; '.join(problems) or f'{len(drift)} keys differ'}"
        )


def _rebuild(conn: sqlite3.Connection, table: str, expressions: dict[str, str]) -> None:
    """Replace table with its v3 form. A column not in expressions is copied if the
    old table has it, and otherwise takes its default.
    """
    old = _columns(conn, table)
    sequence = None
    if _table_exists(conn, "sqlite_sequence"):
        sequence = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = ?", (table,)
        ).fetchone()
    new = f"{table}_v3"
    conn.execute(_V3_TABLES[table].format(name=new))
    wanted = {name: expressions.get(name, name) for name in _columns(conn, new)
              if name in expressions or name in old}
    conn.execute(
        f"INSERT INTO {new} ({', '.join(wanted)}) SELECT {', '.join(wanted.values())} FROM {table}"
    )
    conn.execute(f"DROP TABLE {table}")
    conn.execute(f"ALTER TABLE {new} RENAME TO {table}")
    if sequence is not None:
        # Ids of deleted rows are not used again.
        conn.execute("DELETE FROM sqlite_sequence WHERE name IN (?, ?)", (table, new))
        conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", (table, sequence[0]))


def _upgrade_to_v3(conn: sqlite3.Connection, now: float) -> tuple[int, int]:
    """Rebuild the money tables. Returns the count and nano-pound sum of the
    reservations that had already expired.
    """
    # Spend and reservations round up, caps down: at most 1 nano-pound a row.
    conn.create_function("nano_up", 1, lambda value: amount_nano(value, up=True))
    conn.create_function("nano_down", 1, lambda value: amount_nano(value, up=False))
    _rebuild(conn, "usage", {"cost_nano": "nano_up(cost_gbp)"})
    # A reservation that expired before the upgrade now counts as spend, but only
    # against the global cap: nothing says whether its session was reset since.
    expired = f"expires_at <= {float(now)!r}"
    _rebuild(conn, "reservations", {"amount_nano": "nano_up(amount_gbp)", "cleared": expired})
    _rebuild(conn, "session_caps", {"cap_nano": "nano_down(cap_gbp)"})
    _add_v3_indexes(conn)
    return conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(amount_nano), 0) FROM reservations WHERE cleared = 1"
    ).fetchone()


def _report_expired(conn: sqlite3.Connection, count: int, total_nano: int) -> None:
    if not count:
        return
    logger.warning(
        "%d reservations had expired before the upgrade; their %.9f GBP now counts as"
        " estimated spend against the global cap only",
        count, total_nano / NANO_PER_GBP,
    )
    try:
        cap = get_settings_without_secrets().global_budget_cap_gbp
    except ConfigError:
        return
    (spent,) = conn.execute(
        "SELECT COALESCE(SUM(cost_nano), 0) + (SELECT COALESCE(SUM(amount_nano), 0)"
        " FROM reservations WHERE expires_at <= ?) FROM usage",
        (time.time(),),
    ).fetchone()
    if spent >= amount_nano(cap, up=False):
        logger.warning(
            "the global cap is closed after the upgrade: check the provider's bill, then"
            " see 'python -m core.storage estimated'"
        )


def migrate_database(conn: sqlite3.Connection) -> int:
    """Migrate the database to schema v6 in a single atomic transaction.

    Before altering an existing ledger, copies it to <db>.v5.bak, .v4.bak, .v3.bak,
    .v2.bak or .v1.bak (mode 0600), or to a new name if that exists. Refuses
    user_version > CURRENT_SCHEMA_VERSION. Existing rows get no client: client
    names are never read out of old keys. They get no audit data either.

    The caller must hold the ledger's lock exclusively if the ledger is older
    (open_current_ledger does).
    """
    if _is_current(conn):
        return CURRENT_SCHEMA_VERSION
    with _write_transaction(conn):
        version = get_schema_version(conn)
        if version > CURRENT_SCHEMA_VERSION:
            raise ValueError(
                f"Database schema version {version} is newer than supported version {CURRENT_SCHEMA_VERSION}."
            )

        if version == CURRENT_SCHEMA_VERSION:
            _add_v3_indexes(conn)  # no change unless something is missing
            _check_rate_columns(conn)
            _add_v4(conn, upgrading=False)
            _add_v5(conn)
            _add_v6(conn, upgrading=False)
            return version

        db_file = _get_db_file_path(conn)
        if db_file and any(_table_exists(conn, t) for t in ("usage", "reservations", "entries")):
            _backup_before_upgrade(db_file, version)

        expired = (0, 0)
        if version < 3:
            for statement in _V1_SCHEMA:
                conn.execute(statement)
            _add_v2_columns(conn)

            if version < 2:
                rows = conn.execute(
                    "SELECT id, entry FROM entries WHERE created_at = 0.0"
                ).fetchall()
                conn.executemany(
                    "UPDATE entries SET created_at = ? WHERE id = ?",
                    [(_entry_timestamp(entry), row_id) for row_id, entry in rows],
                )

        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at REAL NOT NULL,
                description TEXT NOT NULL
            )"""
        )
        now = time.time()
        if version < 3:
            expired = _upgrade_to_v3(conn, now)
        _add_v4(conn, upgrading=True)
        _add_v5(conn)
        _add_v6(conn, upgrading=True)  # last: a rebuild of usage drops its triggers
        applied = (
            (1, "Baseline v1.0 schema"),
            (2, "Schema v2: client accounting, timestamps, rate storage"),
            (3, "Schema v3: integer money, estimated spend, model blocks"),
            (4, "Schema v4: audit trail columns, append-only entries"),
            (5, "Schema v5: budget periods, limits and alerts"),
            (6, "Schema v6: maintained usage totals"),
        )
        conn.executemany(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at, description)"
            " VALUES (?, ?, ?)",
            [(number, now, text) for number, text in applied if number > version],
        )
        conn.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}")
    _report_expired(conn, *expired)
    return CURRENT_SCHEMA_VERSION


def _peek_version(db_path: Path) -> int | None:
    """The schema version, or None while another process keeps the database shut."""
    try:
        conn = sqlite3.connect(db_path, timeout=0.1)
        try:
            return get_schema_version(conn)
        finally:
            conn.close()
    except sqlite3.OperationalError:
        return None


def _try_lock(db_path: Path, *, exclusive: bool) -> int | None:
    try:
        return acquire_ledger_lock(db_path, exclusive=exclusive)
    except LedgerInUse:
        return None


def prepare_database(db_path: Path | str) -> None:
    """Switch to WAL and migrate. See migrate_database for the lock needed."""
    # Switching to WAL can report "locked" at once, ignoring busy_timeout,
    # when two processes open a new database together.
    deadline = time.monotonic() + 5.0
    while True:
        conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            migrate_database(conn)
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)
        finally:
            conn.close()


def open_current_ledger(db_path: Path | str, *, timeout: float = 5.0) -> int:
    """The shared lock on a ledger of this version, upgrading an older one first.

    An upgrade is made under the exclusive lock: a process still using the old
    tables could lose a billed call. Raises LedgerInUse if one stays open.
    Processes older than the lock itself cannot be detected.
    """
    path = Path(db_path)
    deadline = time.monotonic() + UPGRADE_WAIT_SEC
    held_since = None  # since when others have had an old ledger open
    while True:
        version = _peek_version(path)
        if version is not None and version >= CURRENT_SCHEMA_VERSION:
            fd = acquire_ledger_lock(path, timeout=timeout)
            version = _peek_version(path)
            if version is not None and version >= CURRENT_SCHEMA_VERSION:
                return fd
            os.close(fd)  # restored to an older one meanwhile
        elif (fd := _try_lock(path, exclusive=True)) is not None:
            try:
                prepare_database(path)
            finally:
                os.close(fd)
            continue
        elif (fd := _try_lock(path, exclusive=False)) is not None:
            os.close(fd)
            # Another start may just have upgraded it: look again before refusing.
            version = _peek_version(path)
            if version is not None and version >= CURRENT_SCHEMA_VERSION:
                continue
            held_since = held_since or time.monotonic()
            if time.monotonic() - held_since >= UPGRADE_REFUSE_SEC:
                raise LedgerInUse(
                    "The ledger must be upgraded, but a running process has it open."
                    f" Stop every AgentGuard process, then start again: {path}"
                )
        else:  # another start is upgrading it, or a restore is running
            held_since = None
        if time.monotonic() >= deadline:
            raise LedgerInUse(f"Gave up waiting for the ledger to be upgraded: {path}")
        # Uneven, so that processes started together do not keep meeting.
        time.sleep(random.uniform(0.02, 0.06))


# A summary group is (session_id, client_id, cleared, estimated, month): measured
# and estimated spend are never added together, and written-off rows are never
# folded. month is the start of the row's UTC month (the summary's created_at), so
# a month's total survives a prune; summaries made before schema v5 have 0.0.
# Rows below are (id, prompt_tokens, candidates_tokens, thoughts_tokens, cost_nano).


def month_start(timestamp: float) -> float:
    """The start of timestamp's UTC month."""
    moment = datetime.fromtimestamp(timestamp, UTC)
    return datetime(moment.year, moment.month, 1, tzinfo=UTC).timestamp()


def _summary_rows(conn: sqlite3.Connection, group: tuple, limit: int) -> list[tuple]:
    session_id, client_id, cleared, estimated, created_at = group
    return conn.execute(
        "SELECT id, prompt_tokens, candidates_tokens, thoughts_tokens, cost_nano"
        " FROM usage INDEXED BY usage_summary"
        " WHERE summary = 1 AND written_off_at IS NULL AND session_id = ? AND client_id IS ?"
        " AND cleared = ? AND estimated = ? AND created_at = ? LIMIT ?",
        (session_id, client_id, cleared, estimated, created_at, limit),
    ).fetchall()


def _delete_usage(conn: sqlite3.Connection, ids: list[int]) -> None:
    if ids:
        marks = ",".join("?" * len(ids))
        conn.execute(f"DELETE FROM usage WHERE id IN ({marks})", ids)


def _fold(
    conn: sqlite3.Connection, group: tuple, summaries: list[tuple], rows: list[tuple]
) -> list[int]:
    """Add rows, and any further summaries, into the group's first summary row.

    Returns the ids now counted there, which the caller must delete in the same
    transaction.
    """
    parts = summaries + rows
    _, *columns = zip(*parts)
    totals = tuple(sum(column) for column in columns)
    if summaries:
        conn.execute(
            "UPDATE usage SET prompt_tokens = ?, candidates_tokens = ?, thoughts_tokens = ?,"
            " cost_nano = ? WHERE id = ?",
            (*totals, summaries[0][0]),
        )
        return [part[0] for part in parts[1:]]
    conn.execute(
        "INSERT INTO usage (session_id, client_id, cleared, estimated, created_at,"
        " prompt_tokens, candidates_tokens, thoughts_tokens, cost_nano, summary)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
        (*group, *totals),
    )
    return [part[0] for part in parts]


def _prune_usage_batch(conn: sqlite3.Connection, cutoff: float, limit: int) -> list[int]:
    """Move up to limit old usage rows into their summaries. Returns their costs."""
    found = conn.execute(
        "SELECT session_id, client_id, cleared, estimated, created_at, id, prompt_tokens,"
        " candidates_tokens, thoughts_tokens, cost_nano FROM usage INDEXED BY usage_prunable"
        " WHERE written_off_at IS NULL AND created_at > 0 AND created_at < ? AND summary = 0"
        " ORDER BY created_at LIMIT ?",
        (cutoff, limit),
    ).fetchall()
    groups: dict[tuple, list[tuple]] = {}
    for row in found:
        groups.setdefault((*row[:4], month_start(row[4])), []).append(row[5:])
    counted: list[int] = []
    for group, rows in groups.items():
        counted += _fold(conn, group, _summary_rows(conn, group, 1), rows)
    _delete_usage(conn, counted)
    return [row[-1] for row in found]


def _merge_duplicate_summaries(conn: sqlite3.Connection, stop: threading.Event) -> None:
    """Leave one summary per group. A reset can bring two summaries into one group."""
    # Read without the write lock: this looks at every summary.
    groups = conn.execute(
        "SELECT session_id, client_id, cleared, estimated, created_at"
        " FROM usage INDEXED BY usage_summary WHERE summary = 1 AND written_off_at IS NULL"
        " GROUP BY session_id, cleared, client_id, estimated, created_at HAVING COUNT(*) > 1"
    ).fetchall()
    while groups:
        _let_writers_in(stop)
        if not _begin_retention(conn, stop):
            return
        with _commit_or_roll_back(conn):
            room = max(RETENTION_BATCH_ROWS, 2)  # merging takes two rows at a time
            while groups and room >= 2:
                # Read again under the lock: a reset may have changed them.
                summaries = _summary_rows(conn, groups[-1], room)
                if len(summaries) >= 2:
                    _delete_usage(conn, _fold(conn, groups[-1], summaries, []))
                if len(summaries) < room:
                    groups.pop()  # all of this group's summaries were read
                room -= max(len(summaries), 1)


# A key of usage_totals whose rows have all gone. One with no rows but an amount is
# drift: it is kept, for a check to report.
_EMPTY_TOTALS = " AND ".join(f"{column} = 0" for column in _TOTALS_COLUMNS[3:])


def _drop_empty_totals(conn: sqlite3.Connection, stop: threading.Event) -> None:
    """Delete the usage_totals keys that prunes and resets left with nothing in them.
    A trigger creates a key again when a row needs it.
    """
    after: tuple = ("", "", 0)  # before every key: no scope is empty
    while True:
        limit = RETENTION_BATCH_ROWS
        # Read without the write lock, each page from where the last one ended.
        keys = conn.execute(
            "SELECT scope, target, day FROM usage_totals"
            f" WHERE (scope, target, day) > (?, ?, ?) AND {_EMPTY_TOTALS}"
            " ORDER BY scope, target, day LIMIT ?",
            (*after, limit),
        ).fetchall()
        if not keys:
            return
        _let_writers_in(stop)
        if not _begin_retention(conn, stop):
            return
        with _commit_or_roll_back(conn):
            for key in keys:
                # Asked again under the lock: a call may have used the key since.
                conn.execute(
                    "DELETE FROM usage_totals WHERE scope = ? AND target = ? AND day = ?"
                    f" AND {_EMPTY_TOTALS}",
                    key,
                )
        if len(keys) < limit:
            return
        after = keys[-1]


def _begin_retention(conn: sqlite3.Connection, stop: threading.Event) -> bool:
    """Take the write lock, polling for it. False if stop was set first."""
    return begin_immediate(conn, RETENTION_LOCK_WAIT_SEC, stop)


def _let_writers_in(stop: threading.Event) -> None:
    """Called between retention transactions, with no lock held."""
    stop.wait(RETENTION_PAUSE_SEC)


def apply_retention(
    conn: sqlite3.Connection, retention_days: int, *, stop: threading.Event | None = None
) -> RetentionStats:
    """Prune entries and usage older than retention_days.

    Pruned usage is added to one summary row per (session_id, client_id, cleared,
    estimated, UTC month), whose created_at is the start of that month, so that a
    month's total is kept. Written-off rows are left as they are. Other rows with created_at = 0 (legacy v1) are never
    deleted, and neither is any reservation: an expired one can still be committed
    by a late call. Usage totals left with no rows are deleted.

    The work is a series of short transactions, each of which leaves every total as
    it was. After an error or a kill, what was committed stays and the next run does
    the rest. Setting stop ends the run before its next transaction.

    One prune runs on a ledger at a time: raises PruneRunning if another does.
    """
    if retention_days <= 0:
        return RetentionStats(0, 0, 0.0)

    with _only_prune(conn):
        return _prune(conn, retention_days, stop or threading.Event())


def _prune(conn: sqlite3.Connection, retention_days: int, stop: threading.Event) -> RetentionStats:
    cutoff = time.time() - (retention_days * 86400)
    entries_pruned = usage_pruned = 0
    cost_archived_nano = 0

    while _begin_retention(conn, stop):
        limit = RETENTION_BATCH_ROWS
        with _commit_or_roll_back(conn):
            # Opened and closed inside this transaction: never committed open.
            conn.execute("INSERT INTO retention_window (id, cutoff) VALUES (1, ?)", (cutoff,))
            entries = conn.execute(
                "DELETE FROM entries WHERE id IN (SELECT id FROM entries"
                " WHERE created_at > 0 AND created_at < ? ORDER BY created_at LIMIT ?)",
                (cutoff, limit),
            ).rowcount
            conn.execute("DELETE FROM retention_window")
            costs = _prune_usage_batch(conn, cutoff, limit)
        # Counted only once committed.
        entries_pruned += entries
        usage_pruned += len(costs)
        cost_archived_nano += sum(costs)
        if entries < limit and len(costs) < limit:
            break
        _let_writers_in(stop)

    if not stop.is_set():
        _merge_duplicate_summaries(conn, stop)
    if not stop.is_set():
        _drop_empty_totals(conn, stop)

    return RetentionStats(
        entries_pruned=entries_pruned,
        usage_pruned=usage_pruned,
        cost_archived_gbp=cost_archived_nano / NANO_PER_GBP,
    )


# Which usage rows a reset or a write-off in several transactions may change, given the
# newest id of its first one: not the spend settled after it began, but any summary,
# since a prune at work may fold older rows into a new one. A prune folds only rows at
# least a day old, so a summary holds no new spend.
IN_THIS_RUN = "(id <= ? OR summary = 1)"


def newest_usage_id(conn: sqlite3.Connection) -> int:
    """0 without rows. Ids only grow: a deleted one is not used again."""
    return int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM usage").fetchone()[0])


def _bulk_pause() -> None:
    """Called between two transactions of a reset or a write-off, with no lock held."""
    time.sleep(BULK_PAUSE_SEC)


@dataclass(frozen=True)
class EstimatedTotals:
    """One session's estimated spend, in nano-pounds, cleared by a reset or not."""

    client_id: str | None
    session_id: str
    counted_nano: int  # counts against caps (cleared spend: the global one only)
    written_off_nano: int


@dataclass(frozen=True)
class WriteOff:
    """What a write-off marked, or would mark."""

    records: int  # usage rows and expired reservations
    total_nano: int
    time: float  # when this was read or written
    applied: bool


def estimated_report(conn: sqlite3.Connection) -> list[EstimatedTotals]:
    """Counted and written-off estimated spend per session. Changes nothing."""
    conn.execute("BEGIN")
    with _commit_or_roll_back(conn):
        now = time.time()
        rows = conn.execute(
            "SELECT client_id, session_id,"
            " COALESCE(SUM(amount) FILTER (WHERE written_off_at IS NULL), 0),"
            " COALESCE(SUM(amount) FILTER (WHERE written_off_at IS NOT NULL), 0) FROM ("
            "  SELECT client_id, session_id, cost_nano AS amount, written_off_at"
            "   FROM usage WHERE estimated = 1"
            "  UNION ALL"
            "  SELECT client_id, session_id, amount_nano - COALESCE(measured_nano, 0),"
            "   written_off_at FROM reservations WHERE expires_at <= ?"
            ") GROUP BY client_id, session_id ORDER BY client_id, session_id",
            (now,),
        ).fetchall()
    return [EstimatedTotals(*row) for row in rows]


def write_off_estimated(
    conn: sqlite3.Connection, *, before: float | None = None, apply: bool = False
) -> WriteOff:
    """Stop counting estimated spend: estimated usage, and the estimated part of
    expired reservations, of every session and client.

    Measured spend and live reservations are never touched. Rows are kept and
    marked with the time. Without apply nothing is changed. before limits it to
    usage settled, and reservations expired, before that time; retention
    summaries carry only their month, so they are then left out.

    The operator does this after checking the provider's bill. Applied, it is a
    series of transactions of at most BULK_BATCH_ROWS usage rows, all marked with the
    same time. After an error or a kill the committed ones stay and are logged; another
    run does the rest, and marks nothing twice.
    """
    usage = "estimated = 1 AND written_off_at IS NULL"
    usage_args: tuple = ()
    if before is not None:
        # Summaries are left out: since v5 they carry their month, not a time.
        usage += " AND summary = 0 AND created_at > 0 AND created_at < ?"
        usage_args = (before,)
    if apply:
        return _apply_write_off(conn, usage, usage_args, before)

    conn.execute("BEGIN")
    with _commit_or_roll_back(conn):
        now = time.time()
        # Named: the period indexes of v5 match these rows too, and hold all the others.
        rows, row_nano = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(cost_nano), 0) FROM usage INDEXED BY usage_estimated"
            f" WHERE {usage}",
            usage_args,
        ).fetchone()
        reservations, held_nano = _expired_estimates(conn, now, before, apply=False)
    return WriteOff(rows + reservations, row_nano + held_nano, now, False)


def _expired_estimates(
    conn: sqlite3.Connection, now: float, before: float | None, *, apply: bool
) -> tuple[int, int]:
    """Count and sum of the estimated part of reservations expired at now, and before
    that time if given. With apply they are marked as written off at now.
    """
    held = (
        "expires_at <= ? AND written_off_at IS NULL"
        " AND amount_nano > COALESCE(measured_nano, 0)"
    )
    args: tuple = (now,)
    if before is not None:
        held += " AND expires_at < ?"
        args = (now, before)
    count, total = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(amount_nano - COALESCE(measured_nano, 0)), 0)"
        f" FROM reservations WHERE {held}",
        args,
    ).fetchone()
    if apply:
        conn.execute(f"UPDATE reservations SET written_off_at = ? WHERE {held}", (now, *args))
    return count, total


def _apply_write_off(
    conn: sqlite3.Connection, usage: str, usage_args: tuple, before: float | None
) -> WriteOff:
    """The write-off itself, of the usage rows that match usage (see BULK_BATCH_ROWS)."""
    limits = "no limit" if before is None else _iso(before)
    now = 0.0
    high = 0
    records = total_nano = 0  # committed
    started = False
    try:
        while True:
            begin_immediate(conn, RETENTION_LOCK_WAIT_SEC)
            with _commit_or_roll_back(conn):
                count = amount = 0
                if not started:
                    now = time.time()
                    high = newest_usage_id(conn)
                    count, amount = _expired_estimates(conn, now, before, apply=True)
                limit = BULK_BATCH_ROWS
                # Named: the period indexes match these rows too, and hold all the others.
                found = conn.execute(
                    "SELECT id, cost_nano FROM usage INDEXED BY usage_estimated"
                    f" WHERE {usage} AND {IN_THIS_RUN} LIMIT ?",
                    (*usage_args, high, limit),
                ).fetchall()
                conn.executemany(
                    "UPDATE usage SET written_off_at = ? WHERE id = ?",
                    [(now, row_id) for row_id, _ in found],
                )
            started = True
            records += count + len(found)
            total_nano += amount + sum(cost for _, cost in found)
            if len(found) < limit:
                break
            logger.warning(
                "write-off at %s (before: %s): %d records, %.9f GBP written off so far",
                _iso(now), limits, records, total_nano / NANO_PER_GBP,
            )
            _bulk_pause()
    except BaseException:  # Ctrl-C too: the operator must know what was done
        if started:
            retry = (
                "a plain rerun does the rest, but also writes off what was estimated"
                " since that time: look at a run without --apply first"
                if before is None
                else f"run it again with the same --before ({_iso(before)}) to do the rest"
            )
            logger.error(
                "the write-off started at %s stopped after %d records, %.9f GBP, which"
                " stay written off: %s",
                _iso(now), records, total_nano / NANO_PER_GBP, retry,
            )
        raise
    logger.warning(
        "wrote off estimated spend at %s (before: %s): %d records, %.9f GBP",
        _iso(now), limits, records, total_nano / NANO_PER_GBP,
    )
    return WriteOff(records, total_nano, now, True)


@dataclass(frozen=True)
class ModelBlock:
    """A charge above its reservation. Until cleared, nothing more is reserved
    for its provider and model.
    """

    id: int
    provider: str
    model: str
    reservation_id: str
    reserved_nano: int
    charged_nano: int  # the cost of what the service reported
    input_bound_tokens: int | None
    input_tokens: int
    output_bound_tokens: int | None
    output_tokens: int
    created_at: float
    cleared_at: float | None


_BLOCK_COLUMNS = ", ".join(ModelBlock.__dataclass_fields__)


def model_blocks(conn: sqlite3.Connection, *, include_cleared: bool = False) -> list[ModelBlock]:
    """Oldest first."""
    where = "" if include_cleared else " WHERE cleared_at IS NULL"
    rows = conn.execute(f"SELECT {_BLOCK_COLUMNS} FROM model_blocks{where} ORDER BY id")
    return [ModelBlock(*row) for row in rows.fetchall()]


def unblock(conn: sqlite3.Connection, provider: str, model: str) -> int:
    """Clear every block of the model. Rows are kept. Returns how many were open."""
    begin_immediate(conn, RETENTION_LOCK_WAIT_SEC)
    with _commit_or_roll_back(conn):
        cleared = conn.execute(
            "UPDATE model_blocks SET cleared_at = ?"
            " WHERE provider = ? AND model = ? AND cleared_at IS NULL",
            (time.time(), provider, model),
        ).rowcount
    if cleared:
        logger.warning("unblocked model %s/%s: %d blocks cleared", provider, model, cleared)
    return cleared


def _print_blocks(conn: sqlite3.Connection) -> None:
    blocks = model_blocks(conn, include_cleared=True)
    if not blocks:
        print("No model blocks.")
    for block in blocks:
        state = "BLOCKED" if block.cleared_at is None else f"cleared {_iso(block.cleared_at)}"
        print(
            f"{block.provider} {block.model}: {state}; charged at {_iso(block.created_at)}:"
            f" reserved {block.reserved_nano / NANO_PER_GBP:.9f} GBP, cost"
            f" {block.charged_nano / NANO_PER_GBP:.9f} GBP; input {block.input_tokens} tokens"
            f" (bound {block.input_bound_tokens}), output {block.output_tokens} (bound"
            f" {block.output_bound_tokens}); reservation {block.reservation_id}"
        )



AUDIT_PAGE_LIMIT = 1000
SQLITE_MAX_INT = 2**63 - 1
AUDIT_SCAN_WINDOW = 10_000
_VALID_SOURCES = ("web", "mcp")
_VALID_OUTCOMES = (
    "ALLOW", "FLAG", "BLOCK regex", "BLOCK owasp", "BLOCK budget", "BLOCK error", "OK", "ERROR"
)
_VALID_STAGES = tuple(s.value for s in Stage)
_VALID_TAGS = tuple(t.value for t in OwaspTag)


@dataclass(frozen=True)
class AuditQuery:
    client: str | None = None
    session_id: str | None = None
    request_id: str | None = None
    source: str | None = None
    outcome: str | None = None
    stage: str | None = None
    tag: str | None = None
    model: str | None = None
    since: float | None = None
    until: float | None = None

    def __post_init__(self) -> None:
        if self.session_id is not None and self.client is None:
            raise ValueError("session_id filter requires client")
        if self.source is not None and self.source not in _VALID_SOURCES:
            raise ValueError(f"invalid source: {self.source!r}")
        if self.outcome is not None and self.outcome not in _VALID_OUTCOMES:
            raise ValueError(f"invalid outcome: {self.outcome!r}")
        if self.stage is not None and self.stage not in _VALID_STAGES:
            raise ValueError(f"invalid stage: {self.stage!r}")
        if self.tag is not None and self.tag not in _VALID_TAGS:
            raise ValueError(f"invalid tag: {self.tag!r}")


@dataclass(frozen=True)
class AuditPage:
    rows: list[dict[str, object]]
    next_after: int | None


def _row_to_dict(row: tuple, *, include_input: bool) -> dict[str, object]:
    (
        row_id, entry_json, client_id, request_id, stage, risk_score,
        owasp_tag, reason, model, input_sha256, *rest,
    ) = row
    entry = json.loads(entry_json)
    raw_session = entry["session_id"]
    if client_id is not None and raw_session.startswith(f"{client_id}:"):
        bare_session = raw_session[len(client_id) + 1 :]
    else:
        bare_session = raw_session
    out: dict[str, object] = {
        "id": row_id,
        "time": entry["time"],
        "request_id": request_id,
        "source": entry["source"],
        "client": client_id if client_id is not None else "local",
        "session_id": bare_session,
        "label": entry["label"],
        "outcome": entry["outcome"],
        "stage": stage,
        "risk_score": risk_score,
        "owasp_tag": owasp_tag,
        "reason": reason,
        "model": model,
        "input_sha256": input_sha256,
        "cost_gbp": entry["cost_gbp"],
        "estimated": entry.get("estimated", False),
    }
    if include_input:
        out["input_text"] = rest[0]
        out["input_truncated"] = bool(rest[1])
    return out


def audit_page(
    conn: sqlite3.Connection,
    query: AuditQuery,
    after: int = 0,
    limit: int = AUDIT_PAGE_LIMIT,
    *,
    include_input: bool = False,
    max_id: int | None = None,
) -> AuditPage:
    """One page of matching entries in ascending id order.

    Examines at most AUDIT_SCAN_WINDOW rows per call so a sparse filter cannot hold a
    read snapshot or thread for long.
    """
    if not 0 <= after <= SQLITE_MAX_INT:
        raise ValueError(f"after must be between 0 and {SQLITE_MAX_INT}")
    if not 1 <= limit <= AUDIT_PAGE_LIMIT:
        raise ValueError(f"limit must be between 1 and {AUDIT_PAGE_LIMIT}")

    clauses: list[str] = ["id > ?", "id <= ?"]
    params: list[object] = []

    if query.client == "local":
        clauses.append("client_id IS NULL")
    elif query.client is not None:
        clauses.append("client_id = ?")
        params.append(query.client)

    if query.session_id is not None:
        stored = query.session_id if query.client == "local" else f"{query.client}:{query.session_id}"
        clauses.append("json_extract(entry, '$.session_id') = ?")
        params.append(stored)

    if query.request_id is not None:
        clauses.append("request_id = ?")
        params.append(query.request_id)
    if query.source is not None:
        clauses.append("json_extract(entry, '$.source') = ?")
        params.append(query.source)
    if query.outcome is not None:
        clauses.append("json_extract(entry, '$.outcome') = ?")
        params.append(query.outcome)
    if query.stage is not None:
        clauses.append("stage = ?")
        params.append(query.stage)
    if query.tag is not None:
        clauses.append("owasp_tag = ?")
        params.append(query.tag)
    if query.model is not None:
        clauses.append("model = ?")
        params.append(query.model)
    if query.since is not None:
        clauses.append("created_at >= ?")
        params.append(query.since)
    if query.until is not None:
        clauses.append("created_at < ?")
        params.append(query.until)

    input_cols = ", screened_input, input_truncated" if include_input else ""
    where_sql = " AND ".join(clauses)

    def _run() -> tuple[int, int | None, list[tuple]]:
        if max_id is not None:
            w_count, w_max = conn.execute(
                "SELECT COUNT(*), MAX(id) FROM ("
                "SELECT id FROM entries WHERE id > ? AND id <= ? ORDER BY id ASC LIMIT ?"
                ")",
                (after, max_id, AUDIT_SCAN_WINDOW),
            ).fetchone()
        else:
            w_count, w_max = conn.execute(
                "SELECT COUNT(*), MAX(id) FROM ("
                "SELECT id FROM entries WHERE id > ? ORDER BY id ASC LIMIT ?"
                ")",
                (after, AUDIT_SCAN_WINDOW),
            ).fetchone()
        if not w_count or w_max is None:
            return 0, None, []

        rows_found = conn.execute(
            f"SELECT id, entry, client_id, request_id, stage, risk_score, owasp_tag,"
            f" reason, model, input_sha256{input_cols} FROM entries"
            f" WHERE {where_sql} ORDER BY id ASC LIMIT ?",
            (after, w_max, *params, limit + 1),
        ).fetchall()
        return int(w_count), int(w_max), rows_found

    if conn.in_transaction:
        window_count, window_max_id, raw_rows = _run()
    else:
        conn.execute("BEGIN")
        with _commit_or_roll_back(conn):
            window_count, window_max_id, raw_rows = _run()
    if not window_count or window_max_id is None:
        return AuditPage(rows=[], next_after=None)

    has_more_in_window = len(raw_rows) > limit
    if has_more_in_window:
        raw_rows = raw_rows[:limit]
    rows = [_row_to_dict(r, include_input=include_input) for r in raw_rows]
    if has_more_in_window:
        next_after: int | None = int(raw_rows[-1][0])
    elif window_count == AUDIT_SCAN_WINDOW and (max_id is None or window_max_id < max_id):
        next_after = int(window_max_id)
    else:
        next_after = None
    return AuditPage(rows=rows, next_after=next_after)


def export_audit_ndjson(
    conn: sqlite3.Connection,
    query: AuditQuery,
    *,
    include_input: bool = False,
    out_path: Path | None = None,
) -> int:
    """Export all matching entries up to the current max id as ASCII NDJSON."""

    def write_lines(stream: Any) -> int:
        conn.execute("BEGIN")
        with _commit_or_roll_back(conn):
            high_water = int(
                conn.execute("SELECT COALESCE(MAX(id), 0) FROM entries").fetchone()[0]
            )
            count = 0
            after = 0
            while after < high_water:
                page = audit_page(
                    conn, query, after=after, limit=AUDIT_PAGE_LIMIT,
                    include_input=include_input, max_id=high_water,
                )
                for row in page.rows:
                    stream.write(json.dumps(row, ensure_ascii=True) + "\n")
                    count += 1
                if page.next_after is None:
                    break
                after = page.next_after
            return count

    if out_path is None:
        return write_lines(sys.stdout)

    dest = Path(out_path)
    if dest.exists():
        raise FileExistsError(f"Output file already exists and will not be overwritten: {dest}")
    tmp = _private_temp(dest)
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            count = write_lines(f)
        os.link(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    return count


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat()


def _zoned_time(text: str) -> float:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        moment = None
    if moment is None or moment.tzinfo is None:
        raise argparse.ArgumentTypeError(
            "must be an ISO-8601 time with a zone, such as 2026-11-28T14:00:00+00:00"
        )
    return moment.timestamp()


def backup_database(src_db_path: Path | str, dest_backup_path: Path | str) -> Path:
    """Perform an online hot backup using SQLite's backup API.

    Refuses dest == src and a dest that is a ledger in use. The copy is mode 0600
    from its creation and replaces dest only when complete.
    """
    src = Path(src_db_path).resolve()
    dest = Path(dest_backup_path).resolve()
    if src == dest or (src.exists() and dest.exists() and src.samefile(dest)):
        raise ValueError(f"Destination backup path cannot be the same as source: {src}")
    if dest in [src.with_name(src.name + s) for s in (*_SIDECARS, ".lock")]:
        raise ValueError(f"Destination backup path belongs to the source database: {dest}")
    if not src.exists():
        raise FileNotFoundError(f"Source database does not exist: {src}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest_fd = None
    if lock_path(dest).exists():
        dest_fd = acquire_ledger_lock(dest, exclusive=True)
    try:
        with ledger_lock(src, timeout=10.0):
            source = sqlite3.connect(src, timeout=10.0)
            try:
                _snapshot(source, dest, overwrite=True)
            finally:
                source.close()
    finally:
        if dest_fd is not None:
            os.close(dest_fd)
    return dest


@contextmanager
def _staged_backup(backup: Path, target: Path) -> Iterator[sqlite3.Connection]:
    """A verified private copy of backup, beside target, open for as long as needed.

    What is verified is what is installed: backup is opened once, so replacing or
    changing it after that has no effect. The copy is removed at the end; a kill can
    leave it behind (<target>.tmp.*, mode 0600).
    """
    staging = _private_temp(target)
    try:
        staged = sqlite3.connect(staging, timeout=10.0, isolation_level=None)
        try:
            # rw: a path that has gone is an error, not a new empty file.
            source = sqlite3.connect(
                f"{backup.as_uri()}?mode=rw", uri=True, timeout=BACKUP_LOCK_WAIT_SEC,
                isolation_level=None,
            )
            try:
                _lock_for_reading(source, backup)
                _copy_database(source, staged)
            finally:
                source.close()
            _verify_backup(staged, backup)
            yield staged
        finally:
            staged.close()
    finally:
        staging.unlink(missing_ok=True)
        _remove_sidecars(staging)


def _lock_for_reading(source: sqlite3.Connection, backup: Path) -> None:
    """Start a read transaction, kept until source is closed: nobody can then lock the
    file against the copy. SQLite's backup API would wait for such a lock for ever.
    """
    try:
        source.execute("BEGIN")
        source.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc) and "busy" not in str(exc):
            raise
        raise LedgerInUse(f"Backup file is locked by another program: {backup}: {exc}") from exc


def _verify_backup(conn: sqlite3.Connection, backup: Path) -> None:
    """Refuse a copy that cannot be restored. backup is only named in the errors."""
    row = conn.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise ValueError(f"Backup file failed integrity check: {row}")

    version = get_schema_version(conn)
    if version not in range(CURRENT_SCHEMA_VERSION + 1):
        raise ValueError(f"Unsupported backup schema version: {version}")

    tables = dict(_BASE_COLUMNS)
    if version >= 3:
        tables |= {table: _defined_columns(table) for table in _V3_TABLES}
        tables["model_blocks"] = {"id", "provider", "model", "cleared_at"}
    if version >= 4:
        tables["entries"] = tables["entries"] | {name for name, _ in _V4_ENTRY_COLUMNS}
        tables["retention_window"] = {"id", "cutoff"}
    if version >= 5:
        tables["reservations"] = tables["reservations"] | {_V5_RESERVATION_COLUMN[0]}
        tables |= _V5_TABLES
    if version >= 6:
        tables["usage_totals"] = set(_TOTALS_COLUMNS)
    for table, base in tables.items():
        if not _table_exists(conn, table):
            raise ValueError(f"Backup file missing required table: {table}")
        required = set(base)
        if version == 2:
            # summary is added by the upgrade if it is absent.
            required |= {c for t, c, _ in _V2_COLUMNS if t == table and c != "summary"}
        missing = required - _columns(conn, table)
        if missing:
            raise ValueError(
                f"Backup table {table} is missing columns: {', '.join(sorted(missing))}"
            )
    if version >= 4:
        _triggers_to_create(conn)
    if version >= 6:
        _check_backup_totals(conn, backup)


# How to restore a backup whose usage totals cannot be trusted.
_TOTALS_RECOVERY = (
    "Restore an older backup, or repair a copy of this one and restore the copy: copy the"
    " file to COPY, then run python -m core.storage check-totals --repair --db COPY, which"
    " adds the totals up again from the usage rows. It leaves a lock file, COPY.lock, which"
    " can be deleted after the restore."
)


def _check_backup_totals(conn: sqlite3.Connection, backup: Path) -> None:
    """A v6 backup's usage totals must be those of its rows, unless the triggers
    that keep them are missing: the next start then adds them up again.
    """
    found = dict(conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'usage'"
    ).fetchall())
    for name, ddl in _USAGE_TRIGGERS.items():
        if name in found and _normal_sql(found[name] or "") != _normal_sql(ddl):
            raise ValueError(
                f"Backup {backup}: its trigger {name} was altered, so its usage totals"
                f" cannot be trusted. {_TOTALS_RECOVERY}"
            )
    if not all(name in found for name in _USAGE_MAINTAINERS):
        return
    drift = usage_totals_drift(conn)
    if drift:
        raise ValueError(
            f"Backup {backup}: its usage totals disagree with its usage rows"
            f" ({len(drift)} keys differ), so it was edited or damaged. {_TOTALS_RECOVERY}"
        )


def _open_exclusive(target: Path) -> sqlite3.Connection:
    """Open target so that no other SQLite connection can read or write it.

    Leaves it in rollback-journal mode, which folds in and removes any WAL.
    """
    conn = sqlite3.connect(target, timeout=0.5, isolation_level=None)
    try:
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
        conn.execute("BEGIN EXCLUSIVE")
        conn.execute("COMMIT")
        (mode,) = conn.execute("PRAGMA journal_mode=DELETE").fetchone()
        if mode != "delete":
            raise sqlite3.OperationalError("database is locked")
    except BaseException:
        conn.close()
        raise
    return conn


def _install_new(staged: sqlite3.Connection, target: Path) -> None:
    """Make the staged copy the ledger at target, which must not exist.

    The file itself is linked into place, so the ledger is not copied again.
    """
    staging = _get_db_file_path(staged)
    if staging is None:
        raise ValueError("The staged backup is not a file.")
    staged.close()  # folds in and removes its WAL: the file is then complete
    if not target.exists():
        _remove_sidecars(target)
    try:
        os.link(staging, target)  # atomic, and fails if target exists
    except FileExistsError:
        raise
    except OSError as exc:  # a filesystem without hard links
        logger.info("cannot link the restored ledger into place (%s): copying it", exc)
        if target.exists():
            raise FileExistsError(f"Target database already exists: {target}") from exc
        source = sqlite3.connect(staging, timeout=10.0)  # still the private copy
        try:
            # By rename: without overwrite _snapshot would need a hard link too.
            _snapshot(source, target, overwrite=True)
        finally:
            source.close()


def _replace_unreadable(staged: sqlite3.Connection, target: Path, pre_bak: Path) -> None:
    """The target is not a readable database: keep its bytes and replace the file."""
    for suffix in ("", "-wal"):
        original = target.with_name(target.name + suffix)
        if original.exists():
            copy = _private_temp(pre_bak)
            try:
                shutil.copyfile(original, copy)
                os.link(copy, pre_bak.with_name(pre_bak.name + suffix))
            finally:
                copy.unlink(missing_ok=True)
    _snapshot(staged, target, overwrite=True)


def restore_database(
    src_backup_path: Path | str, target_db_path: Path | str, force: bool = False
) -> None:
    """Restore target database from a verified backup.

    Checks:
    - Backup exists, passes PRAGMA integrity_check and has the required tables and
      columns for its version, with user_version in (0, 1, 2, 3, 4, 5, 6).
    - If target exists, requires force=True.
    - No process holds the ledger's lock file and no SQLite connection holds the
      database; both stay locked until the restore ends.
    - Creates <db>.pre-restore.bak (mode 0600, never overwriting an existing one).

    The backup is copied once, to a private file beside the target; that copy is
    verified and installed, and the backup is not read again.

    An existing database is overwritten through SQLite's backup API, in one
    transaction: it ends up as the old ledger or the backup, never a mixture.
    """
    backup = Path(src_backup_path).resolve()
    target = Path(target_db_path).resolve()
    if not backup.exists():
        raise FileNotFoundError(f"Backup file does not exist: {backup}")
    if backup == target or (target.exists() and backup.samefile(target)):
        raise ValueError(f"Backup and target are the same file: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with (
        _staged_backup(backup, target) as staged,
        ledger_lock(target, exclusive=True),
    ):
        if not target.exists():
            _install_new(staged, target)
            return

        if not force:
            raise FileExistsError(f"Target database already exists: {target}. Use --force to overwrite.")
        pre_bak = target.with_name(f"{target.name}.pre-restore.bak")
        if pre_bak.exists():
            raise FileExistsError(f"Pre-restore backup already exists and will not be overwritten: {pre_bak}")

        try:
            target_conn = _open_exclusive(target)
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) and "busy" not in str(exc):
                raise
            raise LedgerInUse(f"Target database is currently locked by a running process: {exc}") from exc
        except sqlite3.DatabaseError:
            _replace_unreadable(staged, target, pre_bak)
            return

        try:
            _snapshot(target_conn, pre_bak, overwrite=False)
            _copy_database(staged, target_conn)
            os.chmod(target, 0o600)
            target_conn.execute("PRAGMA journal_mode=WAL")
        finally:
            target_conn.close()


def _open_ledger(db_path: Path) -> sqlite3.Connection:
    """Open an existing ledger. A mistyped path must not create one."""
    if not db_path.is_file():
        raise FileNotFoundError(f"Database does not exist: {db_path}")
    conn = sqlite3.connect(
        f"{db_path.resolve().as_uri()}?mode=rw", uri=True, timeout=10.0, isolation_level=None
    )
    try:
        if not all(_table_exists(conn, table) for table in _BASE_COLUMNS):
            raise ValueError(f"Not an AgentGuard ledger: {db_path}")
    except BaseException:
        conn.close()
        raise
    return conn


@contextmanager
def _operator_ledger(db_path: Path) -> Iterator[sqlite3.Connection]:
    """A current ledger, shared with running servers. Never migrates."""
    _open_ledger(db_path).close()  # a mistyped path gets no lock file
    with ledger_lock(db_path, timeout=10.0):
        conn = _open_ledger(db_path)
        try:
            version = get_schema_version(conn)
            if version != CURRENT_SCHEMA_VERSION:
                raise ValueError(
                    f"This command needs schema version {CURRENT_SCHEMA_VERSION}, and the"
                    f" ledger has {version}: upgrade it first (python -m core.storage migrate)"
                )
            yield conn
        finally:
            conn.close()


# Shown with --repair. The size leaves a margin for a busy disk: see docs/backup_and_restore.md.
_REPAIR_HOLD = (
    "Calls wait during a repair and are refused after 5 s: above about 250,000 usage"
    " rows, stop the servers first."
)
DRIFT_SHOWN = 20
CHECK_FOUND_PROBLEMS = 3  # the exit status; 1 is an error, 2 a wrong command line


def _print_totals_check(problems: list[str], drift: Drift) -> None:
    for problem in problems:
        print(problem)
    if drift:
        print(f"{len(drift)} usage totals differ from the usage rows:")
    for (scope, target, day), kept, expected in drift[:DRIFT_SHOWN]:
        period = "" if scope == "session" else f", UTC day {day}"
        shown = []
        for number, column in enumerate(_TOTALS_COLUMNS[3:]):
            have = None if kept is None else kept[number]
            want = None if expected is None else expected[number]
            if have != want:
                shown.append(
                    f"{column} {'missing' if have is None else have},"
                    f" expected {'none' if want is None else want}"
                )
        print(f"  {scope} {target}{period}: {'; '.join(shown)}")
    if len(drift) > DRIFT_SHOWN:
        print(f"  and {len(drift) - DRIFT_SHOWN} more")


def _check_totals(conn: sqlite3.Connection, *, repair: bool) -> int:
    """The check-totals command. Returns its exit status."""
    problems, drift = check_usage_totals(conn)
    if not problems and not drift:
        print("Usage totals are exact.")
        return 0
    _print_totals_check(problems, drift)
    if not repair:
        print(
            "To add them up again from the usage rows, run this command with --repair."
            f" {_REPAIR_HOLD}"
        )
        return CHECK_FOUND_PROBLEMS
    sys.stdout.flush()  # before the wait, and before what is logged
    repair_usage_totals(conn)
    logger.warning("the usage totals were added up again from the usage rows")
    print("Repaired: the usage totals are now those of the usage rows.")
    return 0


def _print_estimated(conn: sqlite3.Connection) -> None:
    rows = estimated_report(conn)
    print(f"{'client':<20} {'session':<40} {'counted GBP':>16} {'written off GBP':>16}")
    for row in rows:
        print(
            f"{row.client_id or '-':<20} {row.session_id:<40}"
            f" {row.counted_nano / NANO_PER_GBP:>16.9f}"
            f" {row.written_off_nano / NANO_PER_GBP:>16.9f}"
        )
    for client in sorted({row.client_id for row in rows if row.client_id}):
        counted = sum(r.counted_nano for r in rows if r.client_id == client)
        written = sum(r.written_off_nano for r in rows if r.client_id == client)
        print(
            f"client {client}: counted {counted / NANO_PER_GBP:.9f} GBP,"
            f" written off {written / NANO_PER_GBP:.9f} GBP"
        )
    print(
        f"All sessions: counted {sum(r.counted_nano for r in rows) / NANO_PER_GBP:.9f} GBP,"
        f" written off {sum(r.written_off_nano for r in rows) / NANO_PER_GBP:.9f} GBP"
    )


def _print_write_off(result: WriteOff, before: float | None) -> None:
    amount = f"{result.records} records, {result.total_nano / NANO_PER_GBP:.9f} GBP"
    if result.applied:
        print(f"Wrote off {amount} at {_iso(result.time)}")
    else:
        print(f"Would write off {amount}. Nothing was changed.")
    if before is not None:
        print("Retention summaries carry no exact time and are not included with --before.")
    else:
        print("This includes retention summaries, which carry no exact time.")
        if not result.applied:
            print(
                "To write off no more than was shown, add: --apply --before"
                f" {_iso(result.time)} (which leaves out retention summaries)"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentGuard Storage CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # migrate
    migrate_parser = subparsers.add_parser("migrate", help="Migrate database to latest schema")
    migrate_parser.add_argument("--db", default=None, help="SQLite DB path (default from settings)")

    # prune
    prune_parser = subparsers.add_parser("prune", help="Prune records per retention policy")
    prune_parser.add_argument("--db", default=None, help="SQLite DB path (default from settings)")
    prune_parser.add_argument("--days", type=int, default=None, help="Retention window in days (default from settings)")

    # backup
    backup_parser = subparsers.add_parser("backup", help="Back up database")
    backup_parser.add_argument("src", help="Source SQLite DB path")
    backup_parser.add_argument("dest", help="Destination backup file path")

    # restore
    restore_parser = subparsers.add_parser("restore", help="Restore database from backup")
    restore_parser.add_argument("src", help="Source backup file path")
    restore_parser.add_argument("dest", help="Target SQLite DB path")
    restore_parser.add_argument("--force", action="store_true", help="Force overwrite existing target")

    # operator commands: estimated spend
    estimated_parser = subparsers.add_parser("estimated", help="Report estimated spend (read only)")
    write_off_parser = subparsers.add_parser(
        "write-off-estimated", help="Stop counting estimated spend (lists it unless --apply)"
    )
    write_off_parser.add_argument(
        "--before", type=_zoned_time, default=None,
        help="Only what was settled or expired before this ISO-8601 time with a zone",
    )
    write_off_parser.add_argument("--apply", action="store_true", help="Write it off")
    # operator commands: model blocks
    blocks_parser = subparsers.add_parser("blocks", help="List model blocks (read only)")
    unblock_parser = subparsers.add_parser(
        "unblock", help="Let a blocked model be called again, after fixing the cause"
    )
    unblock_parser.add_argument("--provider", required=True)
    unblock_parser.add_argument("--model", required=True)
    # operator commands: usage totals
    totals_parser = subparsers.add_parser(
        "check-totals",
        help="Compare the usage totals with the usage rows (read only unless --repair)",
        description="Compare the usage totals, which the caps are checked against, with the"
        " usage rows. Exit status: 0 exact or repaired, 3 not exact, 1 error.",
    )
    totals_parser.add_argument(
        "--repair", action="store_true",
        help=f"Add the totals up again from the usage rows. {_REPAIR_HOLD}",
    )
    # operator commands: audit export
    export_parser = subparsers.add_parser("audit-export", help="Export filtered audit entries as NDJSON")
    export_parser.add_argument("--client", default=None)
    export_parser.add_argument("--session-id", default=None)
    export_parser.add_argument("--request-id", default=None)
    export_parser.add_argument("--source", default=None, choices=_VALID_SOURCES)
    export_parser.add_argument("--outcome", default=None, choices=_VALID_OUTCOMES)
    export_parser.add_argument("--stage", default=None, choices=_VALID_STAGES)
    export_parser.add_argument("--tag", default=None, choices=_VALID_TAGS)
    export_parser.add_argument("--model", default=None)
    export_parser.add_argument("--since", type=_zoned_time, default=None)
    export_parser.add_argument("--until", type=_zoned_time, default=None)
    export_parser.add_argument("--include-input", action="store_true")
    export_parser.add_argument("--out", default=None, help="Output file path (mode 0600, must not exist)")
    for operator_parser in (
        estimated_parser, write_off_parser, blocks_parser, unblock_parser, totals_parser,
        export_parser,
    ):
        operator_parser.add_argument("--db", default=None, help="SQLite DB path (default from settings)")

    args = parser.parse_args()

    try:
        if args.command in ("migrate", "prune"):
            settings = None
            if args.db is None or (args.command == "prune" and args.days is None):
                settings = get_settings_without_secrets()
            db_path = Path(args.db) if args.db else settings.sqlite_db_path
            _open_ledger(db_path).close()  # refused before anything is changed
            fd = open_current_ledger(db_path, timeout=10.0)
            try:
                conn = _open_ledger(db_path)
                try:
                    version = migrate_database(conn)
                    if args.command == "migrate":
                        print(f"Database migrated to version {version}: {db_path}")
                    else:
                        days = args.days if args.days is not None else settings.ledger_retention_days
                        stats = apply_retention(conn, days)
                        if days <= 0:
                            print("Retention is off (0 days): nothing was pruned")
                        else:
                            print(
                                f"Pruned {stats.entries_pruned} entries, {stats.usage_pruned} usage rows "
                                f"({stats.cost_archived_gbp:.6f} GBP archived)"
                            )
                finally:
                    conn.close()
            finally:
                os.close(fd)

        elif args.command in (
            "estimated", "write-off-estimated", "blocks", "unblock", "check-totals",
            "audit-export",
        ):
            db_path = Path(args.db) if args.db else get_settings_without_secrets().sqlite_db_path
            with _operator_ledger(db_path) as conn:
                if args.command == "estimated":
                    _print_estimated(conn)
                elif args.command == "blocks":
                    _print_blocks(conn)
                elif args.command == "unblock":
                    cleared = unblock(conn, args.provider, args.model)
                    if not cleared:
                        raise ValueError(f"No block is open for {args.provider} {args.model}")
                    print(f"Cleared {cleared} blocks of {args.provider} {args.model}")
                elif args.command == "check-totals":
                    status = _check_totals(conn, repair=args.repair)
                    if status:
                        sys.exit(status)
                elif args.command == "audit-export":
                    query = AuditQuery(
                        client=args.client,
                        session_id=args.session_id,
                        request_id=args.request_id,
                        source=args.source,
                        outcome=args.outcome,
                        stage=args.stage,
                        tag=args.tag,
                        model=args.model,
                        since=args.since,
                        until=args.until,
                    )
                    out_path = Path(args.out) if args.out else None
                    count = export_audit_ndjson(
                        conn, query, include_input=args.include_input, out_path=out_path
                    )
                    if out_path is not None:
                        print(f"Exported {count} audit entries to {out_path}")
                else:
                    result = write_off_estimated(conn, before=args.before, apply=args.apply)
                    _print_write_off(result, args.before)

        elif args.command == "backup":
            dest = backup_database(args.src, args.dest)
            print(f"Database backed up successfully to {dest}")

        elif args.command == "restore":
            restore_database(args.src, args.dest, force=args.force)
            print(f"Database restored successfully from {args.src} to {args.dest}")

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
