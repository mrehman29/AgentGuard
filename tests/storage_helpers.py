"""Shared by the storage tests (#41)."""

import asyncio
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from core import budget_store, storage
from core.schemas import ModelRates, TokenUsage

RATES = ModelRates(
    provider="gemini",
    model="gemini-3.5-flash-lite",
    input_cost_per_1m_usd=0.30,
    output_cost_per_1m_usd=2.50,
    usd_to_gbp=0.80,
)
USAGE = TokenUsage(prompt_tokens=400, candidates_tokens=60, thoughts_tokens=20)
V1_DUMP = Path(__file__).parent / "data" / "ledger_v1.sql"
V2_DUMP = Path(__file__).parent / "data" / "ledger_v2.sql"
# A schema-v5 ledger written by the code of main at 72396d5 (#59), with every kind
# of usage row and reservation at fixed times in December 2025 and January 2026.
V5_DUMP = Path(__file__).parent / "data" / "ledger_v5.sql"


def use_database(monkeypatch, path: Path) -> None:
    monkeypatch.setenv("SQLITE_DB_PATH", str(path))
    monkeypatch.setattr(budget_store, "_tracker", None)


def reserve(tracker, session_id: str, amount: float, ttl_sec: float = 60.0) -> str | None:
    return tracker.reserve(session_id, amount, rates=RATES, ttl_sec=ttl_sec)


def create_v1_database(path: Path, dump_file: Path = V1_DUMP) -> Path:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(dump_file.read_text())
    conn.close()
    return path


def create_v5_database(path: Path, version: int = 5) -> Path:
    """The committed v5 ledger, or (version 4 or 3) the same with the later
    additions taken away, as the code of that version would have left it.
    """
    create_v1_database(path, V5_DUMP)
    if version >= 5:
        return path
    conn = sqlite3.connect(path, isolation_level=None)
    for statement in (
        "DROP INDEX reservations_created_at",
        "ALTER TABLE reservations DROP COLUMN created_at",
        "DROP TABLE budget_limits",
        "DROP TABLE budget_alerts",
        "DROP INDEX usage_counted_created",
        "DROP INDEX usage_client_created",
        "DROP INDEX usage_prunable",
        "DROP INDEX usage_summary",
        # The form of v3 and v4, without the month.
        "CREATE INDEX usage_summary ON usage (session_id, cleared, client_id, estimated,"
        " written_off_at) WHERE summary = 1 AND written_off_at IS NULL",
        "DELETE FROM schema_migrations WHERE version = 5",
    ):
        conn.execute(statement)
    if version == 3:
        for name in storage._TRIGGERS:
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("DROP INDEX entries_request_id")
        conn.execute("DROP TABLE retention_window")
        for column, _ in storage._V4_ENTRY_COLUMNS:
            conn.execute(f"ALTER TABLE entries DROP COLUMN {column}")
        conn.execute("DELETE FROM schema_migrations WHERE version = 4")
    conn.execute(f"PRAGMA user_version = {version}")
    conn.close()
    return path


def make_first_v6(path: Path) -> Path:
    """Give a current ledger the form of the first version 6 (#59, main at b2a83d8):
    two more indexes, and no guard against changing a row's id.
    """
    conn = sqlite3.connect(path, isolation_level=None)
    for statement in (
        "DROP TRIGGER usage_no_rekey",
        "CREATE INDEX usage_counted ON usage (cost_nano) WHERE written_off_at IS NULL",
        "CREATE INDEX usage_counted_created ON usage (created_at, cost_nano)"
        " WHERE written_off_at IS NULL",
    ):
        conn.execute(statement)
    conn.close()
    return path


def drift(path: Path) -> list:
    """Where the maintained usage totals (#59) differ from the rows: empty when exact."""
    conn = sqlite3.connect(path)
    try:
        return storage.usage_totals_drift(conn)
    finally:
        conn.close()


def create_ledger(path: Path, session_id: str, rows: int = 1) -> Path:
    """A current ledger holding `rows` usage rows of one session."""
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    storage.migrate_database(conn)
    conn.execute("BEGIN")
    conn.executemany(
        "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
        " cost_nano) VALUES (?, 1, 1, 0, 1000)",
        [(session_id,)] * rows,
    )
    conn.execute("COMMIT")
    conn.close()
    return path


def dump(path: Path) -> list[str]:
    conn = sqlite3.connect(path)
    try:
        return list(conn.iterdump())
    finally:
        conn.close()


def query(path: Path, sql: str, args: tuple = ()) -> list[tuple]:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


@contextmanager
def write_lock(path: Path):
    """Hold the database's write lock, as another busy process would."""
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    finally:
        conn.execute("ROLLBACK")
        conn.close()


def between_batches(monkeypatch, action, *, batch: int = 3) -> None:
    """Make resets and write-offs change `batch` rows a transaction, and run action()
    in each gap between two of them, when no lock is held.
    """
    monkeypatch.setattr(storage, "BULK_BATCH_ROWS", batch)
    monkeypatch.setattr(storage, "_bulk_pause", action)


class Gate:
    """Makes one tracker method wait in its thread until opened."""

    def __init__(self, monkeypatch, tracker, name: str, *, error: Exception | None = None) -> None:
        self.entered = threading.Event()
        self.open = threading.Event()
        real = getattr(tracker, name)

        def gated(*args, **kwargs):
            self.entered.set()
            assert self.open.wait(10), f"{name} was never released"
            if error is not None:
                raise error
            return real(*args, **kwargs)

        monkeypatch.setattr(tracker, name, gated)

    async def wait_entered(self) -> None:
        async with asyncio.timeout(10):
            while not self.entered.is_set():
                await asyncio.sleep(0.005)
