"""Schema upgrade from a v1.0 ledger (#41 AC2)."""

import os
import sqlite3
import subprocess
import sys

import pytest

from core import budget_store, storage
from core.config import PROJECT_ROOT
from storage_helpers import (
    RATES, USAGE, V2_DUMP, create_ledger, create_v1_database, create_v5_database, drift, dump,
    make_first_v6, query, use_database, write_lock,
)

RATE_COLUMNS = ("input_cost_per_1m_usd", "output_cost_per_1m_usd", "usd_to_gbp")


@pytest.fixture
def v1(tmp_path, monkeypatch):
    path = create_v1_database(tmp_path / "ledger.db")
    use_database(monkeypatch, path)
    return path


def migrate(path):
    conn = sqlite3.connect(path)
    try:
        return storage.migrate_database(conn)
    finally:
        conn.close()


def backups(path):
    return sorted(path.parent.glob(f"{path.name}.v1.bak*"))


def test_upgrade_from_the_committed_v1_dump(v1):
    before = dump(v1)
    tracker = budget_store.get_tracker()
    assert query(v1, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]
    [backup] = backups(v1)
    assert backup.name == "ledger.db.v1.bak" and backup.stat().st_mode & 0o777 == 0o600
    assert query(backup, "PRAGMA user_version") == [(0,)] and dump(backup) == before

    status = tracker.check_budget("legacy-sess")
    assert (status.spent_gbp, status.reserved_gbp, status.cap_gbp) == (0.005, 0.0015, 0.03)
    # Rows from before #39 carry no time: kept, and counted by the session, but in
    # no day or month. The live legacy reservation counts in every period.
    assert status.global_spent_gbp == status.global_monthly_spent_gbp == 0
    assert status.global_daily_reserved_gbp == status.global_monthly_reserved_gbp == 0.0015
    assert query(v1, "SELECT COUNT(*) FROM entries WHERE created_at > 1767000000") == [(2,)]


def test_legacy_rows_get_no_client_even_with_a_colon_in_the_key(v1):
    tracker = budget_store.get_tracker()
    for table in ("usage", "reservations", "entries"):
        assert query(v1, f"SELECT COUNT(*) FROM {table} WHERE client_id IS NOT NULL") == [(0,)]
    assert tracker.recent_entries(client_id="demo") == []
    assert len(tracker.recent_entries()) == 2


def test_rate_columns_are_nullable_with_no_default(v1):
    budget_store.get_tracker()
    columns = {row[1]: row for row in query(v1, "PRAGMA table_info(reservations)")}
    for name in RATE_COLUMNS:
        _, _, _, not_null, default, _ = columns[name]
        assert (not_null, default) == (0, None)


def test_a_reservation_with_null_rates_is_charged_its_amount(v1):
    tracker = budget_store.get_tracker()
    assert tracker.commit("res-legacy", USAGE).cost_gbp == 0.0015
    # A reservation with no rates at all.
    conn = sqlite3.connect(v1)
    conn.execute(
        "INSERT INTO reservations (id, session_id, amount_nano, expires_at)"
        " VALUES ('old-code', 's', 2000000, 4102444800.0)"
    )
    conn.commit()
    conn.close()
    assert tracker.commit("old-code", USAGE).cost_gbp == 0.002


def test_a_zero_rate_is_not_taken_for_a_pre_v2_reservation(v1):
    tracker = budget_store.get_tracker()
    free = RATES.model_copy(
        update={"input_cost_per_1m_usd": 0, "output_cost_per_1m_usd": 0, "free": True}
    )
    held = tracker.reserve("free", 0.002, rates=free, ttl_sec=60)
    assert tracker.commit(held, USAGE).cost_gbp == 0
    status = tracker.check_budget("free")
    assert (status.spent_gbp, status.reserved_gbp, status.total_tokens) == (0, 0, 480)


def test_a_failed_upgrade_changes_nothing_and_can_be_retried(v1, monkeypatch):
    before = dump(v1)
    with monkeypatch.context() as broken:
        broken.setattr(storage, "_V3_INDEXES", (*storage._V3_INDEXES, "CREATE INDEX x ON no_table (y)"))
        with pytest.raises(sqlite3.OperationalError):
            migrate(v1)
    assert dump(v1) == before and query(v1, "PRAGMA user_version") == [(0,)]
    [first] = backups(v1)
    stamp = first.stat().st_mtime_ns
    assert migrate(v1) == storage.CURRENT_SCHEMA_VERSION
    # The name was taken: the retry made a new backup and left the first alone.
    assert len(backups(v1)) == 2 and first.stat().st_mtime_ns == stamp
    assert all(dump(b) == before for b in backups(v1))


def test_a_new_ledger_leaves_no_backup(tmp_path, monkeypatch):
    path = tmp_path / "new.db"
    use_database(monkeypatch, path)
    budget_store.get_tracker()
    assert backups(path) == []


def test_an_existing_backup_is_never_overwritten_or_relied_on(v1):
    old = v1.with_name("ledger.db.v1.bak")
    old.write_text("an older backup")
    before = dump(v1)
    migrate(v1)
    assert old.read_text() == "an older backup"
    [new] = [b for b in backups(v1) if b != old]
    assert dump(new) == before and new.stat().st_mode & 0o777 == 0o600


def test_newer_schema_is_refused(tmp_path):
    path = create_ledger(tmp_path / "future.db", "s")
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 9")
    with pytest.raises(ValueError, match="newer than supported"):
        storage.migrate_database(conn)
    conn.close()


def test_rate_columns_from_an_unreleased_build_are_refused(tmp_path):
    path = create_ledger(tmp_path / "odd.db", "s")
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE reservations DROP COLUMN usd_to_gbp")
    conn.execute("ALTER TABLE reservations ADD COLUMN usd_to_gbp REAL NOT NULL DEFAULT 0.0")
    with pytest.raises(ValueError, match="nullable with no default"):
        storage.migrate_database(conn)
    conn.close()


def test_concurrent_process_starts_upgrade_once(v1):
    conn = sqlite3.connect(v1)
    conn.executemany(
        "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
        " cost_gbp) VALUES ('bulk', 1, 1, 0, 0.0000001)", [()] * 20_000
    )
    conn.commit()
    conn.close()
    code = (
        "from core import budget_store\n"
        "print(budget_store.SessionBudgetTracker().check_budget('bulk').prompt_tokens)\n"
    )
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", code], cwd=PROJECT_ROOT, env=os.environ,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(6)
    ]
    for process in processes:
        out, err = process.communicate(timeout=60)
        assert (process.returncode, out.strip()) == (0, "20000"), err
    [backup] = backups(v1)
    assert query(backup, "PRAGMA user_version") == [(0,)]
    assert query(backup, "SELECT COUNT(*) FROM usage") == [(20_003,)]
    assert query(v1, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]


def test_a_current_ledger_opens_while_another_process_is_writing(tmp_path, monkeypatch):
    path = create_ledger(tmp_path / "busy.db", "s")
    monkeypatch.setattr(budget_store, "BUSY_TIMEOUT_MS", 100)
    use_database(monkeypatch, path)
    with write_lock(path):
        assert budget_store.get_tracker().check_budget("s").prompt_tokens == 1


# --- Schema v6: maintained usage totals (#59) ---


def ledger_of_version(path, version):
    if version == 1:
        return create_v1_database(path)
    if version == 2:
        return create_v1_database(path, V2_DUMP)
    return create_v5_database(path, version)


def assert_totals_exact(path):
    assert drift(path) == []
    assert query(path, "SELECT COUNT(*) FROM usage_totals WHERE rows != 0") != [(0,)]


@pytest.mark.parametrize("version", [1, 2, 3, 4, 5])
def test_upgrade_builds_exact_totals(tmp_path, monkeypatch, version):
    path = ledger_of_version(tmp_path / "ledger.db", version)
    use_database(monkeypatch, path)
    budget_store.get_tracker()
    assert query(path, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]
    assert_totals_exact(path)
    conn = sqlite3.connect(path)
    try:
        assert storage._is_current(conn)
    finally:
        conn.close()


def test_a_v5_upgrade_is_copied_to_v5_bak_for_rolling_back(tmp_path):
    path = create_v5_database(tmp_path / "ledger.db")
    before = dump(path)
    assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
    [backup] = sorted(tmp_path.glob("ledger.db.v*.bak*"))
    assert backup.name == "ledger.db.v5.bak" and backup.stat().st_mode & 0o777 == 0o600
    assert query(backup, "PRAGMA user_version") == [(5,)]
    assert query(backup, "SELECT name FROM sqlite_master WHERE name LIKE 'usage_totals%'") == []
    assert dump(backup) == before


def test_a_failed_v6_upgrade_changes_nothing_and_can_be_retried(tmp_path):
    path = create_v5_database(tmp_path / "ledger.db")
    conn = sqlite3.connect(path)
    # Not a whole number of nano-pounds: an INTEGER column keeps it as a float.
    row_id = conn.execute(
        "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
        " cost_nano, created_at) VALUES ('odd', 0, 0, 0, 1.5, 1767052800.0)"
    ).lastrowid
    conn.commit()
    conn.close()
    before = dump(path)
    with pytest.raises(ValueError, match=f"usage row {row_id} holds a non-integer amount"):
        migrate(path)
    assert query(path, "PRAGMA user_version") == [(5,)] and dump(path) == before
    conn = sqlite3.connect(path)
    conn.execute("UPDATE usage SET cost_nano = 2 WHERE id = ?", (row_id,))
    conn.commit()
    conn.close()
    assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
    assert_totals_exact(path)


def test_an_old_sqlite_is_refused_and_the_ledger_is_unchanged(tmp_path, monkeypatch):
    path = create_v5_database(tmp_path / "ledger.db")
    before = dump(path)
    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "sqlite_version_info", (3, 29, 0))
        with pytest.raises(ValueError, match="needs SQLite 3.30 or later"):
            migrate(path)
    assert query(path, "PRAGMA user_version") == [(5,)] and dump(path) == before
    monkeypatch.setattr(sqlite3, "sqlite_version_info", (3, 30, 0))
    assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
    # The refused attempt had made its copy: the retry's has a new name.
    assert len(sorted(tmp_path.glob("ledger.db.v5.bak*"))) == 2


TAMPERING = {
    "table dropped": [
        *(f"DROP TRIGGER {name}" for name in storage._USAGE_TRIGGERS),
        "DROP TABLE usage_totals",
    ],
    "table altered": [
        *(f"DROP TRIGGER {name}" for name in storage._USAGE_TRIGGERS),
        "DROP TABLE usage_totals",
        storage._USAGE_TOTALS.replace(" CHECK (typeof(rows) = 'integer')", ""),
        "INSERT INTO usage_totals VALUES ('global', '*', 1, 5, 0, 0, 0, 0, 1)",
        *storage._USAGE_TRIGGERS.values(),
    ],
    "trigger dropped": ["DROP TRIGGER usage_totals_insert"],
    "guard not there yet": ["DROP TRIGGER usage_no_rekey"],
    "trigger altered": [
        "DROP TRIGGER usage_no_replace",
        storage._USAGE_TRIGGERS["usage_no_replace"].replace("cannot be replaced", "may not"),
    ],
}


@pytest.mark.parametrize("how", list(TAMPERING))
def test_a_start_repairs_totals(tmp_path, monkeypatch, caplog, how):
    path = create_v5_database(tmp_path / "ledger.db")
    assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
    conn = sqlite3.connect(path, isolation_level=None)
    for statement in TAMPERING[how]:
        conn.execute(statement)
    # Written while the totals were not kept, or kept by a changed table.
    conn.execute(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at) VALUES ('k:a', 'k', 1, 1, 1, 777, ?)",
        (1767052800.0,),
    )
    assert not storage._is_current(conn)
    conn.close()
    use_database(monkeypatch, path)
    budget_store.get_tracker()
    [record] = [r for r in caplog.records if "usage totals" in r.getMessage()]
    if how == "guard not there yet":  # every version 6 ledger from before #92
        assert record.levelname == "WARNING"
        assert record.getMessage().startswith("the ledger has no usage_no_rekey guard;")
    else:
        assert record.levelname == "ERROR"
        assert "usage totals cannot be trusted" in record.getMessage()
    assert_totals_exact(path)
    conn = sqlite3.connect(path)
    try:
        assert storage._is_current(conn)
        found = dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE tbl_name = 'usage'"
                                  " AND type = 'trigger'").fetchall())
        assert found == storage._USAGE_TRIGGERS
    finally:
        conn.close()


def schema(path):
    """Every index and trigger on usage, by name."""
    return dict(query(path, "SELECT name, sql FROM sqlite_master WHERE tbl_name = 'usage'"
                            " AND type IN ('index', 'trigger')"))


@pytest.mark.parametrize("origin", ["v5", "first v6"])
def test_a_start_drops_the_indexes_nothing_reads(tmp_path, monkeypatch, origin):
    path = create_v5_database(tmp_path / "ledger.db")
    if origin == "first v6":
        assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
        make_first_v6(path)
    assert set(storage._DROPPED_INDEXES) <= set(schema(path))
    before = query(path, "SELECT * FROM usage")
    use_database(monkeypatch, path)
    budget_store.get_tracker()
    found = schema(path)
    assert not set(storage._DROPPED_INDEXES) & set(found)
    assert {"usage_estimated", "usage_no_rekey"} <= set(found)
    assert query(path, "SELECT * FROM usage") == before
    assert_totals_exact(path)
    conn = sqlite3.connect(path)
    assert storage._is_current(conn)
    conn.close()


def test_an_upgraded_ledger_has_the_schema_of_a_new_one(tmp_path):
    upgraded = create_v5_database(tmp_path / "upgraded.db")
    new = tmp_path / "new.db"
    assert migrate(upgraded) == migrate(new) == storage.CURRENT_SCHEMA_VERSION
    assert schema(upgraded) == schema(new)


def test_a_current_v6_ledger_starts_without_the_write_lock(tmp_path, monkeypatch):
    path = create_v5_database(tmp_path / "ledger.db")
    assert migrate(path) == storage.CURRENT_SCHEMA_VERSION
    use_database(monkeypatch, path)
    with write_lock(path):
        tracker = budget_store.get_tracker()  # never asks for the write lock
        assert tracker.check_budget("k:a").session_id == "k:a"
