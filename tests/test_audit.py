"""Audit trail (#42): append-only entries, schema 4, and what each decision records."""

import sqlite3
import time

import pytest

from core import storage


def make_v4(path):
    storage.prepare_database(path)
    return path


def make_v3(path):
    """A v3 ledger: the current one with the v4 additions taken away."""
    make_v4(path)
    conn = sqlite3.connect(path, isolation_level=None)
    for name in storage._TRIGGERS:
        conn.execute(f"DROP TRIGGER {name}")
    conn.execute("DROP INDEX entries_request_id")
    conn.execute("DROP TABLE retention_window")
    for column, _ in storage._V4_ENTRY_COLUMNS:
        conn.execute(f"ALTER TABLE entries DROP COLUMN {column}")
    conn.execute("DELETE FROM schema_migrations WHERE version = 4")
    conn.execute("PRAGMA user_version = 3")
    conn.close()
    return path


def put(conn, created_at=None, entry="{}"):
    conn.execute(
        "INSERT INTO entries (entry, created_at) VALUES (?, ?)",
        (entry, time.time() if created_at is None else created_at),
    )


@pytest.fixture
def db(tmp_path):
    return make_v4(tmp_path / "ledger.db")


def connect(path):
    return sqlite3.connect(path, isolation_level=None)


# --- AC4: entries cannot be changed or removed ---

REFUSED = [
    "UPDATE entries SET entry = 'x'",
    "UPDATE entries SET reason = 'x' WHERE id = 1",
    "UPDATE OR REPLACE entries SET id = 2 WHERE id = 1",
    "DELETE FROM entries",
    "DELETE FROM entries WHERE id = 1",
    "DELETE FROM entries WHERE created_at < 1e12",
    "INSERT OR REPLACE INTO entries (id, entry, created_at) VALUES (1, 'x', 5)",
    "INSERT INTO entries (id, entry, created_at) VALUES (1, 'x', 5)"
    " ON CONFLICT (id) DO UPDATE SET entry = 'x'",
]


@pytest.mark.parametrize("statement", REFUSED)
def test_every_change_or_removal_is_refused(db, statement):
    conn = connect(db)
    put(conn, time.time() - 10)
    put(conn, 0.0)
    before = conn.execute("SELECT * FROM entries ORDER BY id").fetchall()
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute(statement)
    assert conn.execute("SELECT * FROM entries ORDER BY id").fetchall() == before


@pytest.mark.parametrize("trigger", sorted(storage._TRIGGERS))
def test_each_trigger_is_needed(db, trigger):
    conn = connect(db)
    put(conn)
    conn.execute(f"DROP TRIGGER {trigger}")
    still = 0
    for statement in REFUSED:
        try:
            conn.execute(statement)
        except sqlite3.DatabaseError:
            still += 1
    assert still < len(REFUSED)


def test_a_window_is_never_left_open(db):
    conn = connect(db)
    put(conn, time.time() - 86400 * 10)
    put(conn, time.time())
    stats = storage.apply_retention(conn, 1)
    assert stats.entries_pruned == 1
    assert conn.execute("SELECT COUNT(*) FROM entries").fetchone() == (1,)
    assert conn.execute("SELECT COUNT(*) FROM retention_window").fetchone() == (0,)
    other = connect(db)
    with pytest.raises(sqlite3.DatabaseError):
        other.execute("DELETE FROM entries")


def test_retention_opens_and_closes_the_window_in_one_transaction(db):
    conn = connect(db)
    put(conn, time.time() - 86400 * 10)
    log = []
    conn.set_trace_callback(log.append)
    storage.apply_retention(conn, 1)
    statements = [s for s in log if s.split()[0] in ("BEGIN", "COMMIT", "ROLLBACK", "INSERT", "DELETE")]
    kinds = [" ".join(s.split()[:3]) for s in statements]
    opened = kinds.index("INSERT INTO retention_window")
    closed = kinds.index("DELETE FROM retention_window")
    begin = max(i for i, k in enumerate(kinds[:opened]) if k.startswith("BEGIN"))
    commit = min(i for i, k in enumerate(kinds[closed:], closed) if k.startswith("COMMIT"))
    assert begin < opened < closed < commit
    assert not [k for k in kinds[begin:commit] if k.startswith(("COMMIT", "BEGIN")) and k != kinds[begin]]


def test_a_window_inside_a_killed_batch_does_not_persist(db):
    conn = connect(db)
    put(conn, time.time() - 86400 * 10)
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT INTO retention_window (id, cutoff) VALUES (1, 1e12)")
    conn.execute("ROLLBACK")
    with pytest.raises(sqlite3.DatabaseError):
        connect(db).execute("DELETE FROM entries")


def test_entries_with_no_time_stay_through_retention(db):
    conn = connect(db)
    put(conn, 0.0)
    storage.apply_retention(conn, 1)
    assert conn.execute("SELECT COUNT(*) FROM entries").fetchone() == (1,)


# --- migration ---


def test_v3_upgrades_to_v4_with_data_unchanged(tmp_path):
    path = make_v3(tmp_path / "ledger.db")
    conn = connect(path)
    put(conn, 5.0, '{"a": 1}')
    conn.close()
    storage.prepare_database(path)
    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone() == (4,)
    row = conn.execute(
        "SELECT entry, created_at, request_id, stage, input_truncated FROM entries"
    ).fetchone()
    assert row == ('{"a": 1}', 5.0, None, None, 0)
    assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone() == (4,)
    assert (tmp_path / "ledger.db.v3.bak").exists()
    assert not storage._triggers_to_create(conn)


def test_a_crashed_upgrade_changes_nothing_and_can_be_retried(tmp_path, monkeypatch):
    path = make_v3(tmp_path / "ledger.db")
    real = storage._add_v4

    def crash(conn, *, upgrading):
        real(conn, upgrading=upgrading)
        raise RuntimeError("killed")

    monkeypatch.setattr(storage, "_add_v4", crash)
    with pytest.raises(RuntimeError):
        storage.prepare_database(path)
    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone() == (3,)
    assert "request_id" not in storage._columns(conn, "entries")
    conn.close()
    monkeypatch.setattr(storage, "_add_v4", real)
    storage.prepare_database(path)
    storage.prepare_database(path)  # idempotent
    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone() == (4,)
    assert sorted(
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
    ) == sorted(storage._TRIGGERS)


def test_a_missing_trigger_is_created_again_with_an_error_log(db, caplog):
    conn = connect(db)
    put(conn)
    conn.execute("DROP TRIGGER entries_no_update")
    conn.close()
    with caplog.at_level("ERROR"):
        storage.prepare_database(db)
    assert "entries_no_update" in caplog.text
    with pytest.raises(sqlite3.DatabaseError):
        connect(db).execute("UPDATE entries SET entry = 'x'")


def test_an_altered_trigger_refuses_the_start(db):
    conn = connect(db)
    conn.execute("DROP TRIGGER entries_no_delete")
    conn.execute(
        "CREATE TRIGGER entries_no_delete BEFORE DELETE ON entries BEGIN SELECT 1; END"
    )
    conn.close()
    with pytest.raises(ValueError, match="altered"):
        storage.prepare_database(db)


def test_a_v4_backup_restores(db, tmp_path):
    backup = storage.backup_database(db, tmp_path / "b.db")
    target = tmp_path / "t.db"
    storage.restore_database(backup, target)
    storage.prepare_database(target)
    conn = connect(target)
    assert conn.execute("PRAGMA user_version").fetchone() == (4,)
