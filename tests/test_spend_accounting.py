"""Spend accounting that cannot silently under-count (#38). No live model calls."""

import asyncio
import math
import os
import random
import sqlite3
import subprocess
import sys
import time
from fractions import Fraction

import pytest

from core import budget_store, config, storage
from core.config import PROJECT_ROOT
from core.schemas import ModelRates, TokenUsage
from storage_helpers import (
    RATES, USAGE, V1_DUMP, V2_DUMP, create_ledger, create_v1_database, dump, query, reserve,
    use_database,
)

GBP = 10**9  # nano-pounds


@pytest.fixture(autouse=True)
def database(monkeypatch, tmp_path):
    for name in ("SESSION_BUDGET_CAP_GBP", "GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP",
                 "PRESET3_SESSION_CAP_GBP", "LEDGER_RETENTION_DAYS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(storage, "RETENTION_PAUSE_SEC", 0)
    path = tmp_path / "ledger.db"
    use_database(monkeypatch, path)
    return path


@pytest.fixture
def tracker():
    return budget_store.get_tracker()


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "core.storage", *map(str, args)],
        cwd=PROJECT_ROOT, env=os.environ, capture_output=True, text=True, timeout=60,
    )


def connect(path):
    return sqlite3.connect(path, timeout=10, isolation_level=None)


def execute(path, sql, args=()):
    conn = connect(path)
    try:
        conn.execute(sql, args)
    finally:
        conn.close()


# --- AC4: integer money ---


def test_ten_thousand_commits_sum_exactly(tracker, database, monkeypatch):
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("CLIENT_BUDGET_CAP_GBP", "100")
    # One connection and no sync: the arithmetic is under test, not the disk.
    real = tracker._connect

    def unsynced():
        conn = real()
        conn.execute("PRAGMA synchronous=OFF")
        return conn

    monkeypatch.setattr(tracker, "_connect", unsynced)
    usage = TokenUsage(prompt_tokens=137, candidates_tokens=11, thoughts_tokens=3)
    one = config.token_cost_nano(RATES, 137, 14)
    amount = config.token_cost_gbp(RATES, 137, 14)
    for _ in range(10_000):
        tracker.commit(reserve(tracker, "k:s", amount), usage)
    status = tracker.check_budget("k:s")
    exact = 10_000 * one / GBP
    assert status.spent_gbp == status.client_spent_gbp == status.global_spent_gbp == exact
    assert sum([one / GBP] * 10_000) != exact  # floats alone would have drifted


def test_every_money_column_holds_integers(tracker, database):
    tracker.set_session_cap("s", 0.0123456789123)
    tracker.commit(reserve(tracker, "s", 0.001), USAGE)
    reserve(tracker, "s", 0.0000000001)
    for table, column in (("usage", "cost_nano"), ("reservations", "amount_nano"),
                          ("session_caps", "cap_nano")):
        assert query(database, f"SELECT DISTINCT typeof({column}) FROM {table}") == [("integer",)]
    for table in ("usage", "reservations", "session_caps"):
        types = {row[2] for row in query(database, f"PRAGMA table_info({table})")
                 if row[1].endswith(("_nano", "_gbp")) and row[1] != "usd_to_gbp"}
        assert types == {"INTEGER"}
    # Spend and reservations round up, caps down.
    assert query(database, "SELECT amount_nano FROM reservations") == [(1,)]
    assert query(database, "SELECT cap_nano FROM session_caps") == [(12_345_678,)]


@pytest.mark.parametrize("estimate,admitted", [(700, True), (701, False)])
def test_the_cap_boundary_is_exact_to_one_nano_pound(tracker, estimate, admitted):
    tracker.set_session_cap("s", 1000 / GBP)
    tracker.commit(reserve(tracker, "s", 0.0), TokenUsage())
    execute(tracker._path, "UPDATE usage SET cost_nano = 100")
    assert reserve(tracker, "s", 200 / GBP) is not None
    assert (reserve(tracker, "s", estimate / GBP) is not None) is admitted


def test_costs_round_up_exactly():
    random.seed(38)
    for _ in range(2000):
        rates = ModelRates(
            provider="p", model="m", input_cost_per_1m_usd=random.choice([0.3, 0.1, 1e-7, 3.3333]),
            output_cost_per_1m_usd=random.choice([2.5, 0.7, 1234.5678]),
            usd_to_gbp=random.choice([0.8, 0.7912345, 1.0]),
        )
        tokens = random.randrange(10**7), random.randrange(10**6)
        exact = (
            (tokens[0] * Fraction(str(rates.input_cost_per_1m_usd))
             + tokens[1] * Fraction(str(rates.output_cost_per_1m_usd)))
            / 1_000_000 * Fraction(str(rates.usd_to_gbp)) * GBP
        )
        nano = config.token_cost_nano(rates, *tokens)
        assert nano == math.ceil(exact)
        assert budget_store.to_nano(config.token_cost_gbp(rates, *tokens)) == nano
        assert config.amount_nano(config.token_cost_gbp(rates, *tokens), up=True) == nano
    assert config.amount_nano(0.1 + 0.2, up=True) == 300_000_001
    assert config.amount_nano(0.1 + 0.2, up=False) == 300_000_000


def test_a_huge_cost_is_saturated_a_huge_reservation_refused_and_a_huge_cap_clamped(
    tracker, database, monkeypatch, caplog
):
    limit = config.MAX_AMOUNT_NANO
    assert config.token_cost_nano(RATES, 10**30, 0) == limit
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "1e300")
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "1e300")
    monkeypatch.setattr(config, "_clamped", set())
    settings = config.get_settings()  # not a startup failure
    assert settings.session_budget_cap_gbp == settings.global_budget_cap_gbp == limit / GBP
    assert "SESSION_BUDGET_CAP_GBP is above the largest amount" in caplog.text
    assert tracker.set_session_cap("s", 1e12).cap_gbp == limit / GBP
    assert reserve(tracker, "s", limit / GBP * 1.001) is None
    held = reserve(tracker, "s", 1.0)
    result = tracker.commit(held, TokenUsage(prompt_tokens=10**30))
    assert result.cost_gbp == limit / GBP
    assert query(database, "SELECT cost_nano FROM usage") == [(limit,)]


# --- Migration to schema 3 ---


def migrate(path):
    conn = connect(path)
    try:
        return storage.migrate_database(conn)
    finally:
        conn.close()


def rows(path, table, order="rowid"):
    conn = connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY {order}")]
    finally:
        conn.close()


@pytest.mark.parametrize("source", ["v0", "v1", "v2"])
def test_migration_converts_money_by_at_most_one_nano_and_never_down(database, source):
    create_v1_database(database, V2_DUMP if source == "v2" else V1_DUMP)
    if source == "v1":
        execute(database, "PRAGMA user_version = 1")
    before = {t: rows(database, t) for t in ("usage", "reservations", "session_caps")}
    entries = query(database, "SELECT id, entry FROM entries")
    assert migrate(database) == 3
    for table, old, new in (("usage", "cost_gbp", "cost_nano"),
                            ("reservations", "amount_gbp", "amount_nano"),
                            ("session_caps", "cap_gbp", "cap_nano")):
        after = rows(database, table)
        assert len(after) == len(before[table]) > 0
        for was, row in zip(before[table], after):
            error = row[new] - Fraction(was[old]) * GBP
            if table == "session_caps":  # caps round down
                assert -1 <= error <= Fraction(1, 10**6)
            else:  # never down, but for what the float's shortest form already dropped
                assert -Fraction(1, 10**6) <= error <= 1
            assert type(row[new]) is int
            for column in was.keys() - {old, "cleared"}:
                assert row[column] == was[column], column
    assert [r["cleared"] for r in rows(database, "usage")] == [
        r["cleared"] for r in before["usage"]
    ]
    assert query(database, "SELECT id, entry FROM entries") == entries
    assert query(database, "SELECT COUNT(*) FROM usage WHERE estimated OR written_off_at") == [(0,)]
    assert query(database, "SELECT MAX(version) FROM schema_migrations") == [(3,)]


def test_migration_keeps_ids_the_sequence_summaries_and_names_the_backup(database):
    create_v1_database(database, V2_DUMP)
    original = dump(database)
    taken = database.with_name("ledger.db.v2.bak")
    taken.write_text("an older backup")
    migrate(database)
    [backup] = [b for b in database.parent.glob("ledger.db.v2.bak*") if b != taken]
    assert taken.read_text() == "an older backup" and dump(backup) == original
    assert backup.stat().st_mode & 0o777 == 0o600
    assert list(database.parent.glob("ledger.db.v1.bak*")) == []
    assert query(database, "SELECT id, summary, cost_nano FROM usage WHERE summary = 1") == [
        (4, 1, 2), (5, 1, 300_000_001)
    ]
    assert query(database, "SELECT seq FROM sqlite_sequence WHERE name = 'usage'") == [(6,)]
    execute(database, "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens,"
                      " thoughts_tokens, cost_nano) VALUES ('n', 0, 0, 0, 0)")
    assert query(database, "SELECT MAX(id) FROM usage") == [(7,)]  # not 6 again
    assert query(database, "SELECT session_id, cap_nano FROM session_caps ORDER BY 1") == [
        ("k:a", 1), ("v2-sess", 30_000_000)
    ]


def test_a_half_pruned_ledger_with_several_summaries_per_group_stays_exact(database):
    create_v1_database(database, V2_DUMP)
    execute(database, "INSERT INTO usage (session_id, client_id, prompt_tokens,"
                      " candidates_tokens, thoughts_tokens, cost_gbp, created_at, summary)"
                      " SELECT 'k:a', 'k', 1, 1, 1, 0.1, 0.0, 1 FROM usage")
    migrate(database)
    grouped = ("SELECT session_id, client_id, cleared, SUM(cost_nano), SUM(prompt_tokens)"
               " FROM usage GROUP BY 1, 2, 3 ORDER BY 1, 2, 3")
    before = query(database, grouped)
    conn = connect(database)
    storage.apply_retention(conn, 1)
    conn.close()
    assert query(database, grouped) == before
    assert query(database, "SELECT COUNT(*) FROM usage WHERE session_id = 'k:a'") == [(1,)]


def test_reservations_expired_at_upgrade_count_globally_only_and_a_closed_cap_is_reported(
    database, monkeypatch, caplog
):
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "0.1")
    create_v1_database(database, V2_DUMP)
    migrate(database)
    assert query(database, "SELECT id, cleared FROM reservations ORDER BY id") == [
        ("res-expired", 1), ("res-live", 0), ("res-null-rates", 0)
    ]
    assert "1 reservations had expired before the upgrade; their 0.001500001 GBP" in caplog.text
    assert "the global cap is closed after the upgrade" in caplog.text


def test_a_failed_upgrade_from_v2_changes_nothing(database, monkeypatch):
    create_v1_database(database, V2_DUMP)
    before = dump(database)
    with monkeypatch.context() as broken:
        broken.setattr(storage, "_V3_INDEXES",
                       (*storage._V3_INDEXES, "CREATE INDEX x ON no_table (y)"))
        with pytest.raises(sqlite3.OperationalError):
            migrate(database)
    assert dump(database) == before and query(database, "PRAGMA user_version") == [(2,)]
    assert migrate(database) == 3


def test_a_v2_backup_restores_and_upgrades(database, tmp_path):
    backup = create_v1_database(tmp_path / "old.bak", V2_DUMP)
    storage.restore_database(backup, database)
    assert budget_store.get_tracker().check_budget("v2-sess").global_spent_gbp > 0.6
    assert query(database, "PRAGMA user_version") == [(3,)]


@pytest.mark.parametrize("how", ["tracker", "migrate", "prune"])
def test_an_upgrade_is_refused_while_a_process_has_the_ledger_open(database, monkeypatch, how):
    create_v1_database(database, V2_DUMP)
    before = dump(database)
    held = storage.acquire_ledger_lock(database)  # as a running v2 server holds it
    try:
        if how == "tracker":
            monkeypatch.setattr(storage, "UPGRADE_REFUSE_SEC", 0.2)
            with pytest.raises(storage.LedgerInUse, match="Stop every AgentGuard process"):
                budget_store.get_tracker()
        else:
            started = time.monotonic()
            result = cli(how, "--db", database, *(["--days", "5"] if how == "prune" else []))
            assert result.returncode == 1 and "Stop every AgentGuard process" in result.stderr
            assert time.monotonic() - started >= storage.UPGRADE_REFUSE_SEC
        assert dump(database) == before and query(database, "PRAGMA user_version") == [(2,)]
    finally:
        os.close(held)
    assert cli("migrate", "--db", database).returncode == 0
    assert query(database, "PRAGMA user_version") == [(3,)]


def test_a_start_waits_for_another_ones_upgrade_longer_than_the_refusal_time(
    database, monkeypatch
):
    create_v1_database(database, V2_DUMP)
    monkeypatch.setattr(storage, "UPGRADE_REFUSE_SEC", 0.05)
    upgrading = storage.acquire_ledger_lock(database, exclusive=True)
    release = __import__("threading").Timer(0.5, os.close, (upgrading,))
    release.start()
    try:
        assert budget_store.get_tracker().check_budget("v2-sess").prompt_tokens == 500
    finally:
        release.join()


def test_a_start_gives_up_on_an_upgrade_that_never_ends(database, monkeypatch):
    create_v1_database(database, V2_DUMP)
    monkeypatch.setattr(storage, "UPGRADE_WAIT_SEC", 0.2)
    upgrading = storage.acquire_ledger_lock(database, exclusive=True)
    try:
        with pytest.raises(storage.LedgerInUse, match="Gave up waiting"):
            budget_store.get_tracker()
    finally:
        os.close(upgrading)


def test_a_starter_rechecks_the_version_before_refusing(database, monkeypatch):
    """Another process finishes the upgrade and keeps its shared lock, between this
    one's refused exclusive lock and its refusal.
    """
    create_v1_database(database, V2_DUMP)
    monkeypatch.setattr(storage, "UPGRADE_REFUSE_SEC", 0)
    real, held = storage._try_lock, []

    def other_finishes_first(path, *, exclusive):
        if exclusive and not held:
            storage.prepare_database(path)
            held.append(storage.acquire_ledger_lock(path))
            return None
        return real(path, exclusive=exclusive)

    monkeypatch.setattr(storage, "_try_lock", other_finishes_first)
    try:
        assert budget_store.get_tracker().check_budget("v2-sess").prompt_tokens == 500
    finally:
        os.close(held[0])


def test_processes_started_together_upgrade_once(database):
    create_v1_database(database, V2_DUMP)
    conn = connect(database)
    conn.execute("BEGIN")
    conn.executemany(
        "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
        " cost_gbp) VALUES ('bulk', 1, 1, 0, 0.0000001)", [()] * 20_000
    )
    conn.execute("COMMIT")
    conn.close()
    code = (
        "import sys\n"
        "from core import budget_store\n"
        "tracker = budget_store.get_tracker()\n"
        "print(tracker.check_budget('bulk').prompt_tokens, flush=True)\n"
        "sys.stdin.read()"  # stays running, holding the shared lock
    )
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", code], cwd=PROJECT_ROOT, env=os.environ,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(6)
    ]
    try:
        assert [p.stdout.readline().strip() for p in processes] == ["20000"] * 6
    finally:
        errors = [p.communicate(timeout=60)[1] for p in processes]
    assert [p.returncode for p in processes] == [0] * 6, errors
    assert len(list(database.parent.glob("ledger.db.v2.bak*"))) == 1
    assert query(database, "PRAGMA user_version") == [(3,)]
