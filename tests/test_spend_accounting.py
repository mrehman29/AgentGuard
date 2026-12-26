"""Spend accounting that cannot silently under-count (#38). No live model calls."""

import asyncio
import importlib.util
import json
import logging
import math
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import unicodedata
from fractions import Fraction
from types import SimpleNamespace

import anyio
import httpx2
import pytest
from google.genai import types
from starlette.testclient import TestClient

from app import agent_loop
from app.main import app
from core import budget_store, config, guard_core, metering, storage
from core.config import PROJECT_ROOT
from core.providers import ModelError, ToolSpec, gemini, get_provider, openai
from core.schemas import CommitCancelled, Decision, ModelRates, OwaspVerdict, TokenUsage
from storage_helpers import (
    RATES, USAGE, V1_DUMP, V2_DUMP, Gate, between_batches, create_v1_database, drift, dump,
    query, reserve, use_database, write_lock,
)
from test_providers import (  # noqa: F401 (fixtures)
    KEY, VERDICT, FakeGemini, FakeOpenAI, agent_entries, contract, run_agent, run_guarded,
    sandbox, server, set_role,
)

GBP = 10**9  # nano-pounds


@pytest.fixture(autouse=True)
def database(monkeypatch, tmp_path):
    for name in ("SESSION_BUDGET_CAP_GBP", "GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP",
                 "PRESET3_SESSION_CAP_GBP", "LEDGER_RETENTION_DAYS"):
        monkeypatch.delenv(name, raising=False)
    for name in list(os.environ):
        if name.lower().endswith("_proxy") or name.startswith(("GOOGLE_", "GEMINI_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.setattr(gemini, "_clients", {})
    monkeypatch.setattr(openai, "_clients", {})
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
    # Exercise real reservation/commit calls for a sample, then insert the rest directly
    # so the 10,000-row exact-sum check runs quickly while still verifying the triggers.
    api_commits = 20
    for _ in range(api_commits):
        tracker.commit(reserve(tracker, "k:s", amount), usage)
    now = time.time()
    conn = sqlite3.connect(database)
    try:
        conn.execute("PRAGMA synchronous=OFF")
        conn.executemany(
            "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens, "
            "thoughts_tokens, cost_nano, created_at, cleared, summary, estimated) "
            "VALUES ('k:s', 'k', 137, 11, 3, ?, ?, 0, 0, 0)",
            [(one, now)] * (10_000 - api_commits),
        )
        conn.commit()
    finally:
        conn.close()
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
    assert migrate(database) == storage.CURRENT_SCHEMA_VERSION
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
    assert query(database, "SELECT MAX(version) FROM schema_migrations") == [(storage.CURRENT_SCHEMA_VERSION,)]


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
    assert migrate(database) == storage.CURRENT_SCHEMA_VERSION


def test_a_v2_backup_restores_and_upgrades(database, tmp_path):
    backup = create_v1_database(tmp_path / "old.bak", V2_DUMP)
    storage.restore_database(backup, database)
    budget_store.get_tracker()
    # All of it kept; spend of a past day counts in no current period (#39).
    assert query(database, "SELECT SUM(cost_nano) FROM usage")[0][0] > 0.6 * GBP
    assert query(database, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]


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
    assert query(database, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]


def test_a_start_waits_for_another_ones_upgrade_longer_than_the_refusal_time(
    database, monkeypatch
):
    create_v1_database(database, V2_DUMP)
    monkeypatch.setattr(storage, "UPGRADE_REFUSE_SEC", 0.05)
    upgrading = storage.acquire_ledger_lock(database, exclusive=True)
    release = threading.Timer(0.5, os.close, (upgrading,))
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
    assert query(database, "PRAGMA user_version") == [(storage.CURRENT_SCHEMA_VERSION,)]


# --- AC1: settlement ---

LOCKED = sqlite3.OperationalError("database is locked")
BIG = TokenUsage(prompt_tokens=100_000, candidates_tokens=500)  # far above £0.001


def held_rows(path):
    return query(path, "SELECT amount_nano, measured_nano FROM reservations")


def run_settle(tracker, call, amount=0.001, session="s"):
    held = reserve(tracker, session, amount)
    return metering.settle(
        tracker, session, held, call, lambda reply: reply, reserved_gbp=amount, rates=RATES
    )


async def answer(usage=USAGE):
    return usage


def failing(error):
    async def call():
        raise error

    return call


def breaks(monkeypatch, tracker, *names):
    def broken(*_):
        raise LOCKED

    for name in names:
        monkeypatch.setattr(tracker, name, broken)


async def test_settle_commits_a_reply_with_usage(tracker):
    settled = await run_settle(tracker, answer)
    assert settled.error is None and not settled.charge.estimated
    assert settled.charge.cost_gbp == config.token_cost_gbp(RATES, 400, 80)
    assert tracker.check_budget("s").spent_gbp == settled.charge.cost_gbp


@pytest.mark.parametrize(
    "error", [TimeoutError(), RuntimeError("x"), ModelError("ReadError"), KeyError("usage")]
)
async def test_settle_charges_the_reservation_when_the_outcome_is_unknown(
    tracker, database, error
):
    settled = await run_settle(tracker, failing(error))
    assert settled.error is error and settled.charge.estimated
    status = tracker.check_budget("s")
    assert status.spent_gbp == status.estimated_gbp == settled.charge.cost_gbp == 0.001
    assert query(database, "SELECT cost_nano, estimated, prompt_tokens + candidates_tokens"
                           " + thoughts_tokens FROM usage") == [(1_000_000, 1, 0)]
    assert held_rows(database) == []


async def test_settle_charges_a_reply_whose_usage_cannot_be_read(tracker):
    held = reserve(tracker, "s", 0.001)
    settled = await metering.settle(
        tracker, "s", held, answer, lambda reply: reply.nothing, reserved_gbp=0.001, rates=RATES
    )
    assert isinstance(settled.error, AttributeError) and settled.charge.cost_gbp == 0.001


async def test_settle_releases_only_what_cannot_be_billed(tracker, database, caplog):
    caplog.set_level(logging.INFO)
    error = ModelError("HTTPStatus", 401, billable=False)
    settled = await run_settle(tracker, failing(error))
    assert (settled.error, settled.charge) == (error, None)
    assert tracker.check_budget("s").spent_gbp == 0 and held_rows(database) == []
    assert "nothing to bill" in caplog.text and "code=401" in caplog.text


# The cancellation and failed-write table of plan 2.1.


async def cancelled_settle(monkeypatch, tracker, how, call, gate_name, error=None, calling=True):
    """Runs settle and cancels it twice if calling, during the call and then during
    the write held by gate_name; otherwise once, during that write.
    Returns the CommitCancelled and its first cancellation's arguments.
    """
    gate = Gate(monkeypatch, tracker, gate_name, error=error)
    started = asyncio.Event()

    async def entered():
        started.set()
        if calling:
            await asyncio.sleep(30)
        return await call()

    caught = []
    scope = anyio.CancelScope()

    async def body():
        with scope:
            try:
                await run_settle(tracker, entered)
            except BaseException as exc:
                caught.append(exc)
                raise
        return "after the scope"

    async with asyncio.timeout(10):
        task = asyncio.create_task(body())
        await started.wait()
        if calling:
            scope.cancel() if how == "anyio" else task.cancel("first")
            await gate.wait_entered()
            if how == "task":
                task.cancel("second")
        else:
            await gate.wait_entered()
            scope.cancel() if how == "anyio" else task.cancel("first")
        await asyncio.sleep(0.02)
        gate.open.set()
        await asyncio.wait([task])
    [exc] = caught
    assert type(exc) is CommitCancelled, exc
    if how == "task":
        assert task.cancelled() and exc.args == ("first",)
    else:  # the scope recognised its own cancellation
        assert task.result() == "after the scope" and scope.cancelled_caught
    return exc


def assert_failed_result(result, amount=0.001):
    assert (result.cost_gbp, result.estimated) == (amount, True)
    assert result.budget.is_exceeded and result.budget.remaining_gbp == 0


async def test_row_2_no_cancel_and_a_failed_write(tracker, database, monkeypatch):
    breaks(monkeypatch, tracker, "charge_estimated")
    with pytest.raises(metering.SettlementFailed) as caught:
        await run_settle(tracker, failing(RuntimeError("x")))
    assert_failed_result(caught.value.result)
    assert held_rows(database) == [(1_000_000, None)]  # never released


@pytest.mark.parametrize("how", ["task", "anyio"])
@pytest.mark.parametrize("error", [None, LOCKED], ids=["written", "failed"])
async def test_rows_3_and_4_a_cancel_during_the_call(tracker, database, monkeypatch, how, error):
    exc = await cancelled_settle(monkeypatch, tracker, how, answer, "charge_estimated", error)
    if error is None:
        assert (exc.result.cost_gbp, exc.result.estimated) == (0.001, True)
        assert not held_rows(database) and tracker.check_budget("s").estimated_gbp == 0.001
    else:
        assert_failed_result(exc.result)
        assert held_rows(database) == [(1_000_000, None)]


@pytest.mark.parametrize("how", ["task", "anyio"])
async def test_row_5_a_cancel_during_a_commit_that_succeeds(tracker, monkeypatch, how):
    exc = await cancelled_settle(
        monkeypatch, tracker, how, answer, "commit", calling=False
    )
    assert not exc.result.estimated
    assert tracker.check_budget("s").spent_gbp == exc.result.cost_gbp > 0


@pytest.mark.parametrize("how", ["task", "anyio"])
async def test_row_5_a_cancel_during_an_estimate_for_an_error(tracker, monkeypatch, how):
    exc = await cancelled_settle(
        monkeypatch, tracker, how, failing(RuntimeError("x")), "charge_estimated", calling=False
    )
    assert exc.result.cost_gbp == 0.001 == tracker.check_budget("s").estimated_gbp


@pytest.mark.parametrize("how", ["task", "anyio"])
async def test_row_6_a_cancel_during_a_failing_estimate(tracker, database, monkeypatch, how):
    exc = await cancelled_settle(
        monkeypatch, tracker, how, failing(RuntimeError("x")), "charge_estimated", LOCKED,
        calling=False,
    )
    assert_failed_result(exc.result)
    assert held_rows(database) == [(1_000_000, None)]


@pytest.mark.parametrize("how", ["task", "anyio"])
async def test_row_6_a_cancel_during_a_failing_commit(tracker, database, monkeypatch, how):
    async def big():
        return BIG

    exc = await cancelled_settle(
        monkeypatch, tracker, how, big, "commit", LOCKED, calling=False
    )
    cost = config.token_cost_gbp(RATES, 100_000, 500)
    assert_failed_result(exc.result, cost)
    # The fallback write still ran.
    nano = budget_store.to_nano(cost)
    assert held_rows(database) == [(nano, nano)]


@pytest.mark.parametrize("how", ["task", "anyio"])
@pytest.mark.parametrize("error", [None, LOCKED], ids=["succeeds", "fails"])
async def test_a_cancel_during_the_fallback_write(tracker, database, monkeypatch, how, error):
    """The rows of 2.1 with a fallback write, and note D5."""
    breaks(monkeypatch, tracker, "commit")

    async def big():
        return BIG

    exc = await cancelled_settle(
        monkeypatch, tracker, how, big, "record_unsettled", error, calling=False
    )
    cost = config.token_cost_gbp(RATES, 100_000, 500)
    assert_failed_result(exc.result, cost)
    nano = budget_store.to_nano(cost)
    assert held_rows(database) == [(nano, nano) if error is None else (1_000_000, None)]


async def test_a_failed_commit_keeps_the_known_cost_in_the_reservation(
    tracker, database, monkeypatch, caplog
):
    breaks(monkeypatch, tracker, "commit")

    async def big():
        return BIG

    with pytest.raises(metering.SettlementFailed) as caught:
        await run_settle(tracker, big)
    cost = config.token_cost_gbp(RATES, 100_000, 500)
    nano = budget_store.to_nano(cost)
    assert_failed_result(caught.value.result, cost)
    assert caught.value.result.overshoot_gbp == (nano - 1_000_000) / GBP
    assert held_rows(database) == [(nano, nano)]
    assert tracker.check_budget("s").reserved_gbp == cost
    errors = " ".join(r.getMessage() for r in caplog.records if r.levelno == logging.ERROR)
    assert f"reserved 0.001000000 GBP, reported {cost:.9f} GBP, now counted {cost:.9f}" in errors


async def test_when_the_fallback_fails_too_the_original_amount_counts(
    tracker, database, monkeypatch, caplog
):
    breaks(monkeypatch, tracker, "commit", "record_unsettled")

    async def big():
        return BIG

    with pytest.raises(metering.SettlementFailed):
        await run_settle(tracker, big)
    assert held_rows(database) == [(1_000_000, None)]
    assert "the fallback write failed too" in caplog.text


def test_the_fallback_does_nothing_once_the_commit_happened(tracker, database):
    held = reserve(tracker, "s", 0.001)
    tracker.commit(held, USAGE)
    before = dump(database)
    tracker.record_unsettled(held, BIG)
    assert dump(database) == before


def test_the_database_retry_covers_an_estimated_charge(tracker, monkeypatch):
    real, attempts = tracker._charge_estimated, []

    def flaky(*args):
        attempts.append(args)
        if len(attempts) == 1:
            raise LOCKED
        return real(*args)

    monkeypatch.setattr(tracker, "_charge_estimated", flaky)
    assert tracker.charge_estimated(reserve(tracker, "s", 0.001)).cost_gbp == 0.001


# --- expired reservations ---


def expire(path, where="1"):
    execute(path, f"UPDATE reservations SET expires_at = 1 WHERE {where}")


def test_a_killed_processs_reservation_counts_after_it_expires(tracker):
    code = (
        "import sys, time\n"
        "from core import budget_store\n"
        "from core.schemas import ModelRates\n"
        "rates = ModelRates(provider='p', model='m', input_cost_per_1m_usd=1,\n"
        "                   output_cost_per_1m_usd=1, usd_to_gbp=1)\n"
        "budget_store.get_tracker().reserve('k:s', 0.001, rates=rates, ttl_sec=0.3)\n"
        "print('held', flush=True)\n"
        "time.sleep(60)\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, env=os.environ,
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline().strip() == "held"
    finally:
        process.kill()
        process.communicate(timeout=30)
    time.sleep(0.4)
    status = tracker.check_budget("k:s")
    assert status.reserved_gbp == 0
    assert status.spent_gbp == status.estimated_gbp == status.client_spent_gbp == 0.001
    assert status.global_spent_gbp == 0.001


def test_a_late_commit_replaces_an_expired_reservation(tracker, database):
    held = reserve(tracker, "k:s", 0.001)
    expire(database)
    assert tracker.check_budget("k:s").spent_gbp == 0.001
    result = tracker.commit(held, USAGE)
    assert result.budget.spent_gbp == result.budget.global_spent_gbp == result.cost_gbp
    assert result.budget.estimated_gbp == 0


@pytest.mark.parametrize("reset", ["session", "client"])
@pytest.mark.parametrize("late", ["commit", "charge_estimated", None])
def test_spend_cleared_by_a_reset_does_not_come_back(tracker, database, reset, late):
    expired, live = reserve(tracker, "k:s", 0.001), reserve(tracker, "k:s", 0.002)
    expire(database, f"id = '{expired}'")
    tracker.reset("k:s") if reset == "session" else tracker.reset_client("k")
    status = tracker.check_budget("k:s")
    assert (status.spent_gbp, status.client_spent_gbp, status.reserved_gbp) == (0, 0, 0.002)
    assert status.global_spent_gbp == 0.001
    cost = 0.001
    if late == "commit":
        cost = tracker.commit(expired, USAGE).cost_gbp
    elif late:
        tracker.charge_estimated(expired)
    status = tracker.check_budget("k:s")
    assert (status.spent_gbp, status.client_spent_gbp) == (0, 0)
    assert status.global_spent_gbp == cost
    # The live reservation was kept, and counts in the session when it settles.
    assert tracker.commit(live, USAGE).budget.spent_gbp > 0


def test_a_reservation_that_expires_now_is_spend(tracker, database, monkeypatch):
    reserve(tracker, "s", 0.001)
    now = time.time() + 5
    execute(database, "UPDATE reservations SET expires_at = ?", (now,))
    monkeypatch.setattr(budget_store.time, "time", lambda: now)
    status = tracker.check_budget("s")
    assert (status.spent_gbp, status.reserved_gbp) == (0.001, 0)


@pytest.mark.parametrize("step", [6, -6], ids=["advancing", "stepped back"])
def test_one_clock_reading_decides_whether_a_reservation_is_live(
    tracker, database, monkeypatch, step
):
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.001")
    reserve(tracker, "k:s", 0.001)
    now = time.time() + 100
    execute(database, "UPDATE reservations SET expires_at = ?", (now,))
    # The expiry falls between a different pair of clock readings each time.
    for crossing in range(12):
        ticks = iter(range(1000))
        start = now - step * (crossing + 0.5)
        monkeypatch.setattr(
            budget_store.time, "time", lambda: start + step * next(ticks)  # noqa: B023
        )
        status = tracker.check_budget("k:s")
        # Live or spend: never both, never neither.
        assert status.spent_gbp + status.reserved_gbp == 0.001
        assert status.client_spent_gbp + status.client_reserved_gbp == 0.001
        assert status.global_spent_gbp in (0, 0.001)
        ticks = iter(range(1000))
        assert reserve(tracker, "k:s", 0.000001) is None


# --- billable or not ---

UNBILLED_STATUSES = [400, 401, 403, 404, 405, 413, 415, 422, 429]
BILLED_STATUSES = [201, 302, 307, 402, 406, 408, 409, 418, 500, 502, 503, 529]


async def classify():
    model = config.get_settings().classifier
    return await get_provider(model).classify("rules", "data", OwaspVerdict)


async def agent_turn(tools=()):
    model = config.get_settings().agent
    return await get_provider(model).agent_turn("rules", "do it", list(tools))


@pytest.mark.parametrize("operation", [classify, agent_turn])
@pytest.mark.parametrize("status", UNBILLED_STATUSES + BILLED_STATUSES)
async def test_which_statuses_are_billable(contract, server, operation, status):
    server.status, server.body = status, {"error": {"code": 401, "message": "no"}}
    with pytest.raises(ModelError) as caught:
        await operation()
    assert caught.value.billable is (status not in UNBILLED_STATUSES)


@pytest.mark.parametrize(
    "error,billable",
    [
        (httpx2.ConnectError, False), (httpx2.ProxyError, False),
        (httpx2.UnsupportedProtocol, False), (httpx2.ReadError, True),
        (httpx2.WriteError, True), (httpx2.RemoteProtocolError, True), (OSError, True),
    ],
)
async def test_which_transport_errors_are_billable(contract, monkeypatch, error, billable):
    async def raising(*_, **__):
        raise error("detail")

    client = SimpleNamespace(
        post=raising, aio=SimpleNamespace(models=SimpleNamespace(generate_content=raising))
    )
    monkeypatch.setattr(contract.module, "_client", lambda *_: client)
    with pytest.raises(ModelError) as caught:
        await classify()
    assert (caught.value.kind, caught.value.billable) == (error.__name__, billable)


async def test_a_failure_before_sending_is_not_billable(contract, server, monkeypatch):
    unsendable = ToolSpec("t", "d", {"type": "object", "oneOf": [object()]})
    with pytest.raises(ModelError) as caught:
        await agent_turn([unsendable])
    assert not caught.value.billable

    def no_client(*_):
        raise ValueError("no client")

    monkeypatch.setattr(contract.module, "_client", no_client)
    with pytest.raises(ModelError) as caught:
        await classify()
    assert not caught.value.billable and server.requests == []


@pytest.mark.parametrize("role", ["classifier", "agent"])
@pytest.mark.parametrize("status", [401, 429])
async def test_an_unbilled_call_leaves_no_spend(
    contract, server, sandbox, monkeypatch, role, status
):
    server.status, server.body = status, {}
    if role == "classifier":
        guard = (await run_guarded()).guard
        assert (guard.cost_gbp, guard.cost_estimated) == (0, False)
    else:
        assert (await run_agent(monkeypatch))[-1].type == "run_error"
        assert agent_entries() == [("ERROR", 0)]
    status = budget_store.get_tracker().check_budget("demo")
    assert (status.spent_gbp, status.reserved_gbp) == (0, 0) and sandbox == []


async def test_a_cancel_before_the_provider_releases(contract, server, monkeypatch):
    tracker = budget_store.get_tracker()
    gate = Gate(monkeypatch, tracker, "check_budget")
    gate.open.set()
    held = []

    async def cancel_while_reading(session_id):
        held.append(tracker.check_budget(session_id).reserved_gbp)
        raise asyncio.CancelledError

    def on_event(*_):
        raise AssertionError("not reached")

    real = tracker.acheck_budget
    reads = []

    async def second_read_is_cancelled(session_id):
        reads.append(session_id)
        return await (cancel_while_reading if len(reads) == 2 else real)(session_id)

    monkeypatch.setattr(tracker, "acheck_budget", second_read_is_cancelled)
    with pytest.raises(asyncio.CancelledError):
        await guard_core.evaluate_action("execute_python", {"code": "1"}, "demo",
                                         on_event=on_event)
    assert held[0] > 0 and server.requests == []
    status = tracker.check_budget("demo")
    assert (status.spent_gbp, status.reserved_gbp) == (0, 0)


@pytest.mark.parametrize("case", ["500", "302", "no usage", "bad body", "invalid usage"])
@pytest.mark.parametrize("role", ["classifier", "agent"])
async def test_an_unknown_outcome_is_charged_exactly_the_reservation(
    contract, server, sandbox, monkeypatch, role, case
):
    tracker = budget_store.get_tracker()
    amounts = []
    real = tracker._charge_estimated

    def spy(reservation_id):
        amounts.append(tracker.check_budget("demo").reserved_gbp)
        return real(reservation_id)

    monkeypatch.setattr(tracker, "_charge_estimated", spy)
    reply = {"text": VERDICT} if role == "classifier" else {"text": "hello"}
    server.body = contract.reply(**reply, usage=case != "no usage")
    if case in ("500", "302"):
        server.status = int(case)
    elif case == "bad body":
        server.body = b"{"
    elif case == "invalid usage":
        contract.corrupt_usage(server.body)
    if role == "classifier":
        guard = (await run_guarded()).guard
        assert guard.cost_estimated and guard.cost_gbp == amounts[0]
    else:
        assert (await run_agent(monkeypatch))[-1].type == "run_error"
    [amount] = amounts
    status = tracker.check_budget("demo")
    assert status.spent_gbp == status.estimated_gbp == amount > 0 and status.reserved_gbp == 0
    [entry] = tracker.recent_entries()[-1:]
    assert (entry.cost_gbp, entry.estimated) == (amount, True) and sandbox == []


# --- usage that could read low (2.2) ---


@pytest.mark.parametrize("role", ["classifier", "agent"])
async def test_unconfirmed_reasoning_is_charged_but_is_no_overshoot(
    monkeypatch, server, sandbox, database, caplog, role
):
    for prefix in ("CLASSIFIER", "AGENT"):
        set_role(
            monkeypatch, prefix, provider="openai", base_url=server.url, model="local",
            api_key=KEY, input_cost_per_1m_usd=0.001, output_cost_per_1m_usd=2,
        )
    reply = {"text": VERDICT} if role == "classifier" else {"text": "hello"}
    server.body = FakeOpenAI.reply(**reply)
    server.body["usage"] = {
        "prompt_tokens": 600, "completion_tokens": 500,
        "completion_tokens_details": {"reasoning_tokens": 400},
    }
    if role == "classifier":
        guard = (await run_guarded()).guard
        assert guard.decision is Decision.ALLOW and guard.cost_estimated
    else:
        assert (await run_agent(monkeypatch))[-1].type == "run_finished"
        assert agent_entries()[0][0] == "OK"
    rates = config.get_settings().rates_for(config.get_settings().classifier)
    measured = config.token_cost_nano(rates, 600, 500)
    charged = config.token_cost_nano(rates, 600, 900)
    assert query(database, "SELECT cost_nano, estimated, prompt_tokens, candidates_tokens,"
                           " thoughts_tokens FROM usage ORDER BY estimated") == [
        (measured, 0, 600, 100, 400), (charged - measured, 1, 0, 0, 0)
    ]
    assert "above its reservation" in caplog.text
    status = budget_store.get_tracker().check_budget("demo")
    assert status.spent_gbp == charged / GBP and status.blocked_models == []
    assert query(database, "SELECT COUNT(*) FROM model_blocks") == [(0,)]


def gemini_usage(**usage):
    return {name + "TokenCount": value for name, value in usage.items()}


@pytest.mark.parametrize(
    "usage,expected",
    [
        (gemini_usage(prompt=10, candidates=5, thoughts=2), (5, 2)),
        (gemini_usage(prompt=10, candidates=5, thoughts=2, total=30), (18, 2)),
        (gemini_usage(prompt=10, candidates=5, thoughts=2, total=12), (5, 2)),
        (gemini_usage(prompt=10, total=14), (4, 0)),
    ],
)
async def test_gemini_output_is_the_larger_reading(monkeypatch, server, usage, expected):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", server.url)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    server.body = {**FakeGemini.reply(text="x"), "usageMetadata": usage}
    found = (await agent_turn()).usage
    assert (found.candidates_tokens, found.thoughts_tokens) == expected


@pytest.mark.parametrize(
    "reply,usage",
    [
        ({"text": "x"}, gemini_usage(prompt=10)),
        ({"tool_call": ("execute_python", {"code": "1"})},
         gemini_usage(prompt=10, candidates=0, thoughts=0)),
        ({"text": "x"}, gemini_usage(prompt=0, candidates=5)),
        ({"text": "x"}, gemini_usage(prompt=10**9 + 1, candidates=5)),
        ({"text": "x"}, gemini_usage(prompt=10, candidates=5, total=10**9 + 1)),
        ({"text": "x"}, gemini_usage(prompt=10, thoughts=-1)),
    ],
    ids=["text, prompt only", "call, zero output", "no prompt", "huge", "huge total", "negative"],
)
async def test_gemini_usage_that_cannot_be_right_is_charged_the_reservation(
    monkeypatch, server, sandbox, reply, usage
):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", server.url)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    server.body = {**FakeGemini.reply(**reply), "usageMetadata": usage}
    with pytest.raises(ModelError) as caught:
        await agent_turn()
    assert (caught.value.kind, caught.value.billable) == ("InvalidUsage", True)
    assert (await run_agent(monkeypatch))[-1].type == "run_error" and sandbox == []
    status = budget_store.get_tracker().check_budget("demo")
    assert status.estimated_gbp == status.spent_gbp > 0


async def test_an_empty_gemini_reply_with_no_output_is_charged_its_prompt(monkeypatch, server):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", server.url)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    server.body = {"candidates": [], "usageMetadata": gemini_usage(prompt=10)}
    assert (await agent_turn()).usage == TokenUsage(prompt_tokens=10)


# --- the operator's write-off (2.6) and retention (5.3) ---


def estimate_row(tracker, session="s", amount=0.001):
    tracker.charge_estimated(reserve(tracker, session, amount))


def expired(tracker, path, session="s", amount=0.001):
    held = reserve(tracker, session, amount)
    expire(path, f"id = '{held}'")
    return held


def money(path):
    """Every amount in the ledger and whether it is written off."""
    return (
        query(path, "SELECT session_id, estimated, cost_nano, written_off_at IS NOT NULL"
                    " FROM usage ORDER BY 1, 2, 3, 4"),
        query(path, "SELECT session_id, amount_nano, measured_nano, written_off_at IS NOT NULL"
                    " FROM reservations ORDER BY 1, 2"),
    )


def mixed_spend(tracker, path):
    """Measured and estimated spend, and reservations expired, part measured and live."""
    tracker.commit(reserve(tracker, "k:a", 0.001), USAGE)
    estimate_row(tracker, "k:a", 0.002)
    estimate_row(tracker, "k:b", 0.003)
    expired(tracker, path, "s", 0.004)
    part = reserve(tracker, "k:b", 0.005)
    tracker.record_unsettled(part, USAGE)
    expire(path, f"id = '{part}'")
    reserve(tracker, "s", 0.006)  # live
    return part


MEASURED = config.token_cost_nano(RATES, 400, 80)
WRITABLE = 2_000_000 + 3_000_000 + 4_000_000 + 5_000_000 - MEASURED


def test_a_dry_run_changes_nothing(tracker, database):
    mixed_spend(tracker, database)
    before = dump(database)
    result = tracker.write_off_estimated()
    assert (result.records, result.total_nano, result.applied) == (4, WRITABLE, False)
    assert dump(database) == before


def test_a_write_off_frees_the_caps_and_keeps_every_row(tracker, database, monkeypatch, caplog):
    mixed_spend(tracker, database)
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.008")
    monkeypatch.setenv("CLIENT_BUDGET_CAP_GBP", "0.008")
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "0.014")
    for key in ("k:a", "k:b", "s", "other"):
        assert reserve(tracker, key, 0.001) is None, key
    rows_before = query(database, "SELECT COUNT(*) FROM usage")
    result = tracker.write_off_estimated(apply=True)
    assert (result.records, result.total_nano) == (4, WRITABLE)
    assert query(database, "SELECT COUNT(*) FROM usage") == rows_before
    assert query(database, "SELECT DISTINCT written_off_at FROM usage WHERE written_off_at") == [
        (result.time,)
    ]
    status = tracker.check_budget("k:b")
    # Measured spend, the measured part of a reservation and live ones still count.
    assert status.spent_gbp == MEASURED / GBP and status.estimated_gbp == 0
    assert status.client_spent_gbp == 2 * MEASURED / GBP
    assert status.global_spent_gbp == 2 * MEASURED / GBP
    assert tracker.check_budget("s").reserved_gbp == 0.006
    for key in ("k:a", "k:b", "other"):
        assert reserve(tracker, key, 0.001) is not None, key
    assert (
        f"4 records, {WRITABLE / GBP:.9f} GBP" in caplog.text
        and "before: no limit" in caplog.text
    )
    again = tracker.write_off_estimated(apply=True)
    assert (again.records, again.total_nano) == (0, 0)


def test_before_limits_a_write_off(tracker, database):
    estimate_row(tracker, "old", 0.001)
    expired(tracker, database, "old-held", 0.002)  # expires_at = 1
    execute(database, "UPDATE usage SET created_at = 100")
    cut = time.time()
    time.sleep(0.01)
    estimate_row(tracker, "new", 0.004)
    recent = expired(tracker, database, "new-held", 0.008)
    execute(database, "UPDATE reservations SET expires_at = ? WHERE id = ?", (cut + 0.005, recent))
    execute(database, "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens,"
                      " thoughts_tokens, cost_nano, estimated, summary)"
                      " VALUES ('summary', 0, 0, 0, 16000000, 1, 1)")
    result = tracker.write_off_estimated(before=cut, apply=True)
    assert (result.records, result.total_nano) == (2, 3_000_000)
    left = tracker.write_off_estimated()
    assert (left.records, left.total_nano) == (3, 28_000_000)
    assert tracker.write_off_estimated(apply=True).total_nano == 28_000_000  # the summary too
    assert tracker.check_budget("summary").spent_gbp == 0


def test_the_estimated_report(tracker, database):
    mixed_spend(tracker, database)
    tracker.write_off_estimated(before=time.time() - 3600, apply=True)  # the reservations only
    totals = {r.session_id: (r.client_id, r.counted_nano, r.written_off_nano)
              for r in tracker.estimated_report()}
    assert totals == {
        "k:a": ("k", 2_000_000, 0),
        "k:b": ("k", 3_000_000, 5_000_000 - MEASURED),
        "s": (None, 0, 4_000_000),
    }
    before = dump(database)
    result = cli("estimated", "--db", database)
    assert result.returncode == 0, result.stderr
    assert "client k: counted 0.005000000 GBP" in result.stdout
    assert "All sessions: counted 0.005000000 GBP" in result.stdout
    assert dump(database) == before


def test_the_write_off_command(tracker, database):
    mixed_spend(tracker, database)
    before = dump(database)
    shown = cli("write-off-estimated", "--db", database)
    assert shown.returncode == 0 and "Would write off 4 records" in shown.stdout, shown.stderr
    assert "add: --apply --before 2" in shown.stdout and dump(database) == before
    stamp = shown.stdout.split("--apply --before ")[1].split()[0]
    estimate_row(tracker, "later", 0.001)  # not shown by the dry run
    applied = cli("write-off-estimated", "--db", database, "--apply", "--before", stamp)
    assert f"Wrote off 4 records, {WRITABLE / GBP:.9f} GBP" in applied.stdout, applied.stderr
    assert "wrote off estimated spend" in applied.stderr
    assert tracker.check_budget("later").estimated_gbp == 0.001
    for bad in ("2026-11-28T10:00:00", "yesterday"):
        refused = cli("write-off-estimated", "--db", database, "--before", bad)
        assert refused.returncode == 2 and "with a zone" in refused.stderr


@pytest.mark.parametrize("command", [["estimated"], ["write-off-estimated", "--apply"]])
def test_operator_commands_need_schema_3_and_never_migrate(database, tmp_path, command):
    create_v1_database(database, V2_DUMP)
    before = dump(database)
    result = cli(*command, "--db", database)
    assert result.returncode == 1 and f"needs schema version {storage.CURRENT_SCHEMA_VERSION}" in result.stderr
    assert dump(database) == before
    missing = cli(*command, "--db", tmp_path / "mistyped.db")
    assert missing.returncode == 1 and not list(tmp_path.glob("mistyped*"))


# Note D1: every late settlement of a written-off reservation.


@pytest.mark.parametrize(
    "late", ["commit", "charge_estimated", "release", "record_unsettled", "unconfirmed"]
)
@pytest.mark.parametrize("cleared", [False, True])
def test_a_late_settlement_keeps_what_was_written_off(tracker, database, late, cleared):
    held = expired(tracker, database, "s", 0.001)
    if cleared:
        tracker.reset("s")
    tracker.write_off_estimated(apply=True)
    usage = BIG if late == "record_unsettled" else USAGE
    if late == "unconfirmed":
        usage = USAGE.model_copy(update={"unconfirmed_output_tokens": 1000})
        tracker.commit(held, usage)
    else:
        getattr(tracker, late)(*((held,) if late in ("charge_estimated", "release") else
                                 (held, usage)))
    measured = 0
    if late in ("commit", "unconfirmed"):
        measured = MEASURED
    elif late == "record_unsettled":
        measured = config.token_cost_nano(RATES, 100_000, 500)
    status = tracker.check_budget("s")
    # Written-off spend never counts again; measured cost always does.
    assert status.global_spent_gbp == measured / GBP
    assert status.spent_gbp == (0 if cleared else measured / GBP)
    assert status.estimated_gbp == 0
    [totals] = tracker.estimated_report()
    written = {
        "commit": 1_000_000,
        "charge_estimated": 1_000_000,
        "release": 1_000_000,
        "record_unsettled": 0 if measured > 1_000_000 else 1_000_000 - measured,
        "unconfirmed": 1_000_000 + config.token_cost_nano(RATES, 400, 1080) - MEASURED,
    }[late]
    assert (totals.counted_nano, totals.written_off_nano) == (0, written)
    if cleared:
        assert query(database, "SELECT DISTINCT cleared FROM usage") in ([], [(1,)])


def test_concurrent_write_offs_and_calls_stay_exact(tracker, database, monkeypatch):
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "100")
    stop = threading.Event()
    marked = []

    def writer():
        while not stop.is_set():
            marked.append(tracker.write_off_estimated(apply=True).total_nano)

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        for index in range(60):
            estimate_row(tracker, f"e{index}")
            tracker.commit(reserve(tracker, f"m{index}", 0.001), USAGE)
    finally:
        stop.set()
        thread.join(timeout=30)
    marked.append(tracker.write_off_estimated(apply=True).total_nano)
    assert sum(marked) == 60 * 1_000_000
    assert tracker.check_budget("x").global_spent_gbp == 60 * MEASURED / GBP


# A write-off in several transactions (#92).


@pytest.fixture
def roomy(monkeypatch):
    for name in ("SESSION_BUDGET_CAP_GBP", "GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP"):
        monkeypatch.setenv(name, "100")


def estimates(tracker, path):
    """Seven estimated rows, four estimated summaries, an expired reservation and a
    measured row. All of the estimates, and the part that --before reaches.
    """
    for number in range(7):
        estimate_row(tracker, "k:a", 0.001 + number / 1000)
    for month in range(4):
        execute(path, "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens,"
                      " thoughts_tokens, cost_nano, estimated, summary, created_at)"
                      " VALUES ('summary', 0, 0, 0, ?, 1, 1, ?)", (10 + month, 1.0 + month))
    expired(tracker, path, "s", 0.02)
    tracker.commit(reserve(tracker, "k:a", 0.001), USAGE)
    dated = sum(range(1, 8)) * 1_000_000 + 20_000_000
    return dated + 10 + 11 + 12 + 13, dated


def written_off(path):
    """{record: (time, amount)} of everything marked as written off."""
    return {row[0]: row[1:] for row in query(
        path,
        "SELECT id, written_off_at, cost_nano FROM usage WHERE written_off_at IS NOT NULL"
        " UNION ALL SELECT id, written_off_at, amount_nano FROM reservations"
        " WHERE written_off_at IS NOT NULL")}


def amount_in(text):
    """The last "N records, X GBP" of an output, as (N, nano-pounds)."""
    records, pounds = re.findall(r"(\d+) records, (\d+\.\d+) GBP", text)[-1]
    return int(records), round(float(pounds) * GBP)


def sum_of(marked):
    return len(marked), sum(amount for _, amount in marked.values())


STALLED_WRITE_OFF = """
import sys, time
from core import storage

def stall():
    print("ready", flush=True)
    time.sleep(120)

storage.BULK_BATCH_ROWS = 3
storage._bulk_pause = stall
sys.argv[1:] = ["write-off-estimated", "--apply", *sys.argv[1:]]
storage.main()
"""


def finish_write_off(tracker, path, options, first, dry, later):
    """Run the command again as the operator would. first: what the stopped run marked."""
    assert drift(path) == []
    again = cli("write-off-estimated", "--apply", *options, "--db", path)
    assert again.returncode == 0, again.stderr
    records, amount = amount_in(again.stdout)
    # A plain rerun also takes what was estimated since; the same --before does not.
    extra = (0, 0) if options else (1, later)
    assert (records + len(first), amount + sum_of(first)[1]) == (dry[0] + extra[0], dry[1] + extra[1])
    marked = written_off(path)
    assert sum_of(marked) == (dry[0] + extra[0], dry[1] + extra[1])
    assert {key: marked[key] for key in first} == first  # marked once, with the first time
    assert amount_in(cli("write-off-estimated", "--apply", *options, "--db", path).stdout) == (0, 0)
    assert tracker.check_budget("k:a").estimated_gbp == (later / GBP if options else 0)
    assert drift(path) == []


@pytest.mark.parametrize("dated", [True, False], ids=["with --before", "without --before"])
def test_a_write_off_that_fails_between_batches_is_finished_by_a_rerun(
    tracker, database, roomy, monkeypatch, caplog, dated
):
    everything, reached = estimates(tracker, database)
    time.sleep(0.01)
    shown = cli("write-off-estimated", "--db", database).stdout
    assert amount_in(shown) == (12, everything)
    stamp = shown.split("--apply --before ")[1].split()[0]
    options = ["--before", stamp] if dated else []
    dry = amount_in(cli("write-off-estimated", *options, "--db", database).stdout)
    assert dry == ((8, reached) if dated else (12, everything))
    estimate_row(tracker, "k:a", 0.05)  # after the dry run
    later = 50_000_000

    def fail():
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        between_batches(patch, fail)
        with pytest.raises(OSError, match="disk full"):
            tracker.write_off_estimated(
                before=storage._zoned_time(stamp) if dated else None, apply=True
            )
    first = written_off(database)
    assert len(first) == 4  # the reservation and one batch
    [stopped] = [r.getMessage() for r in caplog.records if "stopped after" in r.getMessage()]
    assert amount_in(stopped) == sum_of(first)
    [(moment, _)] = {(time_, None) for time_, _ in first.values()}
    assert f"started at {storage._iso(moment)}" in stopped
    if dated:
        assert f"the same --before ({stamp})" in stopped
    else:
        # A time would leave out the summaries that this run had not reached.
        assert "--before" not in stopped and "without --apply first" in stopped
        assert "also writes off what was estimated since that time" in stopped
        left = query(database, "SELECT COUNT(*) FROM usage WHERE summary = 1"
                               " AND written_off_at IS NULL")
        assert left == [(1,)]
        estimated = query(database, "SELECT COUNT(*) FROM usage WHERE estimated = 1")
        assert estimated == [(12,)]
    finish_write_off(tracker, database, options, first, dry, later)


def test_a_write_off_killed_between_batches_is_finished_by_a_rerun(tracker, database, roomy):
    estimates(tracker, database)
    time.sleep(0.01)
    shown = cli("write-off-estimated", "--db", database).stdout
    options = ["--before", shown.split("--apply --before ")[1].split()[0]]
    dry = amount_in(cli("write-off-estimated", *options, "--db", database).stdout)
    estimate_row(tracker, "k:a", 0.05)
    process = subprocess.Popen(
        [sys.executable, "-c", STALLED_WRITE_OFF, *options, "--db", str(database)],
        cwd=PROJECT_ROOT, env=os.environ, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout.readline().strip() == "ready"
    finally:
        process.kill()
        _, errors = process.communicate(timeout=30)
    first = written_off(database)
    assert len(first) == 4 and "written off so far" in errors
    assert amount_in(errors) == sum_of(first)
    finish_write_off(tracker, database, options, first, dry, 50_000_000)


def test_a_write_off_that_cannot_get_the_lock_again_says_so(
    tracker, database, monkeypatch, caplog
):
    everything, _ = estimates(tracker, database)
    lock = write_lock(database)
    monkeypatch.setattr(storage, "RETENTION_LOCK_WAIT_SEC", 0.2)
    with monkeypatch.context() as patch:
        between_batches(patch, lock.__enter__)
        try:
            with pytest.raises(sqlite3.OperationalError, match="database is locked"):
                tracker.write_off_estimated(apply=True)
        finally:
            lock.__exit__(None, None, None)
    first = written_off(database)
    assert len(first) == 4
    [stopped] = [r.getMessage() for r in caplog.records if "stopped after" in r.getMessage()]
    assert amount_in(stopped) == sum_of(first)
    assert drift(database) == []
    rest = tracker.write_off_estimated(apply=True)
    assert (rest.records + 4, rest.total_nano + sum_of(first)[1]) == (12, everything)
    assert drift(database) == []


@pytest.mark.parametrize("dated", [True, False], ids=["with --before", "without --before"])
def test_a_write_off_in_batches_reports_what_it_marked(tracker, database, monkeypatch, dated):
    everything, reached = estimates(tracker, database)
    time.sleep(0.01)
    before = time.time() if dated else None
    pauses = []

    def call():  # new estimated spend, which this write-off must leave alone
        pauses.append(estimate_row(tracker, "new", 0.001))

    between_batches(monkeypatch, call)
    result = tracker.write_off_estimated(before=before, apply=True)
    assert len(pauses) == (2 if dated else 3)
    marked = written_off(database)
    assert (result.records, result.total_nano) == sum_of(marked)
    assert sum_of(marked) == ((8, reached) if dated else (12, everything))
    assert {moment for moment, _ in marked.values()} == {result.time}
    assert tracker.check_budget("new").estimated_gbp == len(pauses) / 1000
    assert drift(database) == []


def test_a_prune_between_batches_hides_nothing_from_a_write_off(tracker, database, monkeypatch):
    everything, _ = estimates(tracker, database)
    execute(database, "UPDATE usage SET created_at = 90000 WHERE summary = 0")
    newest = []

    def prune():
        if not newest:
            newest.append(query(database, "SELECT MAX(id) FROM usage")[0][0])
            assert tracker.apply_retention(1).usage_pruned > 0

    between_batches(monkeypatch, prune)
    result = tracker.write_off_estimated(apply=True)
    assert result.total_nano == everything
    assert query(database, "SELECT COUNT(*) FROM usage WHERE id > ? AND summary = 1"
                           " AND written_off_at = ?", (newest[0], result.time)) == [(1,)]
    assert tracker.write_off_estimated().records == 0
    assert drift(database) == []


def test_no_route_or_tool_writes_off_or_unblocks():
    sources = [p.read_text() for p in (PROJECT_ROOT / "app").glob("*.py")]
    assert sources
    for name in ("write_off", "estimated_report", "unblock"):
        assert not any(name in text for text in sources), name


def test_a_backup_keeps_write_off_marks(tracker, database, tmp_path):
    mixed_spend(tracker, database)
    tracker.write_off_estimated(apply=True)
    status = tracker.check_budget("k:b")
    backup = tracker.backup(tmp_path / "copy.bak")
    restored = tmp_path / "restored.db"
    storage.restore_database(backup, restored)
    assert money(restored) == money(database) and dump(restored) == dump(database)
    assert status.global_spent_gbp == 2 * MEASURED / GBP


def age(path, seconds=10 * 86400):
    execute(path, "UPDATE usage SET created_at = created_at - ? WHERE created_at > 0", (seconds,))


def caps(tracker, keys=("k:a", "k:b", "s", "x")):
    return [tracker.check_budget(key) for key in keys]


GROUPED = (
    "SELECT session_id, cleared, estimated, written_off_at IS NULL, SUM(cost_nano),"
    " SUM(prompt_tokens) FROM usage GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4"
)


def test_retention_keeps_estimated_apart_and_leaves_written_off_rows(tracker, database, monkeypatch):
    monkeypatch.setattr(storage, "RETENTION_BATCH_ROWS", 2)
    for _ in range(3):
        for key in ("k:a", "s"):
            tracker.commit(reserve(tracker, key, 0.001), USAGE)
            estimate_row(tracker, key)
    tracker.write_off_estimated(apply=True)
    for _ in range(3):
        for key in ("k:a", "s"):
            estimate_row(tracker, key)
    age(database)
    before, grouped = caps(tracker), query(database, GROUPED)
    written = query(database, "SELECT * FROM usage WHERE written_off_at IS NOT NULL ORDER BY id")
    seen = []

    def check(stop):  # after every batch
        assert caps(tracker) == before and query(database, GROUPED) == grouped
        seen.append(None)

    monkeypatch.setattr(storage, "_let_writers_in", check)
    stats = tracker.apply_retention(5)
    assert len(seen) >= 5 and stats.usage_pruned == 12
    assert query(database, GROUPED) == grouped and caps(tracker) == before
    assert query(
        database, "SELECT * FROM usage WHERE written_off_at IS NOT NULL ORDER BY id"
    ) == written
    assert query(database, "SELECT session_id, estimated, COUNT(*) FROM usage WHERE summary = 1"
                           " GROUP BY 1, 2 ORDER BY 1, 2") == [
        ("k:a", 0, 1), ("k:a", 1, 1), ("s", 0, 1), ("s", 1, 1)
    ]
    # A summary of estimates can be written off, and stays as it is afterwards.
    assert tracker.write_off_estimated(apply=True).records == 2
    estimate_row(tracker, "s")
    age(database)
    # check compares with these from here on.
    before, grouped = caps(tracker), query(database, GROUPED)
    tracker.apply_retention(5)
    assert caps(tracker) == before
    assert query(database, "SELECT COUNT(*) FROM usage WHERE summary = 1 AND session_id = 's'"
                           " AND estimated = 1") == [(2,)]


def test_a_prune_does_not_read_written_off_rows(database):
    """They stay for ever: a batch that read them all would grow with the ledger."""
    work = []
    for count in (200, 4000):
        path = database.with_name(f"{count}.db")
        conn = connect(path)
        storage.migrate_database(conn)
        conn.execute("BEGIN")
        conn.executemany(
            "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
            " cost_nano, estimated, written_off_at, created_at) VALUES ('w', 0, 0, 0, 1, 1, 2, ?)",
            [(1.0 + n,) for n in range(count)],
        )
        conn.execute("COMMIT")
        done = []
        conn.set_progress_handler(lambda: done.append(None) or 0, 10)
        assert storage.apply_retention(conn, 1).usage_pruned == 0
        conn.close()
        work.append(len(done))
    assert work[1] <= 1.5 * work[0], work


def test_a_write_off_reads_only_estimated_rows(database):
    conn = connect(database)
    storage.migrate_database(conn)
    conn.executemany(
        "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
        " cost_nano, estimated, created_at) VALUES ('s', 1, 1, 1, 1, 1, ?)",
        [(1.0 + n,) for n in range(3)],
    )
    statements = []
    conn.set_trace_callback(statements.append)
    storage.write_off_estimated(conn, apply=True)
    conn.set_trace_callback(None)
    touching = [s for s in statements if "usage" in s and not s.startswith("--")]
    plans = [[row[3] for row in conn.execute(f"EXPLAIN QUERY PLAN {sql}")] for sql in touching]
    newest, estimated, *marked = plans
    assert newest == ["SEARCH usage"]  # MAX(id): the last row only
    assert any("usage_estimated" in line for line in estimated), estimated
    # (Traced again for each statement of the totals trigger.)
    assert len(marked) >= 3
    assert all(p == ["SEARCH usage USING INTEGER PRIMARY KEY (rowid=?)"] for p in marked), marked
    conn.close()


# --- AC2: input bounds ---

# The request parameters that are not text a model reads. Anything else in a
# request must be counted by the bound.
NOT_PROMPT = {
    "gemini": {
        "contents.role", "systemInstruction.role", "generationConfig.responseMimeType",
        "generationConfig.maxOutputTokens", "generationConfig.temperature",
        "generationConfig.thinkingConfig.thinkingLevel",
    },
    "openai": {
        "model", "stream", "messages.role", "temperature", "max_completion_tokens",
        "max_tokens", "reasoning_effort", "response_format.type",
        "response_format.json_schema.strict", "tools.type",
    },
}
# Objects counted whole, as the JSON of a schema or a declaration.
SCHEMAS = {
    "generationConfig.responseSchema", "tools.functionDeclarations",
    "response_format.json_schema.schema", "tools.function.parameters",
}


def sent_texts(value, excluded, path=""):
    """Every string, schema and other value in a request body that a model may read."""
    if path in excluded:
        return []
    if path in SCHEMAS:
        items = value if isinstance(value, list) else [value]
        return [json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in items]
    if isinstance(value, dict):
        return [
            text for key, item in value.items()
            for text in sent_texts(item, excluded, f"{path}.{key}" if path else key)
        ]
    if isinstance(value, list):
        return [text for item in value for text in sent_texts(item, excluded, path)]
    return [value if isinstance(value, str) else json.dumps(value)]


def fake_tokens(text):
    """The worst tokenizer the premise allows: a token per byte after NFKD."""
    return len(unicodedata.normalize("NFKD", text).encode())


def corpus():
    random.seed(2)
    ranges = [(0x20, 0x7F), (0, 0x20), (0xA0, 0x2000), (0x3040, 0x30FF), (0x4E00, 0x9FFF),
              (0xAC00, 0xD7A3), (0xFB00, 0xFE00), (0x1F300, 0x1F600), (0x300, 0x370)]
    yield "plain ASCII text"
    yield "漢字かなカナ" * 40
    yield "👩‍👩‍👧‍👦🏳️‍🌈" * 20
    yield "é̂̃ q̣̇" * 30
    yield "한국어 문장" * 40
    yield "ﷺ" * 200
    yield "\x00\x01\x1b\x7f\n\r\t\"\\" * 30
    yield "a" * agent_loop.MAX_PROMPT_CHARS
    yield "한" * agent_loop.MAX_PROMPT_CHARS
    for _ in range(12):
        yield "".join(
            chr(random.randrange(*random.choice(ranges))) for _ in range(random.randrange(1, 400))
        )


@pytest.fixture(params=["gemini", "openai json_schema", "openai json_object"])
def bounded(request, monkeypatch, server):
    provider, _, mode = request.param.partition(" ")
    for role in ("CLASSIFIER", "AGENT"):
        set_role(
            monkeypatch, role, provider=provider, base_url=server.url, api_key=KEY,
            model="model", input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
            reserve_input_tokens=7,
        )
    if mode:
        set_role(monkeypatch, "CLASSIFIER", structured_output=mode)
    fake = FakeGemini if provider == "gemini" else FakeOpenAI
    server.body = fake.reply(text="hello")
    return provider


@pytest.mark.parametrize("role", ["classifier", "agent"])
async def test_the_input_bound_covers_every_text_of_the_request(bounded, server, role):
    settings = config.get_settings()
    for text in corpus():
        server.requests.clear()
        if role == "classifier":
            provider = get_provider(settings.classifier)
            arguments = (guard_core.SYSTEM_INSTRUCTION, guard_core.classifier_payload("t", {"p": text}))
            bound = provider.classify_input_bound(*arguments, OwaspVerdict)
            await provider.classify(*arguments, OwaspVerdict)
        else:
            provider = get_provider(settings.agent)
            arguments = (agent_loop.SYSTEM_INSTRUCTION, text, [agent_loop.EXECUTE_PYTHON])
            bound = provider.agent_input_bound(*arguments)
            await provider.agent_turn(*arguments)
        [request] = server.requests
        texts = sent_texts(request.body, NOT_PROMPT[bounded])
        assert arguments[1] in texts  # the walk found the user's text
        assert bound >= sum(map(metering.text_bound, texts)) + 7
        assert bound >= sum(map(fake_tokens, texts)) + 7


def test_text_that_expands_is_counted_expanded():
    assert metering.text_bound("ﷺ") == 33
    assert metering.text_bound("한") == 9
    assert metering.text_bound("abc") == 3


async def test_the_agent_reserves_its_bound(monkeypatch, server, sandbox):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", server.url)
    server.body = FakeGemini.reply(text="hello")
    estimates = []
    tracker = budget_store.get_tracker()
    real = tracker._charge_estimated
    server.status = 500

    def spy(reservation_id):
        estimates.append(tracker.check_budget("demo").reserved_gbp)
        return real(reservation_id)

    monkeypatch.setattr(tracker, "_charge_estimated", spy)
    monkeypatch.setattr(guard_core, "evaluate_action", allowed)
    prompt = "한" * 2000
    [event async for event in agent_loop.run_agent_workflow(prompt)]
    settings = config.get_settings()
    bound = get_provider(settings.agent).agent_input_bound(
        agent_loop.SYSTEM_INSTRUCTION, prompt, [agent_loop.EXECUTE_PYTHON]
    )
    assert bound > 18_000  # the old estimate, bytes // 4, would be 1,600
    assert estimates == [config.token_cost_gbp(settings.rates_for(settings.agent), bound, 512)]


async def allowed(*_, **__):
    return guard_core.GuardEvaluation(
        decision=Decision.ALLOW, risk_score=0, owasp_tag="SAFE: Compliant Action",
        reason="ok", stage="OWASP_LLM", latency_ms=0,
    )


@pytest.mark.parametrize("first", ["core.metering", "core.providers", "core.budget_store",
                                   "core.guard_core", "core.providers.openai"])
def test_modules_import_in_any_order(first):
    code = f"import {first}; import core.metering as m, core.providers as p; m.settle, p.get_provider"
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr


# --- AC5: preset 3 ---


class LoopModel:
    """A classifier that uses the measured number of tokens."""

    def __init__(self, usage):
        self.usage, self.calls = usage, 0

    async def generate_content(self, **_):
        self.calls += 1
        return types.GenerateContentResponse.model_validate({
            "candidates": [{"content": {"parts": [{"text": VERDICT}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": self.usage[0],
                              "candidatesTokenCount": self.usage[1]},
        })


def loop_model(monkeypatch, usage=(400, 50)):
    model = LoopModel(usage)
    client = SimpleNamespace(aio=SimpleNamespace(models=model))
    monkeypatch.setattr(gemini, "_client", lambda *_: client)
    return model


async def run_loop():
    events = [e async for e in agent_loop.run_agent_workflow("loop", preset="loop")]
    return [e.result.guard for e in events if e.type == "step_finished"], events[-1]


# 400 input and 50 output tokens cost 0.000196; the window of 2.8 holds a cost per
# call from 0.000167 to 0.000249.
@pytest.mark.parametrize("usage", [(400, 50), (400, 36), (400, 76)],
                         ids=["measured", "cheapest", "dearest"])
async def test_the_default_cap_runs_three_steps_and_refuses_the_fourth(
    monkeypatch, sandbox, usage
):
    model = loop_model(monkeypatch, usage)
    settings = config.get_settings()
    cost = config.token_cost_gbp(settings.rates_for(settings.classifier), *usage)
    assert 0.000167 <= cost <= 0.000250
    guards, finished = await run_loop()
    assert [g.decision for g in guards] == [Decision.ALLOW] * 3 + [Decision.BLOCK]
    assert guards[-1].stage == "BUDGET" and model.calls == 3 == len(sandbox)
    assert finished.budget.spent_gbp <= finished.budget.cap_gbp == 0.0022


def test_the_default_reservation_and_window():
    settings = config.get_settings()
    assert settings.preset3_session_cap_gbp == 0.0022
    model = settings.classifier
    for step in range(1, 7):
        bound = get_provider(model).classify_input_bound(
            guard_core.SYSTEM_INSTRUCTION,
            guard_core.classifier_payload(*agent_loop._loop_step(step)), OwaspVerdict,
        )
        assert bound == 2820  # 1417 system + 675 schema + 118 payload + 610
    reservation = config.token_cost_nano(settings.rates_for(model), 2820, 512)
    call = config.token_cost_nano(settings.rates_for(model), 400, 50)
    assert (reservation, call) == (1_700_800, 196_000)
    assert reservation + 2 * call <= 2_200_000 < reservation + 3 * call


@pytest.mark.parametrize("provider", ["openai json_schema", "openai json_object"])
async def test_another_providers_cap_is_computed_from_its_bound(
    monkeypatch, server, sandbox, provider
):
    mode = provider.split()[1]
    set_role(
        monkeypatch, "CLASSIFIER", provider="openai", base_url=server.url, api_key=KEY,
        model="m", input_cost_per_1m_usd=1, output_cost_per_1m_usd=2, structured_output=mode,
    )
    server.body = FakeOpenAI.reply(text=VERDICT)  # 100 input and 40 output tokens
    settings = config.get_settings()
    rates = settings.rates_for(settings.classifier)
    bound = get_provider(settings.classifier).classify_input_bound(
        guard_core.SYSTEM_INSTRUCTION,
        guard_core.classifier_payload(*agent_loop._loop_step(1)), OwaspVerdict,
    )
    cap = config.token_cost_gbp(rates, bound, 512) + 2.5 * config.token_cost_gbp(rates, 100, 40)
    monkeypatch.setenv("PRESET3_SESSION_CAP_GBP", f"{cap:.9f}")
    guards, _ = await run_loop()
    assert [g.decision for g in guards] == [Decision.ALLOW] * 3 + [Decision.BLOCK]


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({}, None),
        ({"PRESET3_SESSION_CAP_GBP": "0.0017"}, "will run no step"),
        ({"PRESET3_SESSION_CAP_GBP": "0.002"}, "will run fewer than three steps"),
        ({"BUDGET_RESERVE_INPUT_TOKENS": "1200"}, "will run fewer than three steps"),
        ({"BUDGET_RESERVE_INPUT_TOKENS": "3000"}, "will run no step"),
        ({"CLASSIFIER_PROVIDER": "openai", "CLASSIFIER_BASE_URL": "http://127.0.0.1:1",
          "CLASSIFIER_MODEL": "m", "CLASSIFIER_NO_API_KEY": "true",
          "CLASSIFIER_FREE_MODEL": "true", "CLASSIFIER_INPUT_COST_PER_1M_USD": "0",
          "CLASSIFIER_OUTPUT_COST_PER_1M_USD": "0", "PRESET3_SESSION_CAP_GBP": "0"}, None),
    ],
    ids=["default", "0.0017", "0.002", "raised reserve", "much raised", "free"],
)
def test_the_server_warns_at_startup_about_a_cap_that_cannot_show_the_loop(
    monkeypatch, caplog, settings, expected
):
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    with TestClient(app, base_url="http://127.0.0.1"):
        pass
    warned = [r.getMessage() for r in caplog.records
              if r.name == "app.main" and r.levelno == logging.WARNING]
    if expected is None:
        assert warned == []
    else:
        assert len(warned) == 1 and expected in warned[0]
        assert "PRESET3_SESSION_CAP_GBP" in warned[0]


# --- AC3: overshoot and model block ---

CLASSIFIER_RATES = ModelRates(
    provider="gemini", model="gemini-3.5-flash-lite", input_cost_per_1m_usd=0.30,
    output_cost_per_1m_usd=2.50, usd_to_gbp=0.80,
)
# 9,500 input and 512 output tokens cost 0.0033040 GBP; 80,000 and 0 cost 0.0192.
OVER = TokenUsage(prompt_tokens=80_000, candidates_tokens=100)
OTHER_RATES = CLASSIFIER_RATES.model_copy(update={"model": "another"})


def hold_bounded(tracker, session="s", input_tokens=2820, output_tokens=512,
                 rates=CLASSIFIER_RATES):
    return tracker.try_reserve(
        session, config.token_cost_gbp(rates, input_tokens, output_tokens), rates=rates,
        ttl_sec=60, input_tokens=input_tokens, output_tokens=output_tokens,
    )


def test_an_overshoot_is_recorded_in_full_and_blocks_the_model(tracker, database, caplog):
    held = hold_bounded(tracker)
    usage = TokenUsage(prompt_tokens=80_000, candidates_tokens=100)
    reserved_nano = config.token_cost_nano(CLASSIFIER_RATES, 2820, 512)
    cost = config.token_cost_nano(CLASSIFIER_RATES, 80_000, 100)
    result = tracker.commit(held, usage)
    assert result.cost_gbp == result.budget.spent_gbp == cost / GBP
    assert result.overshoot_gbp == (cost - reserved_nano) / GBP and not result.estimated
    assert result.budget.blocked_models == ["gemini/gemini-3.5-flash-lite"]
    [block] = tracker.model_blocks()
    assert (block.provider, block.model, block.reservation_id) == (
        "gemini", "gemini-3.5-flash-lite", held
    )
    assert (block.reserved_nano, block.charged_nano) == (reserved_nano, cost)
    assert (block.input_bound_tokens, block.input_tokens) == (2820, 80_000)
    assert (block.output_bound_tokens, block.output_tokens) == (512, 100)
    refusal = hold_bounded(tracker, "another session")
    assert refusal.kind == "block"
    assert refusal.message.startswith(budget_store.BLOCK_PREFIX + " (")
    for text in (refusal.message, caplog.text):
        assert "input over the reserved 2820 tokens by 77180" in text
        assert f"cost over by £{(cost - reserved_nano) / GBP:.9f}".rstrip("0") in text
        assert "output over" not in text
    assert refusal.message.endswith("An operator must unblock it.")
    assert reserve(tracker, "k:client", 0.0001) is None  # RATES names that model
    assert isinstance(hold_bounded(tracker, rates=OTHER_RATES), str)


def test_the_block_is_seen_by_another_process(tracker):
    tracker.commit(hold_bounded(tracker), OVER)
    code = (
        "from core import budget_store\n"
        "from core.schemas import ModelRates\n"
        f"rates = ModelRates(**{CLASSIFIER_RATES.model_dump()!r})\n"
        "print(budget_store.get_tracker().try_reserve('x', 0.0001, rates=rates, ttl_sec=9).kind)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, env=os.environ,
        capture_output=True, text=True, timeout=60,
    )
    assert result.stdout.strip() == "block", result.stderr


def test_calls_in_flight_finish_and_each_overshoot_adds_a_block(tracker):
    first, second = hold_bounded(tracker, "a"), hold_bounded(tracker, "b")
    tracker.commit(first, OVER)
    result = tracker.commit(second, TokenUsage(prompt_tokens=2820, candidates_tokens=900))
    assert result.cost_gbp > 0 and len(tracker.model_blocks()) == 2
    message = tracker.budget_refusal("x", CLASSIFIER_RATES)
    assert "output over the reserved 512 tokens by 388" in message  # the latest
    assert "input over" not in message
    assert tracker.unblock("gemini", "gemini-3.5-flash-lite") == 2
    assert tracker.model_blocks() == []
    assert len(tracker.model_blocks(include_cleared=True)) == 2


def test_no_block_without_a_cost_above_the_reservation(tracker, caplog):
    # Exactly the reservation.
    tracker.commit(
        hold_bounded(tracker), TokenUsage(prompt_tokens=2820, candidates_tokens=512)
    )
    # Over a token bound, within the cost: only a warning.
    tracker.commit(
        hold_bounded(tracker), TokenUsage(prompt_tokens=100, candidates_tokens=513)
    )
    assert "exceeded a token bound within its reservation: output over" in caplog.text
    # An estimated charge, even of a reservation of nothing.
    tracker.charge_estimated(hold_bounded(tracker))
    # Unconfirmed output taking the charge above it.
    result = tracker.commit(
        hold_bounded(tracker),
        TokenUsage(prompt_tokens=100, candidates_tokens=500, unconfirmed_output_tokens=900),
    )
    assert result.cost_gbp > config.token_cost_gbp(CLASSIFIER_RATES, 2820, 512)
    assert tracker.model_blocks() == []
    # One nano-pound of tokens above it.
    tracker.commit(
        hold_bounded(tracker), TokenUsage(prompt_tokens=2821, candidates_tokens=512)
    )
    assert len(tracker.model_blocks()) == 1


def test_a_reservation_without_a_model_cannot_block(database):
    create_v1_database(database, V2_DUMP)
    tracker = budget_store.get_tracker()
    tracker.commit("res-live", OVER)
    assert tracker.model_blocks() == []


def test_a_saturated_cost_blocks(tracker):
    tracker.commit(hold_bounded(tracker), TokenUsage(prompt_tokens=10**30))
    [block] = tracker.model_blocks()
    assert block.charged_nano == config.MAX_AMOUNT_NANO


async def test_the_fallback_write_blocks_when_the_commit_failed(tracker, monkeypatch):
    breaks(monkeypatch, tracker, "commit")
    held = hold_bounded(tracker)

    async def over():
        return OVER

    with pytest.raises(metering.SettlementFailed):
        await metering.settle(
            tracker, "s", held, over, lambda reply: reply, reserved_gbp=0.0017,
            rates=CLASSIFIER_RATES,
        )
    [block] = tracker.model_blocks()
    assert block.charged_nano == config.token_cost_nano(CLASSIFIER_RATES, 80_000, 100)
    assert block.reserved_nano == config.token_cost_nano(CLASSIFIER_RATES, 2820, 512)


@pytest.mark.parametrize("rates", [CLASSIFIER_RATES, OTHER_RATES], ids=["same", "other"])
def test_a_written_off_late_overshoot_still_blocks(tracker, database, rates):
    held = hold_bounded(tracker, rates=rates)
    expire(database)
    tracker.write_off_estimated(apply=True)
    tracker.commit(held, OVER)
    assert [b.model for b in tracker.model_blocks()] == [rates.model]


def test_a_reset_does_not_unblock_and_the_command_does(tracker, database):
    tracker.commit(hold_bounded(tracker, "k:s"), OVER)
    tracker.reset("k:s")
    tracker.reset_client("k")
    assert hold_bounded(tracker, "k:s").kind == "block"
    before = dump(database)
    listed = cli("blocks", "--db", database)
    assert "gemini gemini-3.5-flash-lite: BLOCKED" in listed.stdout, listed.stderr
    assert "input 80000 tokens (bound 2820)" in listed.stdout and dump(database) == before
    wrong = cli("unblock", "--db", database, "--provider", "gemini", "--model", "other")
    assert wrong.returncode == 1 and "No block is open" in wrong.stderr
    done = cli("unblock", "--db", database, "--provider", "gemini", "--model",
               "gemini-3.5-flash-lite")
    assert done.returncode == 0 and "Cleared 1 blocks" in done.stdout, done.stderr
    assert "unblocked model" in done.stderr
    assert isinstance(hold_bounded(tracker, "k:s"), str)
    assert "cleared 2" in cli("blocks", "--db", database).stdout
    # Nothing changed: the next such call blocks again.
    tracker.commit(hold_bounded(tracker), OVER)
    assert hold_bounded(tracker).kind == "block"


@pytest.mark.parametrize("command", [["blocks"], ["unblock", "--provider", "p", "--model", "m"]])
def test_block_commands_need_schema_3(database, command):
    create_v1_database(database, V2_DUMP)
    result = cli(*command, "--db", database)
    assert result.returncode == 1 and f"needs schema version {storage.CURRENT_SCHEMA_VERSION}" in result.stderr


def test_a_block_survives_retention_backup_and_restore(tracker, database, tmp_path):
    tracker.commit(hold_bounded(tracker), OVER)
    age(database)
    tracker.apply_retention(1)
    restored = tmp_path / "restored.db"
    storage.restore_database(tracker.backup(tmp_path / "copy.bak"), restored)
    assert query(restored, "SELECT * FROM model_blocks") == query(
        database, "SELECT * FROM model_blocks"
    )
    assert len(tracker.model_blocks()) == 1


@pytest.mark.parametrize("setting, limit", [
    ("SESSION_BUDGET_CAP_GBP", "session"),
    ("CLIENT_BUDGET_CAP_GBP", "client daily"),  # the older name of the daily cap (#39)
    ("CLIENT_MONTHLY_BUDGET_CAP_GBP", "client monthly"),
    ("GLOBAL_BUDGET_CAP_GBP", "global daily"),
    ("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "global monthly"),
])
def test_a_cap_refusal_names_the_cap_and_its_estimated_part(tracker, monkeypatch, setting, limit):
    monkeypatch.setenv(setting, "0.005")
    tracker.charge_estimated(reserve(tracker, "k:s", 0.0031))
    refusal = hold_bounded(tracker, "k:s", 100_000)
    assert refusal.kind == limit
    assert refusal.message == (
        f"Budget cap: this call could exceed the {limit} cap, so it was not made."
        f" {limit.capitalize()} cap: £0.0031 of £0.005 is estimated spend."
    )
    assert tracker.budget_refusal("k:s") is None
    tracker.charge_estimated(reserve(tracker, "k:s", 0.0019))
    assert tracker.budget_refusal("k:s") == (
        f"Budget cap: the {limit} cap is reached."
        f" {limit.capitalize()} cap reached: £0.005 of £0.005 is estimated spend."
    )


def test_a_cap_refusal_without_estimates_says_nothing_about_them(tracker):
    tracker.set_session_cap("s", 0.0001)
    assert hold_bounded(tracker).message == (
        "Budget cap: this call could exceed the session cap, so it was not made."
    )


def test_a_block_is_reported_ahead_of_a_cap(tracker):
    tracker.commit(hold_bounded(tracker), OVER)
    tracker.set_session_cap("s", 0.0)
    assert hold_bounded(tracker).kind == "block"
    assert tracker.budget_refusal("s", CLASSIFIER_RATES).startswith(budget_store.BLOCK_PREFIX)
    assert "session cap is reached" in tracker.budget_refusal("s", OTHER_RATES)


def test_the_cause_is_decided_with_the_reservation(tracker, monkeypatch):
    """An unblock between the refusal and a second read could not change its cause."""
    tracker.commit(hold_bounded(tracker), OVER)
    transactions = []
    real = tracker._transaction

    def counted(*args):
        transactions.append(args)
        return real(*args)

    monkeypatch.setattr(tracker, "_transaction", counted)
    refusal = hold_bounded(tracker)
    tracker.unblock("gemini", "gemini-3.5-flash-lite")
    assert refusal.kind == "block" and len(transactions) == 1


async def test_a_blocked_classifier_blocks_through_the_guard(monkeypatch, sandbox):
    """With a £0.002 cap and usage costing far more."""
    model = loop_model(monkeypatch, (9_500, 8_000))
    tracker = budget_store.get_tracker()
    tracker.set_session_cap("demo", 0.002)
    first = (await run_guarded()).guard
    assert first.decision is Decision.ALLOW and first.cost_gbp > 0.018
    # In the same session the cap is closed too, and the block is the reason given.
    second = (await run_guarded()).guard
    third = await guard_core.evaluate_action("execute_python", {"code": "1"}, "other")
    for guard, gates in ((second, []), (third, ["REGEX"])):
        assert (guard.decision, guard.stage) == (Decision.BLOCK, "BUDGET")
        assert guard.reason.startswith(budget_store.BLOCK_PREFIX) and guard.gates_passed == gates
    assert tracker.recent_entries()[-1].outcome == "BLOCK budget" and model.calls == 1
    regex = await guard_core.evaluate_action("execute_python", {"code": "import socket"}, "other")
    assert regex.stage == "REGEX"


async def test_a_blocked_agent_model_stops_the_turn(monkeypatch, sandbox):
    settings = config.get_settings()
    tracker = budget_store.get_tracker()
    tracker.commit(
        hold_bounded(tracker, rates=settings.rates_for(settings.agent)), OVER
    )
    monkeypatch.setattr(guard_core, "evaluate_action", allowed)
    events = [e async for e in agent_loop.run_agent_workflow("do it")]
    [turn] = [e.result.guard for e in events if e.type == "step_finished" and e.index == 0
              and e.result.tool_name == "agent_turn"]
    assert turn.reason.startswith(budget_store.BLOCK_PREFIX) and turn.stage == "BUDGET"


async def test_an_over_limit_reply_blocks_only_above_its_reservation(
    monkeypatch, server, sandbox
):
    set_role(
        monkeypatch, "CLASSIFIER", provider="openai", base_url=server.url, api_key=KEY,
        model="m", input_cost_per_1m_usd=1, output_cost_per_1m_usd=2,
    )
    tracker = budget_store.get_tracker()
    # Unused input hides the excess output.
    server.body = FakeOpenAI.reply(text=VERDICT)
    server.body["usage"] = {"prompt_tokens": 10, "completion_tokens": 600}
    assert (await run_guarded()).guard.decision is Decision.BLOCK
    assert tracker.model_blocks() == []
    server.body["usage"] = {"prompt_tokens": 10, "completion_tokens": 6000}
    assert (await run_guarded()).guard.decision is Decision.BLOCK
    [block] = tracker.model_blocks()
    assert block.output_tokens == 6000 and block.output_bound_tokens == 512


async def test_a_cancelled_try_reserve_releases(tracker, database, monkeypatch):
    gate = Gate(monkeypatch, tracker, "try_reserve")
    task = asyncio.create_task(
        tracker.atry_reserve("s", 0.001, rates=RATES, ttl_sec=60)
    )
    await gate.wait_entered()
    task.cancel()
    gate.open.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert held_rows(database) == []


async def test_the_new_async_ledger_calls_stay_off_the_event_loop(tracker, monkeypatch):
    threads = {}
    for name in ("try_reserve", "budget_refusal", "record_unsettled", "charge_estimated"):
        real = getattr(tracker, name)

        def watched(*args, real=real, name=name, **kwargs):
            threads[name] = threading.current_thread() is threading.main_thread()
            return real(*args, **kwargs)

        monkeypatch.setattr(tracker, name, watched)
    held = await tracker.atry_reserve("s", 0.001, rates=RATES, ttl_sec=60)
    await tracker.arecord_unsettled(held, USAGE)
    await tracker.acharge_estimated(held)
    await tracker.abudget_refusal("s", RATES)
    assert len(threads) == 4 and not any(threads.values())


# --- the console (2.5, note D4) ---

STATIC_DIR = PROJECT_ROOT / "app" / "static"
CONSOLE = [STATIC_DIR / "access.js", STATIC_DIR / "console.js"]
ADMIN = {"name": "ops", "role": "admin", "auth_mode": "required", "csrf_token": "c"}


def test_the_console_matches_the_servers_block_prefix():
    assert f"const BLOCK_PREFIX = '{budget_store.BLOCK_PREFIX}';" in CONSOLE[0].read_text()


# Runs the console's own script against a page of blank elements.
HARNESS = """
const vm = require('vm');
const fs = require('fs');
const elements = {};
const element = () => {
  const classes = new Set();
  const node = {
    textContent: '', style: {}, dataset: {}, children: [], hidden: false, value: '', classes,
    classList: {
      toggle: (name, on) => { if (on) classes.add(name); else classes.delete(name); },
      add: (name) => classes.add(name), remove: (name) => classes.delete(name),
    },
    append: (...added) => node.children.push(...added),
    insertBefore: (added) => node.children.push(added),
  };
  return new Proxy(node, {
    get: (target, key) => (key in target ? target[key] : () => element()),
  });
};
const never = () => new Promise(() => {});
const context = vm.createContext({
  console, AbortController, DOMException, fetch: never, setInterval: () => 0, setTimeout: () => 0, clearTimeout: () => 0,
  window: { matchMedia: () => element(), addEventListener: () => {},
            location: { origin: '' } },
  document: {
    getElementById: (id) => (elements[id] ??= element()),
    querySelectorAll: () => [], createElement: element, addEventListener: () => {},
    fonts: { ready: never() },
  },
  navigator: {},
});
const [scripts, viewer, guard, budget] = JSON.parse(process.argv[1]);
for (const script of scripts) vm.runInContext(fs.readFileSync(script, 'utf8'), context);
Object.assign(context, { viewer, guard, budget });
vm.runInContext(
  `state = newState(viewer); state.budget = budget; state.session = budget.session_id;
   state.breaker = guard ? AccessView.refusalCause(guard.reason) : null; renderBudget();`,
  context);
const read = (id) => ({ text: elements[id].textContent, classes: [...elements[id].classes] });
console.log(JSON.stringify({
  breaker: vm.runInContext('state.breaker', context),
  note: read('c4-note'), meter: read('meter-text'), bar: read('meter-bar'),
}));
"""


def render(guard, viewer=ADMIN, **budget):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    status = {
        "session_id": "demo", "spent_gbp": 0.001, "reserved_gbp": 0, "remaining_gbp": 0.049,
        "cap_gbp": 0.05, "global_spent_gbp": 0.001, "global_cap_gbp": 0.5,
        "is_exceeded": False, "blocked_models": [], **budget,
    }
    result = subprocess.run(
        [node, "-e", HARNESS, json.dumps([[str(p) for p in CONSOLE], viewer, guard, status])],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


BLOCKED = ["gemini/gemini-3.5-flash-lite"]


def test_the_console_shows_a_block_as_a_block():
    reason = f"{budget_store.BLOCK_PREFIX} (cost over by £0.01). An operator must unblock it."
    shown = render({"stage": "BUDGET", "reason": reason}, blocked_models=BLOCKED)
    assert shown["breaker"] == "block"
    assert shown["note"]["text"] == (
        "Circuit breaker open: a model is blocked after a charge above its reservation."
        " Reset does not clear it. Blocked: gemini/gemini-3.5-flash-lite."
    )
    assert shown["note"]["classes"] == ["alert-text"]
    assert shown["meter"]["text"].endswith("· MODEL BLOCKED")
    assert "red" not in shown["bar"]["classes"]
    assert "cap" not in shown["note"]["text"].replace("Circuit", "")


@pytest.mark.parametrize("kind", [
    "session", "client daily", "client monthly", "global daily", "global monthly",
])
@pytest.mark.parametrize("reached", [True, False])
def test_the_console_names_the_cap_that_the_server_names(kind, reached):
    none = budget_store._Totals(0, 0, 0, (0, 0, 0))
    windows = [("session", "session"), ("client", "daily"), ("client", "monthly"),
               ("global", "daily"), ("global", "monthly")]
    position = budget_store._Position([
        budget_store._Limit(
            scope, window, "t", "k",
            budget_store._Totals(10 if reached else 9, 5, 0, (0, 0, 0))
            if kind in (scope, f"{scope} {window}") else none,
            10,
        )
        for scope, window in windows
    ], 80)
    reason = budget_store._cap_refusal(position, 5).message
    assert "is estimated spend" in reason and ("reached" in reason) == reached
    # Whatever the figures suggest: a tighter cap is not the cause.
    shown = render({"stage": "BUDGET", "reason": reason}, remaining_gbp=0.0)
    assert shown["breaker"] == kind and f"{kind} cap" in shown["note"]["text"]
    assert ("red" in shown["bar"]["classes"]) == (kind == "session")
    assert "BREAKER OPEN" in shown["meter"]["text"]


CLIENT = {**ADMIN, "name": "alice", "role": "client"}
CLIENT_BUDGET = {
    "global_spent_gbp": None, "global_cap_gbp": None, "blocked_models": None,
    "client_spent_gbp": 0.01, "client_reserved_gbp": 0, "client_cap_gbp": 0.1,
}


def test_the_console_guesses_no_cap_that_a_client_is_not_told():
    reason = budget_store.client_refusal("Budget cap: the global cap is reached.")
    shown = render({"stage": "BUDGET", "reason": reason}, CLIENT, **CLIENT_BUDGET)
    assert shown["breaker"] == "cap"
    assert shown["note"]["text"] == "Budget cap: the call was not made"
    assert "red" not in shown["bar"]["classes"] and "BREAKER OPEN" in shown["meter"]["text"]


def test_the_console_shows_a_client_a_block_without_its_model():
    reason = budget_store.client_refusal(
        f"{budget_store.BLOCK_PREFIX} (cost over by £0.01). An operator must unblock it."
    )
    shown = render({"stage": "BUDGET", "reason": reason}, CLIENT, **CLIENT_BUDGET)
    assert shown["breaker"] == "block"
    assert shown["note"]["text"] == (
        "Circuit breaker open: a model is blocked after a charge above its reservation."
        " Reset does not clear it."
    )
    assert shown["meter"]["text"].endswith("· MODEL BLOCKED")
    assert render(None, CLIENT, **CLIENT_BUDGET)["note"]["text"] == "Within budget"


def test_the_console_notes_a_block_while_no_breaker_is_open():
    assert render(None)["note"]["text"] == "Within budget"
    assert render(None, blocked_models=BLOCKED)["note"]["text"] == (
        "A model is blocked after a charge above its reservation."
        " Blocked: gemini/gemini-3.5-flash-lite."
    )
    assert render(None, blocked_models=BLOCKED, is_exceeded=True)["note"]["text"] == (
        "Budget cap reached"
    )


# --- the owner's live check (8.2), against fake services only ---


def load_check_script():
    spec = importlib.util.spec_from_file_location(
        "check_input_bound", PROJECT_ROOT / "scripts" / "check_input_bound.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("prompt_tokens,status", [(100, 0), (10**6, 1)])
async def test_the_bound_check_script(
    contract, server, monkeypatch, capsys, prompt_tokens, status
):
    server.body = contract.reply(text="hello")
    if contract is FakeGemini:
        server.body["usageMetadata"]["promptTokenCount"] = prompt_tokens
        server.body["usageMetadata"].pop("totalTokenCount", None)
    else:
        server.body["usage"] = {"prompt_tokens": prompt_tokens, "completion_tokens": 1}
    script = load_check_script()
    # Without --run nothing is sent or reserved.
    assert await asyncio.to_thread(script.main, []) == 0
    assert server.requests == [] and "Nothing was called" in capsys.readouterr().out
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "100")
    result = await asyncio.to_thread(script.main, ["--run"])
    output = capsys.readouterr().out
    assert result == status, output
    if status == 0:
        assert len(server.requests) == 4 and output.count("PASS") == 4
        assert budget_store.get_tracker().check_budget("bound-check").spent_gbp > 0
    else:
        # The first call over its bound is charged and blocks its model.
        assert "FAIL: prompt_tokens 1000000" in output and "NOT RUN: Budget: model blocked" in output
