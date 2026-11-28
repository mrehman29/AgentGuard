"""Spend accounting that cannot silently under-count (#38). No live model calls."""

import asyncio
import logging
import math
import os
import random
import sqlite3
import subprocess
import sys
import time
from fractions import Fraction
from types import SimpleNamespace

import anyio
import httpx2
import pytest

from core import budget_store, config, guard_core, metering, storage
from core.config import PROJECT_ROOT
from core.providers import ModelError, ToolSpec, gemini, get_provider, openai
from core.schemas import CommitCancelled, Decision, ModelRates, OwaspVerdict, TokenUsage
from storage_helpers import (
    RATES, USAGE, V1_DUMP, V2_DUMP, Gate, create_v1_database, dump, query, reserve,
    use_database,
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
    ticks = iter(range(1000))
    monkeypatch.setattr(budget_store.time, "time", lambda: now - step / 2 + step * next(ticks))
    for _ in range(3):
        status = tracker.check_budget("k:s")
        # Live or spend: never both, never neither.
        assert status.spent_gbp + status.reserved_gbp == 0.001
        assert status.client_spent_gbp + status.client_reserved_gbp == 0.001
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
