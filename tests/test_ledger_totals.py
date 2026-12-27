"""Maintained usage totals (#59): what a reservation or a commit reads under the write
lock does not grow with the ledger, and stays exactly the sum of the usage rows.
"""

import json
import math
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from fractions import Fraction
from functools import partial

import pytest

from core import budget_store, storage
from core.config import PROJECT_ROOT
from core.schemas import TokenUsage
from storage_helpers import (
    RATES, V2_DUMP, between_batches, create_v1_database, dump, use_database, write_lock,
)

# 2025-12-30T00:00:00Z and 2026-01-01T00:00:00Z: a midnight and a month start.
MIDNIGHT = 1767052800.0
NEW_YEAR = 1767225600.0


CAPS = (
    "SESSION_BUDGET_CAP_GBP", "GLOBAL_DAILY_BUDGET_CAP_GBP", "CLIENT_DAILY_BUDGET_CAP_GBP",
    "GLOBAL_MONTHLY_BUDGET_CAP_GBP", "CLIENT_MONTHLY_BUDGET_CAP_GBP",
)


@pytest.fixture(autouse=True)
def roomy_caps(monkeypatch):
    """Caps far above what these tests spend: nothing is refused, no alert is raised."""
    for name in CAPS:
        monkeypatch.setenv(name, "1000")
    for name in ("GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP", "LEDGER_RETENTION_DAYS"):
        monkeypatch.delenv(name, raising=False)


def ledger(path):
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    storage.migrate_database(conn)
    return conn


def insert(conn, session_id="k:s", client_id="k", cost=1000, created_at=MIDNIGHT, **more):
    columns = {
        "session_id": session_id, "client_id": client_id, "prompt_tokens": 3,
        "candidates_tokens": 2, "thoughts_tokens": 1, "cost_nano": cost,
        "created_at": created_at, **more,
    }
    return conn.execute(
        f"INSERT INTO usage ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})",
        tuple(columns.values()),
    ).lastrowid


# --- T1: the day of a time ---


def test_day_number_matches_the_utc_day_in_python_and_sql(tmp_path):
    conn = ledger(tmp_path / "ledger.db")
    rng = random.Random(59)
    moments = [0.0, 1.0, 86399.0, 86400.0, *(rng.uniform(0, 4e9) for _ in range(200))]
    for edge in (86400.0, MIDNIGHT, NEW_YEAR):
        moments += [math.nextafter(edge, 0), edge, math.nextafter(edge, math.inf)]
    for moment in moments:
        (in_sql,) = conn.execute(f"SELECT {storage._DAY_SQL.format(t='?1')}", (moment,)).fetchone()
        expected = math.floor(Fraction(moment) / 86400)  # exact, no rounding
        assert storage._day_of(moment) == in_sql == expected, moment
        # The day a period starts on, as the budget computes it (datetime rounds a
        # time to whole microseconds, so only whole seconds are compared).
        if moment == int(moment):
            utc = datetime.fromtimestamp(moment, UTC)
            assert datetime(utc.year, utc.month, utc.day, tzinfo=UTC).timestamp() == in_sql * 86400
    conn.close()


# --- T25: a usage row cannot be replaced ---


def test_replacing_a_usage_row_is_refused_and_totals_stay_exact(tmp_path):
    conn = ledger(tmp_path / "ledger.db")
    row_id = insert(conn, cost=500)
    kept = conn.execute("SELECT * FROM usage_totals ORDER BY 1, 2, 3").fetchall()
    with pytest.raises(sqlite3.IntegrityError, match="usage rows cannot be replaced"):
        conn.execute(
            "INSERT OR REPLACE INTO usage (id, session_id, prompt_tokens, candidates_tokens,"
            " thoughts_tokens, cost_nano, created_at) VALUES (?, 'other', 0, 0, 0, 9, ?)",
            (row_id, MIDNIGHT),
        )
    assert conn.execute("SELECT session_id, cost_nano FROM usage").fetchall() == [("k:s", 500)]
    assert conn.execute("SELECT * FROM usage_totals ORDER BY 1, 2, 3").fetchall() == kept
    # Without a row to replace it is an insert, and is counted like one.
    conn.execute(
        "INSERT OR REPLACE INTO usage (id, session_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at) VALUES (?, 'other', 0, 0, 0, 9, ?)",
        (row_id + 100, MIDNIGHT),
    )
    assert storage.usage_totals_drift(conn) == []
    assert conn.execute(
        "SELECT cost_nano FROM usage_totals WHERE scope = 'global'"
    ).fetchall() == [(509,)]
    conn.close()


@pytest.mark.parametrize("statement", [
    "UPDATE OR REPLACE usage SET id = 2 WHERE id = 1",
    "UPDATE OR REPLACE usage SET rowid = 2 WHERE id = 1",
    "UPDATE OR REPLACE usage SET _rowid_ = 2 WHERE id = 1",
    "UPDATE usage SET id = 9 WHERE id = 1",
], ids=["id", "rowid", "_rowid_", "a free id"])
def test_the_id_of_a_usage_row_cannot_be_changed(tmp_path, statement):
    conn = ledger(tmp_path / "ledger.db")
    insert(conn, cost=500)
    insert(conn, cost=70)
    kept = conn.execute("SELECT * FROM usage").fetchall()
    with pytest.raises(sqlite3.IntegrityError, match="usage row ids cannot be changed"):
        conn.execute(statement)
    assert conn.execute("SELECT * FROM usage").fetchall() == kept
    assert storage.usage_totals_drift(conn) == []
    # Setting an id to what it is changes nothing, and other columns may change.
    conn.execute("UPDATE usage SET id = id, cost_nano = 71 WHERE id = 2")
    assert storage.usage_totals_drift(conn) == []
    conn.close()


# --- The oracle: the sums the ledger made before schema v6 ---


def oracle(conn, now, column, value="", since=None):
    """_totals as it was: the usage rows added up directly (storage.direct_totals),
    and the reservations as ever. Tokens are kept for sessions only (#59 D5).
    """
    spent, estimated, *tokens = storage.direct_totals(conn, column, value, since)
    if column != "session_id":
        tokens = [0, 0, 0]
    reserved, measured, unsettled = budget_store._reservation_totals(
        conn, now, column, value, since
    )
    return budget_store._Totals(
        spent + measured + unsettled, estimated + unsettled, reserved, tuple(tokens)
    )


def targets(conn, now):
    """Every total a cap reads: each session, each client today and this month, and
    the whole ledger today and this month.
    """
    sessions = [row[0] for row in conn.execute(
        "SELECT session_id FROM usage UNION SELECT session_id FROM reservations"
    )]
    clients = [row[0] for row in conn.execute(
        "SELECT client_id FROM usage WHERE client_id IS NOT NULL"
        " UNION SELECT client_id FROM reservations WHERE client_id IS NOT NULL"
    )]
    periods = (budget_store.day_start(now), storage.month_start(now))
    return (
        [("session_id", session, None) for session in sessions]
        + [("client_id", client, since) for client in clients for since in periods]
        + [(None, "", since) for since in periods]
    )


def assert_exact(path, now):
    conn = sqlite3.connect(path)
    try:
        assert storage.usage_totals_drift(conn) == []
        for column, value, since in targets(conn, now):
            found = budget_store._totals(conn, now, column, value, since)
            assert found == oracle(conn, now, column, value, since), (column, value, since)
    finally:
        conn.close()


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    found = Clock(MIDNIGHT - 4 * 3600)
    monkeypatch.setattr(time, "time", found)
    return found


def open_tracker(monkeypatch, path):
    use_database(monkeypatch, path)
    return budget_store.get_tracker()


def spend(rng):
    return TokenUsage(
        prompt_tokens=rng.randrange(1, 3000), candidates_tokens=rng.randrange(0, 600),
        thoughts_tokens=rng.randrange(0, 100),
        unconfirmed_output_tokens=rng.choice([0, 0, 0, 80]),
    )


SESSIONS = [f"{c}:{s}" if c else s for c in (None, "a", "b") for s in ("s0", "s1", "s2")]


# --- T2: random sequences of every operation ---


class Run:
    """One random sequence of ledger operations, on one tracker at a time."""

    def __init__(self, monkeypatch, tmp_path, clock, seed):
        self.monkeypatch, self.tmp_path, self.clock = monkeypatch, tmp_path, clock
        self.rng = random.Random(seed)
        self.path = tmp_path / "ledger-0.db"
        self.tracker = open_tracker(monkeypatch, self.path)
        self.pending: list[str] = []  # reservations left to expire
        self.copies = 0

    def reserve(self, amount=0.01, ttl=3600.0):
        found = self.tracker.reserve(
            self.rng.choice(SESSIONS), amount, rates=RATES, ttl_sec=ttl
        )
        assert found is not None
        return found

    def commit(self):
        self.tracker.commit(self.reserve(), spend(self.rng))

    def estimate(self):
        self.tracker.charge_estimated(self.reserve())

    def unsettled(self):
        held = self.reserve()
        self.tracker.record_unsettled(held, spend(self.rng))
        if self.rng.random() < 0.5:
            self.tracker.commit(held, spend(self.rng))
        else:
            self.tracker.release(held)

    def expire(self):
        self.pending.append(self.reserve(0.002, ttl=self.rng.uniform(1, 7200)))

    def late(self):
        if self.pending:
            held = self.pending.pop(self.rng.randrange(len(self.pending)))
            if self.rng.random() < 0.5:
                self.tracker.commit(held, spend(self.rng))
            else:
                self.tracker.charge_estimated(held)

    def reset(self):
        self.tracker.reset(self.rng.choice(SESSIONS))

    def reset_client(self):
        self.tracker.reset_client(self.rng.choice(["a", "b"]))

    def write_off(self):
        before = None if self.rng.random() < 0.5 else self.clock.now - self.rng.uniform(0, 86400)
        self.tracker.write_off_estimated(before=before, apply=self.rng.random() < 0.5)

    def prune(self):
        self.tracker.apply_retention(1)

    def legacy(self):
        """Rows as older code, an import or retention left them."""
        conn = sqlite3.connect(self.path)
        session = self.rng.choice(SESSIONS)
        client = session.split(":")[0] if ":" in session else None
        kind = self.rng.choice(["legacy", "summary", "written off", "clientless"])
        created = {"legacy": 0.0, "summary": storage.month_start(self.clock.now)}.get(
            kind, self.clock.now
        )
        conn.execute(
            "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
            " thoughts_tokens, cost_nano, created_at, summary, estimated, written_off_at)"
            " VALUES (?, ?, 5, 4, 3, ?, ?, ?, ?, ?)",
            (session, None if kind in ("legacy", "clientless") else client,
             self.rng.randrange(1, 10**6), created, int(kind == "summary"),
             int(kind == "written off"), self.clock.now if kind == "written off" else None),
        )
        conn.commit()
        conn.close()

    def advance(self):
        choice = self.rng.random()
        if choice < 0.1:  # just before the next midnight
            self.clock.now = math.nextafter((self.clock.now // 86400 + 1) * 86400, 0)
        elif choice < 0.2:
            self.clock.now = (self.clock.now // 86400 + 1) * 86400
        else:
            self.clock.now += self.rng.uniform(0, 3 * 3600)

    def round_trip(self):
        """Back up, close the tracker (restore needs the ledger to itself), restore
        into a new ledger and go on there.
        """
        self.copies += 1
        copy = self.tmp_path / f"copy-{self.copies}.bak"
        self.tracker.backup(copy)
        budget_store._tracker = None
        self.tracker = None
        self.path = self.tmp_path / f"ledger-{self.copies}.db"
        storage.restore_database(copy, self.path)
        self.tracker = open_tracker(self.monkeypatch, self.path)

    def reopen(self):
        budget_store._tracker = None
        self.tracker = open_tracker(self.monkeypatch, self.path)

    OPERATIONS = {
        "commit": 8, "estimate": 2, "unsettled": 2, "expire": 2, "late": 2, "reset": 1,
        "reset_client": 1, "write_off": 1, "prune": 1, "legacy": 1, "advance": 6,
        "round_trip": 0.2, "reopen": 0.3,
    }

    def step(self):
        names = list(self.OPERATIONS)
        name = self.rng.choices(names, weights=[self.OPERATIONS[n] for n in names])[0]
        getattr(self, name)()


@pytest.mark.parametrize("seed", range(5))
def test_totals_match_direct_sums_after_random_operations(tmp_path, monkeypatch, clock, seed):
    monkeypatch.setattr(storage, "RETENTION_BATCH_ROWS", 7)
    monkeypatch.setattr(storage, "RETENTION_PAUSE_SEC", 0)
    run = Run(monkeypatch, tmp_path, clock, seed)
    for number in range(300):
        if number == 150:
            # A backup after a reset holds totals with no rows left, until the next
            # prune, and must still restore.
            run.clock.now += 3 * 86400
            run.prune()
            assert storage_rows(run.path, "SELECT COUNT(*) FROM usage_totals WHERE rows = 0") == 0
            held = run.tracker.reserve("a:s0", 0.01, rates=RATES, ttl_sec=60)
            run.tracker.commit(held, spend(run.rng))
            run.tracker.reset_client("a")
            assert storage_rows(run.path, "SELECT COUNT(*) FROM usage_totals WHERE rows = 0") > 0
            run.round_trip()
        else:
            run.step()
        assert_exact(run.path, clock.now)
    assert clock.now > NEW_YEAR  # the sequence crossed a month end
    assert run.copies >= 1


def storage_rows(path, sql):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchone()[0]
    finally:
        conn.close()


# --- T3 to T6: fixed figures ---


@pytest.fixture
def figures(tmp_path):
    """One day's rows of each kind, a summary of the month and a legacy row."""
    path = tmp_path / "ledger.db"
    conn = ledger(path)
    december = storage.month_start(MIDNIGHT)
    insert(conn, "k:a", "k", 1000, MIDNIGHT + 60)
    insert(conn, "k:a", "k", 200, MIDNIGHT + 60, estimated=1)
    insert(conn, "k:a", "k", 50, MIDNIGHT + 60, estimated=1, written_off_at=MIDNIGHT + 99)
    insert(conn, "k:a", "k", 300, december, summary=1)
    insert(conn, "legacy", None, 7, 0.0)
    insert(conn, "bare", None, 400, MIDNIGHT + 30)
    conn.close()
    return path


def test_written_off_summary_and_legacy_rows_count_as_before(figures):
    now = MIDNIGHT + 3600
    today, month = budget_store.day_start(now), storage.month_start(now)
    conn = sqlite3.connect(figures)
    usage = budget_store._usage_totals
    # Written-off spend is not counted, its tokens are; the summary counts in its month.
    assert usage(conn, "session_id", "k:a") == (1500, 200, 12, 8, 4)
    assert usage(conn, "client_id", "k", today) == (1200, 200, 0, 0, 0)
    assert usage(conn, "client_id", "k", month) == (1500, 200, 0, 0, 0)
    # A row with no time (legacy) is in no period; one with no client only in the ledger's.
    assert usage(conn, None, "", today) == (1600, 200, 0, 0, 0)
    assert usage(conn, None, "", month) == (1900, 200, 0, 0, 0)
    assert usage(conn, None) == (1907, 200, 0, 0, 0)
    assert usage(conn, "session_id", "legacy") == (7, 0, 3, 2, 1)
    conn.close()
    assert_exact(figures, now)


def test_resets_move_spend_out_of_session_and_client_but_not_global(figures, monkeypatch, clock):
    clock.now = MIDNIGHT + 3600
    tracker = open_tracker(monkeypatch, figures)
    before = tracker.check_budget("k:a")
    assert (before.spent_gbp, before.client_daily_spent_gbp) == (1.5e-6, 1.2e-6)
    after = tracker.reset("k:a")
    assert (after.spent_gbp, after.client_daily_spent_gbp, after.client_monthly_spent_gbp) == (0, 0, 0)
    assert after.global_spent_gbp == before.global_spent_gbp == 1.6e-6
    assert_exact(figures, clock.now)
    tracker.reset("k:a")  # again: nothing is left to clear
    tracker.reset_client("k")
    assert tracker.check_budget("bare").global_monthly_spent_gbp == 1.9e-6
    assert_exact(figures, clock.now)


def test_a_settlement_at_midnight_counts_in_its_own_day(tmp_path, monkeypatch, clock):
    path = tmp_path / "ledger.db"
    tracker = open_tracker(monkeypatch, path)
    for moment in (math.nextafter(NEW_YEAR, 0), NEW_YEAR):
        clock.now = moment
        tracker.commit(tracker.reserve("k:m", 0.01, rates=RATES, ttl_sec=60), TokenUsage(
            prompt_tokens=1000, candidates_tokens=100))
    cost = storage_rows(path, "SELECT cost_nano FROM usage LIMIT 1")
    conn = sqlite3.connect(path)
    december_last = NEW_YEAR - 86400
    assert budget_store._usage_totals(conn, None, "", december_last)[0] == 2 * cost
    assert budget_store._usage_totals(conn, None, "", NEW_YEAR)[0] == cost
    assert budget_store._usage_totals(conn, "client_id", "k", storage.month_start(december_last))[0] == 2 * cost
    assert budget_store._usage_totals(conn, "client_id", "k", NEW_YEAR + 86400)[0] == 0
    conn.close()
    for now in (NEW_YEAR - 0.5, NEW_YEAR + 10):
        assert_exact(path, now)


def test_an_overflowing_total_is_refused_not_rounded(tmp_path):
    path = tmp_path / "ledger.db"
    conn = ledger(path)
    insert(conn, "k:a", "k", 10)
    kept = conn.execute("SELECT * FROM usage_totals ORDER BY 1, 2, 3").fetchall()
    for column in ("prompt_tokens", "cost_nano"):
        conn.execute("BEGIN")
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            for _ in range(2):  # 2 ** 63 is past SQLite's largest integer
                insert(conn, "k:a", "k", **{"cost": 0, column: 2**62} if column == "prompt_tokens"
                       else {"cost": 2**62})
        conn.execute("ROLLBACK")
        assert conn.execute("SELECT * FROM usage_totals ORDER BY 1, 2, 3").fetchall() == kept
        assert storage.usage_totals_drift(conn) == []
    conn.close()


# --- T7 to T9: failures and processes ---


class FailOnce(sqlite3.Connection):
    """Fails one statement, counted from each connection's first, then no more."""

    at = -1

    def execute(self, sql, parameters=()):
        self.count = getattr(self, "count", 0) + 1
        if self.count - 1 == FailOnce.at:
            FailOnce.at = -1
            raise sqlite3.OperationalError("database or disk is full")
        return super().execute(sql, parameters)


def test_an_error_in_a_settlement_leaves_totals_exact(tmp_path, monkeypatch):
    path = tmp_path / "ledger.db"
    tracker = open_tracker(monkeypatch, path)
    real = tracker._connect

    def failing():
        connection = sqlite3.connect(
            path, timeout=5, isolation_level=None, factory=FailOnce, check_same_thread=False
        )
        connection.execute(f"PRAGMA busy_timeout={budget_store.BUSY_TIMEOUT_MS}")
        return connection

    usage = TokenUsage(prompt_tokens=500, candidates_tokens=50, unconfirmed_output_tokens=20)
    operations = {
        "commit": lambda held: tracker.commit(held, usage),
        "charge_estimated": tracker.charge_estimated,
        "release": tracker.release,
        "reset": lambda held: tracker.reset("k:f"),
    }
    for name, operation in operations.items():
        failed = 0
        for position in range(60):
            held = tracker.reserve("k:f", 0.01, rates=RATES, ttl_sec=3600)
            tracker.record_unsettled(held, usage)  # a measured part, for release
            FailOnce.at = position
            monkeypatch.setattr(tracker, "_connect", failing)
            try:
                operation(held)
            except sqlite3.OperationalError as error:
                assert str(error) == "database or disk is full"  # commit retries once
            finally:
                monkeypatch.setattr(tracker, "_connect", real)
            fired = FailOnce.at == -1
            failed += fired
            FailOnce.at = -1
            assert_exact(path, time.time())
            if storage_rows(path, f"SELECT COUNT(*) FROM reservations WHERE id = '{held}'"):
                if name != "reset":
                    operation(held)  # once more, and it is settled exactly once
                else:
                    tracker.release(held)
            assert_exact(path, time.time())
            if not fired:
                break  # no statement this late
        assert failed > 3, name


CHILD = """
import os, sys, time
from core import budget_store
from core.schemas import ModelRates, TokenUsage
RATES = ModelRates(provider="gemini", model="gemini-3.5-flash-lite",
                   input_cost_per_1m_usd=0.30, output_cost_per_1m_usd=2.50, usd_to_gbp=0.80)
"""

KILLED = CHILD + """
tracker = budget_store.get_tracker()
held = tracker.reserve("k:kill", 0.01, rates=RATES, ttl_sec=3600)
real = budget_store._insert_usage

def stall(*args, **kwargs):
    real(*args, **kwargs)
    open(sys.argv[1], "w").close()  # rows written, transaction still open
    time.sleep(120)

budget_store._insert_usage = stall
tracker.commit(held, TokenUsage(prompt_tokens=100, candidates_tokens=10))
"""


def child(script, path, *args, **env):
    return subprocess.Popen(
        [sys.executable, "-c", script, *map(str, args)], cwd=PROJECT_ROOT,
        env={**os.environ, "SQLITE_DB_PATH": str(path), **env},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def test_a_killed_commit_leaves_totals_exact(tmp_path, monkeypatch):
    path, signal_file = tmp_path / "ledger.db", tmp_path / "inside"
    tracker = open_tracker(monkeypatch, path)
    tracker.commit(tracker.reserve("k:kill", 0.01, rates=RATES, ttl_sec=60),
                   TokenUsage(prompt_tokens=10))
    process = child(KILLED, path, signal_file)
    try:
        deadline = time.monotonic() + 60
        while not signal_file.exists():
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline
            time.sleep(0.01)
        process.send_signal(signal.SIGKILL)
    finally:
        process.kill()
        process.communicate(timeout=30)
    assert storage_rows(path, "PRAGMA integrity_check") == "ok"
    assert storage_rows(path, "SELECT COUNT(*) FROM usage") == 1
    [held] = [row[0] for row in sqlite3.connect(path).execute("SELECT id FROM reservations")]
    assert_exact(path, time.time())
    tracker.commit(held, TokenUsage(prompt_tokens=100, candidates_tokens=10))
    assert storage_rows(path, "SELECT COUNT(*) FROM usage") == 2
    assert_exact(path, time.time())


PAIRS = CHILD + """
import json
tracker = budget_store.get_tracker()
prefix, count = sys.argv[1], int(sys.argv[2])
done = 0
for number in range(count):
    try:
        held = tracker.reserve(f"{prefix}:{number % 5}", 0.001, rates=RATES, ttl_sec=600)
        tracker.commit(held, TokenUsage(prompt_tokens=100 + number, candidates_tokens=10))
        done += 1
    except Exception:
        pass
print(json.dumps(done))
"""

CHURN = CHILD + """
from core import storage
storage.RETENTION_BATCH_ROWS = 5
tracker = budget_store.get_tracker()
for _ in range(8):
    tracker.reset_client("a")
    tracker.apply_retention(1)
    time.sleep(0.02)
"""


def test_processes_writing_together_keep_totals_exact(tmp_path, monkeypatch):
    path = tmp_path / "ledger.db"
    open_tracker(monkeypatch, path)
    conn = sqlite3.connect(path)
    old = time.time() - 10 * 86400
    conn.executemany(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at) VALUES (?, ?, 1, 1, 1, ?, ?)",
        [(f"a:{n % 4}", "a", 1000 + n, old + n) for n in range(60)],
    )
    conn.commit()
    conn.close()
    writers = [child(PAIRS, path, prefix, 40) for prefix in ("a", "b", "c")]
    churn = child(CHURN, path)
    done = {}
    for prefix, process in zip(("a", "b", "c"), writers, strict=True):
        out, errors = process.communicate(timeout=120)
        assert process.returncode == 0, errors
        done[prefix] = int(out)
    _, errors = churn.communicate(timeout=120)
    assert churn.returncode == 0, errors
    for prefix, count in done.items():
        rows = storage_rows(path, "SELECT COUNT(*) FROM usage WHERE summary = 0 AND"
                            f" created_at > {old + 3600} AND session_id LIKE '{prefix}:%'")
        assert rows == count
    assert sum(done.values()) > 0
    assert storage_rows(path, "SELECT COUNT(*) FROM usage WHERE summary = 1") > 0
    assert_exact(path, time.time())


# --- T10 to T12: work under the lock does not grow with the ledger ---


def busy_ledger(path, rows):
    """`rows` usage rows of this month: one busy session and client, many others,
    summaries, estimated, written-off and cleared rows.
    """
    conn = ledger(path)
    now = time.time()
    start = max(storage.month_start(now), budget_store.day_start(now) - 86400)
    conn.execute("BEGIN")
    for number in range(rows):
        kind = number % 10
        session = "k:busy" if number % 2 else (f"k:s{number % 97}" if number % 3 else f"s{number % 89}")
        insert(
            conn, session, "k" if ":" in session else None, 1000 + number,
            storage.month_start(now) if kind == 4 else start + (number % 3600) * (now - start) / 3600,
            cleared=int(kind == 1), estimated=int(kind in (2, 3)), summary=int(kind == 4),
            written_off_at=now if kind == 3 else None,
        )
    conn.execute("COMMIT")
    conn.close()
    return path


def steps_of(tracker, action):
    """SQLite instructions between BEGIN and COMMIT of each transaction action makes."""
    real = tracker._connect
    found: list[int] = []

    def counting():
        connection = real()
        done = [0]

        def tick():
            done[0] += 1
            return 0

        def trace(sql):
            if sql.startswith("BEGIN"):
                done[0] = 0
            elif sql.startswith("COMMIT"):
                found.append(done[0] * 10)

        connection.set_progress_handler(tick, 10)
        connection.set_trace_callback(trace)
        return connection

    tracker._connect = counting
    try:
        action()
    finally:
        tracker._connect = real
    return found


def prepared(tracker, operation):
    """The operation on a reservation made beforehand, so only its own work counts."""
    usage = TokenUsage(prompt_tokens=300, candidates_tokens=40, unconfirmed_output_tokens=10)
    if operation == "reserve":
        return lambda: tracker.reserve("k:busy", 0.01, rates=RATES, ttl_sec=600)
    held = tracker.reserve("k:busy", 0.01, rates=RATES, ttl_sec=600)
    if operation == "release":
        tracker.record_unsettled(held, usage)
        return lambda: tracker.release(held)
    if operation == "record_unsettled":
        return lambda: tracker.record_unsettled(held, usage)
    if operation == "charge_estimated":
        return lambda: tracker.charge_estimated(held)
    return lambda: tracker.commit(held, usage)


@pytest.mark.parametrize(
    "operation", ["reserve", "commit", "charge_estimated", "record_unsettled", "release"]
)
def test_write_transactions_do_not_grow_with_the_ledger(tmp_path, monkeypatch, operation):
    largest = []
    for rows in (500, 8000):
        tracker = open_tracker(monkeypatch, busy_ledger(tmp_path / f"{rows}.db", rows))
        action = prepared(tracker, operation)
        [work] = steps_of(tracker, action)
        largest.append(work)
    # Before #59 a reservation read every row of the month: 16 times the work here.
    assert largest[1] <= 1.2 * largest[0], largest


class StatementLog(sqlite3.Connection):
    statements: list = []

    def execute(self, sql, parameters=()):
        StatementLog.statements.append((sql, parameters))
        return super().execute(sql, parameters)


def test_no_write_transaction_reads_the_usage_table(tmp_path, monkeypatch):
    path = busy_ledger(tmp_path / "ledger.db", 200)
    tracker = open_tracker(monkeypatch, path)

    def logged():
        connection = sqlite3.connect(
            path, timeout=5, isolation_level=None, factory=StatementLog
        )
        connection.execute(f"PRAGMA busy_timeout={budget_store.BUSY_TIMEOUT_MS}")
        return connection

    monkeypatch.setattr(tracker, "_connect", logged)
    StatementLog.statements = []
    held = tracker.reserve("k:busy", 0.01, rates=RATES, ttl_sec=600)
    tracker.commit(held, TokenUsage(prompt_tokens=300, candidates_tokens=40,
                                    unconfirmed_output_tokens=10))
    conn = sqlite3.connect(path)
    plans = []
    for sql, parameters in StatementLog.statements:
        if sql.split()[0].upper() in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            plans += [row[3] for row in conn.execute(f"EXPLAIN QUERY PLAN {sql}", parameters)]
    conn.close()
    assert any("usage_totals" in line for line in plans), plans
    for line in plans:
        words = line.split()
        if "usage" in words:  # only the guard's look-up of one id
            assert line.startswith("SEARCH usage USING INTEGER PRIMARY KEY"), line
        if "usage_totals" in words:
            assert "PRIMARY KEY" in line, line


def test_status_reads_do_not_grow_with_the_ledger(tmp_path, monkeypatch):
    largest = []
    for rows in (500, 8000):
        tracker = open_tracker(monkeypatch, busy_ledger(tmp_path / f"{rows}.db", rows))
        work = steps_of(tracker, partial(tracker.check_budget, "k:busy"))
        work += steps_of(tracker, partial(tracker.get_budget_limits, ["k"]))
        largest.append(sum(work))
    assert largest[1] <= 1.2 * largest[0], largest


# --- T13 to T15, T26: writers that never pause ---


WRITERS = CHILD + """
import json, sqlite3, threading
prefix, seconds, threads = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
tracker = budget_store.get_tracker()
lock = threading.Lock()
found = {"pairs": 0, "refused": 0, "failed": 0, "worst": 0.0, "committed": []}

def write(number):
    end = time.monotonic() + seconds
    count = 0
    while time.monotonic() < end:
        count += 1
        began = time.monotonic()
        try:
            held = tracker.reserve(f"{prefix}{number}:{count % 7}", 0.001, rates=RATES, ttl_sec=600)
        except sqlite3.OperationalError:
            with lock:
                found["refused"] += 1
            continue
        try:
            tracker.commit(held, TokenUsage(prompt_tokens=100, candidates_tokens=10))
        except sqlite3.OperationalError:
            with lock:
                found["failed"] += 1
            continue
        with lock:
            found["pairs"] += 1
            found["committed"].append(held)
            found["worst"] = max(found["worst"], time.monotonic() - began)

workers = [threading.Thread(target=write, args=(n,)) for n in range(threads)]
for worker in workers:
    worker.start()
for worker in workers:
    worker.join()
print(json.dumps(found))
"""


def collect(processes):
    found = []
    for process in processes:
        out, errors = process.communicate(timeout=120)
        assert process.returncode == 0, errors
        found.append(json.loads(out))
    return found


def assert_all_recorded(path, results):
    """Every committed call has its row, and no reservation is left of it."""
    committed = [held for result in results for held in result["committed"]]
    assert committed
    conn = sqlite3.connect(path)
    try:
        marks = ",".join("?" * len(committed))
        left = conn.execute(f"SELECT COUNT(*) FROM reservations WHERE id IN ({marks})", committed)
        assert left.fetchone() == (0,)
    finally:
        conn.close()


def test_writers_that_never_pause_lose_no_commit(tmp_path, monkeypatch):
    path = busy_ledger(tmp_path / "ledger.db", 5000)
    before = storage_rows(path, "SELECT COUNT(*) FROM usage")
    results = collect([child(WRITERS, path, prefix, 3, 2) for prefix in ("p", "q")])
    for result in results:
        assert (result["refused"], result["failed"]) == (0, 0), result
        assert result["worst"] < budget_store.BUSY_TIMEOUT_MS / 1000, result
    pairs = sum(result["pairs"] for result in results)
    assert storage_rows(path, "SELECT COUNT(*) FROM usage") == before + pairs
    assert_all_recorded(path, results)
    assert_exact(path, time.time())


def test_a_write_gives_up_after_the_busy_timeout(tmp_path, monkeypatch):
    path = tmp_path / "ledger.db"
    tracker = open_tracker(monkeypatch, path)
    monkeypatch.setattr(budget_store, "BUSY_TIMEOUT_MS", 300)
    with write_lock(path):
        began = time.monotonic()
        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            tracker.reserve("k:w", 0.01, rates=RATES, ttl_sec=60)
        waited = time.monotonic() - began
    assert 0.3 <= waited < 3, waited
    # The connection's own timeout is put back once the lock is held or given up.
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA busy_timeout = 1234")
    with write_lock(path), pytest.raises(sqlite3.OperationalError, match="locked"):
        storage.begin_immediate(conn, 0.05)
    assert conn.execute("PRAGMA busy_timeout").fetchone() == (1234,) and not conn.in_transaction
    assert storage.begin_immediate(conn, 0.05)
    assert conn.execute("PRAGMA busy_timeout").fetchone() == (1234,) and conn.in_transaction
    conn.execute("ROLLBACK")
    conn.close()


def test_a_write_gets_in_beside_a_writer_that_hardly_rests(tmp_path, monkeypatch):
    """The lock is free for 3 ms in every 33: SQLite's own waiters mostly miss that."""
    path = tmp_path / "ledger.db"
    tracker = open_tracker(monkeypatch, path)
    stop, writes = threading.Event(), []

    def write():
        conn = sqlite3.connect(path, timeout=30, isolation_level=None)
        while not stop.is_set():
            conn.execute("BEGIN IMMEDIATE")
            time.sleep(0.03)
            conn.execute("COMMIT")
            writes.append(None)
            time.sleep(0.003)
        conn.close()

    writer = threading.Thread(target=write)
    writer.start()
    try:
        while len(writes) < 2:
            time.sleep(0.01)
        began = len(writes)
        for _ in range(20):
            held = tracker.reserve("k:busy", 0.01, rates=RATES, ttl_sec=60)
            tracker.commit(held, TokenUsage(prompt_tokens=100))
        # Forty transactions in the writer's gaps: measured, 1 or 2 of its own went by
        # meanwhile. SQLite's back-off misses most gaps and lets many more go by.
        assert len(writes) - began < 20, len(writes) - began
    finally:
        stop.set()
        writer.join(timeout=60)
    assert storage_rows(path, "SELECT COUNT(*) FROM usage") == 20
    assert_exact(path, time.time())


REPAIR = CHILD + """
from core import budget_store
budget_store.get_tracker()  # opens, and repairs the totals
print("opened")
"""


def test_a_repair_succeeds_beside_writers_that_never_pause(tmp_path, monkeypatch):
    path = busy_ledger(tmp_path / "ledger.db", 2000)
    open_tracker(monkeypatch, path)
    writers = [child(WRITERS, path, prefix, 4, 2) for prefix in ("p", "q")]
    try:
        scale = max(1.0, float(os.environ.get("AGENTGUARD_CI_TIMING_SCALE", "1")))
        deadline = time.monotonic() + 30.0 * scale
        while (
            storage_rows(path, "SELECT COUNT(*) FROM usage WHERE session_id LIKE 'p%'") < 5
            or storage_rows(path, "SELECT COUNT(*) FROM usage WHERE session_id LIKE 'q%'") < 5
        ):
            assert time.monotonic() < deadline, "writers did not both start recording in time"
            time.sleep(0.01)
        conn = sqlite3.connect(path, isolation_level=None)
        storage.begin_immediate(conn, 30)
        conn.execute("DROP TRIGGER usage_totals_insert")  # rows now go uncounted
        conn.execute("COMMIT")
        conn.close()
        time.sleep(0.3)
        assert storage.usage_totals_drift(sqlite3.connect(path)) != []
        repair = child(REPAIR, path)
        out, errors = repair.communicate(timeout=storage.MIGRATE_LOCK_WAIT_SEC + 30)
        assert repair.returncode == 0 and out.strip() == "opened", errors
        assert "usage totals cannot be trusted" in errors
    finally:
        results = collect(writers)
    for result in results:
        assert (result["refused"], result["failed"]) == (0, 0), result
    assert_all_recorded(path, results)
    assert_exact(path, time.time())


# --- Totals with no rows left (#92) ---


EMPTY = "SELECT COUNT(*) FROM usage_totals WHERE rows = 0"


def emptied(path, sessions=8):
    """A ledger of `sessions` sessions of client k, all reset: every key of theirs is
    empty. One more session is not.
    """
    conn = ledger(path)
    for number in range(sessions):
        insert(conn, f"k:{number}", "k", 100, time.time())
    insert(conn, "kept", None, 5, time.time())
    conn.execute("UPDATE usage SET cleared = 1 WHERE client_id = 'k'")
    conn.close()
    assert storage_rows(path, EMPTY) == sessions + 1  # and the client's day
    return path


def prune(path):
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        return storage.apply_retention(conn, 1)
    finally:
        conn.close()


def test_a_prune_deletes_only_totals_with_nothing_in_them(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "RETENTION_BATCH_ROWS", 3)
    monkeypatch.setattr(storage, "RETENTION_PAUSE_SEC", 0)
    path = emptied(tmp_path / "ledger.db")
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("UPDATE usage_totals SET prompt_tokens = 4 WHERE target = 'k:5'")  # drift
    kept = conn.execute("SELECT * FROM usage_totals WHERE rows != 0 ORDER BY 1, 2, 3").fetchall()
    assert prune(path).usage_pruned == 0
    assert conn.execute(
        "SELECT * FROM usage_totals WHERE rows != 0 ORDER BY 1, 2, 3").fetchall() == kept
    assert conn.execute("SELECT target FROM usage_totals WHERE rows = 0").fetchall() == [("k:5",)]
    [(key, _, expected)] = storage.usage_totals_drift(conn)
    assert key == ("session", "k:5", -1) and expected is None
    conn.close()


def test_a_total_used_again_before_its_deletion_is_kept(tmp_path, monkeypatch):
    path = emptied(tmp_path / "ledger.db")
    writer = sqlite3.connect(path, isolation_level=None)
    used = []

    def call(stop):  # the keys have been read, and nothing holds the lock
        used.append(insert(writer, "k:3", "k", 70, time.time()))

    monkeypatch.setattr(storage, "_let_writers_in", call)
    prune(path)
    writer.close()
    assert len(used) == 1 and storage_rows(path, EMPTY) == 0
    assert storage_rows(path, "SELECT cost_nano FROM usage_totals WHERE target = 'k:3'") == 70
    assert_exact(path, time.time())


def test_deleting_empty_totals_is_bounded_work_in_each_transaction(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "RETENTION_BATCH_ROWS", 20)
    monkeypatch.setattr(storage, "RETENTION_PAUSE_SEC", 0)
    largest = []
    for sessions in (200, 2000):
        path = emptied(tmp_path / f"{sessions}.db", sessions)
        tracker = open_tracker(monkeypatch, path)
        work = steps_of(tracker, partial(tracker.apply_retention, 1))
        assert storage_rows(path, EMPTY) == 0 and len(work) >= sessions / 20
        largest.append(max(work))
    assert largest[1] <= 1.5 * largest[0], largest


def test_a_rebuild_leaves_no_empty_total(tmp_path):
    path = emptied(tmp_path / "ledger.db")
    conn = sqlite3.connect(path, isolation_level=None)
    storage.repair_usage_totals(conn)
    conn.close()
    assert storage_rows(path, EMPTY) == 0
    assert_exact(path, time.time())


# --- Resets in several transactions (#92) ---


def spender(path, rows=10):
    """`rows` rows of session k:a, one cleared row, others of its client and of nobody."""
    conn = ledger(path)
    for number in range(rows):
        insert(conn, "k:a", "k", 100 + number, MIDNIGHT + number, estimated=number % 2)
    insert(conn, "k:a", "k", 9, MIDNIGHT, cleared=1)
    insert(conn, "other", None, 1000, MIDNIGHT)
    conn.close()
    return path


def reset(tracker, operation):
    return tracker.reset("k:a") if operation == "reset" else tracker.reset_client("k")


def uncleared(path):
    return storage_rows(path, "SELECT COUNT(*) FROM usage WHERE client_id = 'k' AND cleared = 0")


RESETS = pytest.mark.parametrize("operation", ["reset", "reset_client"])


@RESETS
def test_a_reset_in_batches_ends_as_one_transaction_would(tmp_path, monkeypatch, clock, operation):
    clock.now = MIDNIGHT + 3600
    found, pauses = [], []
    for batch in (5000, 3):
        path = busy_ledger(tmp_path / f"{batch}.db", 200)
        tracker = open_tracker(monkeypatch, path)
        tracker.set_session_cap("k:busy", 0.5)
        held = tracker.reserve("k:busy", 0.01, rates=RATES, ttl_sec=60)
        conn = sqlite3.connect(path, isolation_level=None)
        conn.execute("UPDATE reservations SET expires_at = 1, id = 'held' WHERE id = ?", (held,))
        conn.execute("INSERT INTO budget_alerts VALUES ('session', 'k:busy', 'session', '', 80, 1)")
        conn.close()
        between_batches(monkeypatch, lambda: pauses.append(None), batch=batch)
        status = tracker.reset("k:busy") if operation == "reset" else tracker.reset_client("k")
        assert_exact(path, clock.now)
        found.append((status, storage_dump(path)))
    assert len(pauses) > 20  # all of them in the second run
    assert found[0] == found[1]


def storage_dump(path):
    """The ledger's content, without when it was made."""
    return [line for line in dump(path) if '"schema_migrations"' not in line]


@RESETS
def test_a_small_reset_is_one_transaction(tmp_path, monkeypatch, operation):
    tracker = open_tracker(monkeypatch, spender(tmp_path / "ledger.db", rows=10))
    between_batches(monkeypatch, lambda: pytest.fail("paused"), batch=11)
    assert len(steps_of(tracker, partial(reset, tracker, operation))) == 1
    assert uncleared(tmp_path / "ledger.db") == 0


@RESETS
def test_a_call_settled_between_batches_stays_counted(tmp_path, monkeypatch, operation):
    path = spender(tmp_path / "ledger.db")
    tracker = open_tracker(monkeypatch, path)
    costs = []

    def call():
        held = tracker.reserve("k:a", 0.01, rates=RATES, ttl_sec=60)
        costs.append(tracker.commit(held, TokenUsage(prompt_tokens=100)).cost_gbp)

    between_batches(monkeypatch, call)
    reset(tracker, operation)
    assert len(costs) == 3  # 10 rows, 3 at a time
    status = tracker.check_budget("k:a")
    assert budget_store.to_nano(status.spent_gbp) == budget_store.to_nano(sum(costs))
    assert status.client_daily_spent_gbp == status.spent_gbp
    assert_exact(path, time.time())


def fold_once(path):
    """An action for between_batches: the first time, prune every old row."""
    newest = []

    def prune():
        if newest:
            return
        newest.append(storage_rows(path, "SELECT MAX(id) FROM usage"))
        conn = sqlite3.connect(path, isolation_level=None)
        assert storage.apply_retention(conn, 1).usage_pruned > 0
        conn.close()

    return prune, newest


def test_a_prune_between_batches_hides_nothing_from_a_reset(tmp_path, monkeypatch):
    path = spender(tmp_path / "ledger.db")
    tracker = open_tracker(monkeypatch, path)
    prune, newest = fold_once(path)
    between_batches(monkeypatch, prune)
    tracker.reset_client("k")
    # What was left had moved to summaries newer than the reset's first transaction.
    assert storage_rows(path, f"SELECT COUNT(*) FROM usage WHERE id > {newest[0]}"
                              " AND summary = 1 AND client_id = 'k' AND cleared = 1") > 0
    assert uncleared(path) == 0 and tracker.check_budget("k:a").spent_gbp == 0
    assert_exact(path, time.time())


@RESETS
def test_a_reset_that_fails_between_batches_can_be_finished(
    tmp_path, monkeypatch, caplog, operation
):
    path = spender(tmp_path / "ledger.db")
    tracker = open_tracker(monkeypatch, path)
    tracker.set_session_cap("k:a", 0.5)

    def fail():
        raise OSError("disk full")

    between_batches(monkeypatch, fail)
    with pytest.raises(budget_store.PartialReset) as stopped:
        reset(tracker, operation)
    assert stopped.value.rows == 3 and isinstance(stopped.value.__cause__, OSError)
    assert "stopped after 3 usage rows were cleared (OSError): run it again" in caplog.text
    assert uncleared(path) == 7
    assert tracker.check_budget("k:a").cap_gbp == 0.5  # until the reset is complete
    assert_exact(path, time.time())
    between_batches(monkeypatch, lambda: None)
    reset(tracker, operation)
    assert uncleared(path) == 0 and tracker.check_budget("k:a").cap_gbp == 1000
    assert_exact(path, time.time())


STALLED_RESET = CHILD + """
from core import storage

def stall():
    open(sys.argv[1], "w").close()
    time.sleep(120)

storage.BULK_BATCH_ROWS = 3
storage._bulk_pause = stall
budget_store.get_tracker().reset_client("k")
"""


def test_a_reset_killed_between_batches_can_be_finished(tmp_path, monkeypatch):
    path, signal_file = spender(tmp_path / "ledger.db"), tmp_path / "between"
    tracker = open_tracker(monkeypatch, path)
    process = child(STALLED_RESET, path, signal_file)
    try:
        deadline = time.monotonic() + 60
        while not signal_file.exists():
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.01)
    finally:
        process.kill()
        process.communicate(timeout=30)
    assert uncleared(path) == 7
    assert_exact(path, time.time())
    tracker.reset_client("k")
    assert uncleared(path) == 0
    assert_exact(path, time.time())


@pytest.mark.parametrize("operation", ["reset", "reset_client", "write_off"])
def test_batched_transactions_do_not_grow_with_the_rows(tmp_path, monkeypatch, operation):
    between_batches(monkeypatch, lambda: None, batch=40)
    largest = []
    for rows in (1000, 8000):
        tracker = open_tracker(monkeypatch, busy_ledger(tmp_path / f"{rows}.db", rows))
        work = steps_of(tracker, {
            "reset": partial(tracker.reset, "k:busy"),
            "reset_client": partial(tracker.reset_client, "k"),
            "write_off": partial(tracker.write_off_estimated, apply=True),
        }[operation])
        assert len(work) > rows / 10 / 40
        largest.append(max(work))
    assert largest[1] <= 1.5 * largest[0], largest


def test_a_reservation_settled_between_batches_stays_cleared(tmp_path, monkeypatch):
    path = spender(tmp_path / "ledger.db")
    tracker = open_tracker(monkeypatch, path)
    late = [tracker.reserve("k:a", 0.01, rates=RATES, ttl_sec=0.001)]
    time.sleep(0.01)  # it has expired: spend from before the reset

    def settle():
        if late:
            tracker.commit(late.pop(), TokenUsage(prompt_tokens=100))

    between_batches(monkeypatch, settle)
    assert tracker.reset("k:a").spent_gbp == 0 and not late
    assert tracker.check_budget("k:a").spent_gbp == 0
    assert_exact(path, time.time())


def test_a_waiting_call_gets_the_lock_between_batches(tmp_path, monkeypatch):
    path = spender(tmp_path / "ledger.db", rows=40)
    tracker = open_tracker(monkeypatch, path)
    monkeypatch.setattr(storage, "BULK_BATCH_ROWS", 1)  # with the product's own pause
    real, batches, holding = tracker._transaction, [], threading.Event()
    clearing = threading.Thread(target=tracker.reset, args=("k:a",))

    def slow(mode="IMMEDIATE"):
        @contextmanager
        def transaction():
            with real(mode) as db:
                if threading.current_thread() is clearing:
                    batches.append(None)
                    holding.set()
                    time.sleep(0.03)
                yield db

        return transaction()

    monkeypatch.setattr(tracker, "_transaction", slow)
    clearing.start()
    assert holding.wait(10)
    held = tracker.reserve("w", 0.01, rates=RATES, ttl_sec=60)
    admitted = len(batches)
    tracker.commit(held, TokenUsage(prompt_tokens=100))
    clearing.join(timeout=60)
    assert len(batches) == 41 and admitted <= 10, (admitted, len(batches))
    assert_exact(path, time.time())


# --- The check-totals command (#92) ---


def check_totals(path, *options):
    return subprocess.run(
        [sys.executable, "-m", "core.storage", "check-totals", "--db", str(path), *options],
        cwd=PROJECT_ROOT, env=os.environ, capture_output=True, text=True, timeout=60,
    )


def test_check_totals_on_an_exact_ledger_changes_nothing(figures):
    before = dump(figures)
    result = check_totals(figures)
    assert (result.returncode, result.stdout) == (0, "Usage totals are exact.\n"), result.stderr
    assert dump(figures) == before


BROKEN = {
    "drift": (
        ["UPDATE usage_totals SET cost_nano = cost_nano + 5 WHERE scope = 'session' AND target = 'k:a'"],
        "session k:a: cost_nano 1505, expected 1500",
    ),
    "missing trigger": (
        ["DROP TRIGGER usage_totals_insert",
         "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
         " cost_nano) VALUES ('uncounted', 1, 1, 1, 40)"],
        "session uncounted: cost_nano missing, expected 40",
    ),
    "altered trigger": (
        ["DROP TRIGGER usage_no_rekey",
         storage._USAGE_TRIGGERS["usage_no_rekey"].replace("cannot be changed", "may not")],
        "usage_no_rekey was altered",
    ),
    "missing table": (
        [*(f"DROP TRIGGER {name}" for name in storage._USAGE_TRIGGERS), "DROP TABLE usage_totals"],
        "usage_totals is missing",
    ),
}


@pytest.fixture(params=list(BROKEN))
def broken(request, figures):
    """A ledger whose totals cannot be trusted, and what the check must say of it."""
    statements, message = BROKEN[request.param]
    conn = sqlite3.connect(figures, isolation_level=None)
    for statement in statements:
        conn.execute(statement)
    conn.close()
    return figures, message


def test_check_totals_reports_a_problem_and_changes_nothing(broken):
    path, message = broken
    before = dump(path)
    result = check_totals(path)
    assert result.returncode == 3, result.stderr
    assert message in result.stdout and "--repair" in result.stdout
    assert "stop the servers first" in result.stdout
    assert dump(path) == before


def test_check_totals_repairs_a_problem(broken):
    path, message = broken
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT * FROM usage").fetchall()
    result = check_totals(path, "--repair")
    assert result.returncode == 0, result.stderr
    assert message in result.stdout and "Repaired:" in result.stdout
    assert conn.execute("SELECT * FROM usage").fetchall() == rows
    assert storage.check_usage_totals(conn) == ([], [])
    conn.close()
    assert check_totals(path).stdout == "Usage totals are exact.\n"


def test_a_repair_prints_the_problem_before_it_logs_the_repair(broken):
    path, message = broken
    result = subprocess.run(
        [sys.executable, "-m", "core.storage", "check-totals", "--repair", "--db", str(path)],
        cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
    )
    steps = [message, "were added up again", "Repaired:"]
    places = [result.stdout.find(step) for step in steps]
    assert -1 not in places and places == sorted(places), result.stdout


def test_repairing_an_exact_ledger_needs_no_write_lock(figures):
    with write_lock(figures):
        result = check_totals(figures, "--repair")
    assert (result.returncode, result.stdout) == (0, "Usage totals are exact.\n"), result.stderr


def test_check_totals_sees_no_drift_beside_a_writer(figures, monkeypatch):
    """The totals and the rows are read by two statements: a call that commits between
    them must not look like drift.
    """
    writer = sqlite3.connect(figures, isolation_level=None)
    written = []

    class Slow(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if sql == storage._EXPECTED_TOTALS:
                written.append(insert(writer, "k:a", "k", 5))
            return super().execute(sql, parameters)

    conn = sqlite3.connect(figures, isolation_level=None, factory=Slow)
    for _ in range(3):
        assert storage.check_usage_totals(conn) == ([], [])
    assert len(written) == 3 and not conn.in_transaction
    conn.close()
    writer.close()
    assert_exact(figures, MIDNIGHT + 3600)


def test_a_repair_refuses_a_row_that_is_not_whole(figures):
    conn = sqlite3.connect(figures, isolation_level=None)
    for name in storage._USAGE_TRIGGERS:
        conn.execute(f"DROP TRIGGER {name}")
    conn.execute("UPDATE usage SET cost_nano = 0.5 WHERE id = 3")
    conn.close()
    before = dump(figures)
    result = check_totals(figures, "--repair")
    assert result.returncode == 1 and "usage row 3 holds a non-integer amount" in result.stderr
    assert dump(figures) == before


@pytest.mark.parametrize("case", ["old schema", "mistyped path"])
def test_check_totals_refuses_what_is_no_current_ledger(tmp_path, case):
    path = tmp_path / "ledger.db"
    if case == "old schema":
        create_v1_database(path, V2_DUMP)
        before = dump(path)
    result = check_totals(path, "--repair")
    assert result.returncode == 1, result.stdout
    if case == "old schema":
        assert f"needs schema version {storage.CURRENT_SCHEMA_VERSION}" in result.stderr
        assert dump(path) == before
    else:
        assert "does not exist" in result.stderr and not list(tmp_path.glob("ledger.db*"))


# --- T16: the scale script (#59), run small ---


def test_the_scale_script_runs_small_and_reports_no_loss(tmp_path):
    process = subprocess.run(
        [sys.executable, "scripts/measure_ledger_scale.py", str(tmp_path / "scale"),
         "--rows", "2000", "--seconds", "2", "--processes", "2", "--threads", "2",
         "--runs", "1", "--json"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )
    assert process.returncode == 0, process.stderr
    found = json.loads(process.stdout)
    assert (found["lost"], found["drift"], found["errors"]) == (0, 0, 0), found
    assert found["ok"] is True
    assert [size["rows"] for size in found["steps"]] == [0, 2000]
    [run] = found["runs"]
    assert run["pairs"] > 0 and run["oracle"] is True


def test_the_scale_script_checks_the_totals_of_sessions(tmp_path):
    """Wrong tokens of one session of the run: no client or global total shows them."""
    repo = tmp_path / "checkout"
    shutil.copytree(PROJECT_ROOT / "core", repo / "core",
                    ignore=shutil.ignore_patterns("__pycache__"))
    with (repo / "core" / "budget_store.py").open("a") as code:
        code.write(
            "\n\n_sound = _usage_totals\n\n\n"
            "def _usage_totals(db, column, value='', since=None):\n"
            "    found = _sound(db, column, value, since)\n"
            "    if column == 'session_id' and value.startswith('load:') and value.endswith('n3'):\n"
            "        return (*found[:2], found[2] + 1, *found[3:])\n"
            "    return found\n"
        )
    process = subprocess.run(
        [sys.executable, "scripts/measure_ledger_scale.py", str(tmp_path / "scale"),
         "--repo", str(repo), "--rows", "0", "--seconds", "2", "--processes", "1",
         "--threads", "1", "--runs", "1", "--json"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )
    assert process.returncode == 1, process.stderr
    found = json.loads(process.stdout)
    assert (found["lost"], found["drift"], found["errors"]) == (0, 0, 0), found
    [run] = found["runs"]
    assert found["ok"] is False and run["oracle"] is False and run["cpu_sec"] > 0


def test_the_scale_script_fails_when_a_writer_thread_dies(tmp_path):
    """An error that is not a counted refusal ends the thread: its partial results
    are not a sound run, with or without --strict.
    """
    repo = tmp_path / "checkout"
    shutil.copytree(PROJECT_ROOT / "core", repo / "core",
                    ignore=shutil.ignore_patterns("__pycache__"))
    with (repo / "core" / "budget_store.py").open("a") as code:
        code.write(
            "\n\n_sound = SessionBudgetTracker.try_reserve\n\n\n"
            "def _broken(self, session_id, *args, **kwargs):\n"
            "    if session_id.startswith('load:') and session_id.endswith('t0n3'):\n"
            "        raise ValueError('broken on purpose')\n"
            "    return _sound(self, session_id, *args, **kwargs)\n\n\n"
            "SessionBudgetTracker.try_reserve = _broken\n"
        )
    process = subprocess.run(
        [sys.executable, "scripts/measure_ledger_scale.py", str(tmp_path / "scale"),
         "--repo", str(repo), "--rows", "0", "--seconds", "2", "--processes", "1",
         "--threads", "2", "--runs", "1", "--json"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=600,
    )
    assert process.returncode == 1, process.stderr
    assert "a writer thread ended: ValueError: broken on purpose" in process.stderr
    found = json.loads(process.stdout)
    # Nothing else is wrong: only the error fails the run.
    assert (found["lost"], found["drift"], found["errors"]) == (0, 0, 1), found
    assert found["ok"] is False
    [run] = found["runs"]
    assert run["pairs"] > 0 and run["error_messages"] == ["ValueError: broken on purpose"]
