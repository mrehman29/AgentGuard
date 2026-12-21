"""Maintained usage totals (#59): what a reservation or a commit reads under the write
lock does not grow with the ledger, and stays exactly the sum of the usage rows.
"""

import math
import random
import sqlite3
from datetime import UTC, datetime
from fractions import Fraction

import pytest

from core import storage

# 2025-12-30T00:00:00Z and 2026-01-01T00:00:00Z: a midnight and a month start.
MIDNIGHT = 1767052800.0
NEW_YEAR = 1767225600.0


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
