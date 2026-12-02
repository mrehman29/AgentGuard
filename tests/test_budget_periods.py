"""Budget periods (#39): UTC daily and monthly windows for global and client caps.

A real ledger in a temporary directory. The ledger's clock is replaced, so that a
day or a month can pass within a test.
"""

import sqlite3
import threading
import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from core import budget_store, config, storage
from core.config import ConfigError, NANO_PER_GBP
from core.schemas import TokenUsage
from storage_helpers import RATES, reserve, use_database

PERIOD_SETTINGS = (
    "SESSION_BUDGET_CAP_GBP", "GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP",
    "GLOBAL_DAILY_BUDGET_CAP_GBP", "GLOBAL_MONTHLY_BUDGET_CAP_GBP",
    "CLIENT_DAILY_BUDGET_CAP_GBP", "CLIENT_MONTHLY_BUDGET_CAP_GBP",
    "BUDGET_ALERT_THRESHOLD_PCT", "LEDGER_RETENTION_DAYS",
)
USAGE = TokenUsage(prompt_tokens=400, candidates_tokens=60)
COST = config.token_cost_gbp(RATES, 400, 60)  # 0.000216 GBP


def at(text: str) -> float:
    return datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp()


class Clock:
    def __init__(self, start: str) -> None:
        self.now = at(start)

    def __call__(self) -> float:
        return self.now

    def set(self, text: str) -> None:
        self.now = at(text)


@pytest.fixture(autouse=True)
def database(monkeypatch, tmp_path):
    for name in PERIOD_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("CLIENT_MONTHLY_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "100")
    monkeypatch.setenv("BUDGET_ALERT_THRESHOLD_PCT", "0")
    monkeypatch.setattr(storage, "RETENTION_PAUSE_SEC", 0)
    path = tmp_path / "ledger.db"
    use_database(monkeypatch, path)
    return path


@pytest.fixture
def clock(monkeypatch):
    found = Clock("2026-12-02T12:00:00")
    monkeypatch.setattr(budget_store, "time", SimpleNamespace(time=found))
    return found


@pytest.fixture
def tracker(clock):
    return budget_store.get_tracker()


def spend(tracker, session: str, usage: TokenUsage = USAGE) -> None:
    held = reserve(tracker, session, COST)
    assert held is not None
    tracker.commit(held, usage)


def nano(gbp: float) -> int:
    return round(gbp * NANO_PER_GBP)


def test_period_boundaries_are_utc():
    now = at("2026-12-31T23:59:59")
    assert budget_store.day_start(now) == at("2026-12-31T00:00:00")
    assert storage.month_start(now) == at("2026-12-01T00:00:00")
    assert budget_store.period_keys(now) == ("2026-12-31", "2026-12")
    assert budget_store.period_keys(now + 1) == ("2027-01-01", "2027-01")


def test_a_global_daily_cap_reached_today_opens_again_at_utc_midnight(
    monkeypatch, tracker, clock, database
):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0003")
    spend(tracker, "a")
    assert reserve(tracker, "b", COST) is None
    refused = tracker.try_reserve("b", COST, rates=RATES, ttl_sec=60)
    assert refused.kind == "global daily"
    clock.set("2026-12-02T23:59:59")
    assert reserve(tracker, "b", COST) is None
    clock.set("2026-12-03T00:00:00")
    status = tracker.check_budget("b")
    assert status.global_daily_spent_gbp == 0 and not status.is_exceeded
    assert status.global_monthly_spent_gbp == pytest.approx(COST)
    assert reserve(tracker, "b", COST) is not None
    # Nothing was deleted to open it.
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM usage").fetchone() == (1,)


def test_a_global_monthly_cap_holds_across_days_and_opens_in_the_next_month(
    monkeypatch, tracker, clock
):
    monkeypatch.setenv("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "0.0003")
    clock.set("2026-12-30T10:00:00")
    spend(tracker, "a")
    clock.set("2026-12-31T10:00:00")
    refused = tracker.try_reserve("a", COST, rates=RATES, ttl_sec=60)
    assert refused.kind == "global monthly"
    clock.set("2027-01-01T00:00:00")
    assert reserve(tracker, "a", COST) is not None


def test_client_windows_are_per_client(monkeypatch, tracker, clock):
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.0003")
    spend(tracker, "alice:s")
    refused = tracker.try_reserve("alice:t", COST, rates=RATES, ttl_sec=60)
    assert refused.kind == "client daily"
    assert budget_store.client_refusal(refused.message) == refused.message
    assert reserve(tracker, "bob:s", COST) is not None
    status = tracker.check_budget("alice:t")
    assert status.client_daily_spent_gbp == status.client_spent_gbp == pytest.approx(COST)
    assert status.client_cap_gbp == status.client_daily_cap_gbp == 0.0003
    assert status.client_monthly_cap_gbp == 100
    clock.set("2026-12-03T00:00:01")
    assert reserve(tracker, "alice:t", COST) is not None


def test_a_client_monthly_cap(monkeypatch, tracker, clock):
    monkeypatch.setenv("CLIENT_MONTHLY_BUDGET_CAP_GBP", "0.0003")
    spend(tracker, "alice:s")
    clock.set("2026-12-20T00:00:00")
    refused = tracker.try_reserve("alice:s", COST, rates=RATES, ttl_sec=60)
    assert refused.kind == "client monthly"
    assert budget_store.client_refusal(refused.message) == refused.message


def test_a_local_caller_has_no_client_allowance(tracker):
    spend(tracker, "local-session")
    status = tracker.check_budget("local-session")
    assert status.client_id is None
    for name in ("client_spent_gbp", "client_cap_gbp", "client_daily_cap_gbp",
                 "client_monthly_spent_gbp", "client_monthly_cap_gbp"):
        assert getattr(status, name) is None
    assert status.global_daily_spent_gbp == pytest.approx(COST)


def test_the_strictest_cap_governs_even_a_daily_cap_above_the_monthly(monkeypatch, tracker):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "1")
    monkeypatch.setenv("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "0.0005")
    status = tracker.check_budget("s")
    assert status.remaining_gbp == 0.0005
    refused = tracker.try_reserve("s", 0.0006, rates=RATES, ttl_sec=60)
    assert refused.kind == "global monthly"
    assert budget_store.client_refusal(refused.message) == "Budget cap: the call was not made."


def test_an_estimate_equal_to_what_is_left_is_accepted(monkeypatch, tracker):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0005")
    assert reserve(tracker, "s", 0.0005) is not None
    assert reserve(tracker, "s", 0.000000001) is None


def test_a_live_reservation_counts_in_every_period_and_settles_into_the_new_day(
    tracker, clock
):
    clock.set("2026-12-31T23:59:59")
    held = reserve(tracker, "s", 0.01, ttl_sec=600)
    clock.set("2027-01-01T00:00:02")
    status = tracker.check_budget("s")
    assert status.global_daily_reserved_gbp == status.global_monthly_reserved_gbp == 0.01
    tracker.commit(held, USAGE)
    status = tracker.check_budget("s")
    assert status.global_daily_reserved_gbp == 0
    assert status.global_daily_spent_gbp == status.global_monthly_spent_gbp == pytest.approx(COST)
    clock.set("2027-01-02T00:00:00")
    assert tracker.check_budget("s").global_daily_spent_gbp == 0


def test_an_expired_reservation_counts_only_in_the_period_it_was_made(tracker, clock):
    clock.set("2026-12-02T10:00:00")
    assert reserve(tracker, "alice:s", 0.01, ttl_sec=60) is not None
    clock.set("2026-12-02T11:00:00")  # expired: estimated spend today
    status = tracker.check_budget("alice:s")
    assert status.global_daily_spent_gbp == status.client_daily_spent_gbp == 0.01
    assert status.global_daily_reserved_gbp == 0
    clock.set("2026-12-03T11:00:00")
    status = tracker.check_budget("alice:s")
    assert status.global_daily_spent_gbp == status.client_daily_spent_gbp == 0
    assert status.global_monthly_spent_gbp == status.client_monthly_spent_gbp == 0.01


def test_legacy_rows_and_reservations_without_a_time_count_in_no_period(tracker, database):
    with sqlite3.connect(database) as db:
        db.execute(
            "INSERT INTO usage (session_id, prompt_tokens, candidates_tokens, thoughts_tokens,"
            " cost_nano, created_at) VALUES ('s', 0, 0, 0, ?, 0.0)", (nano(1),),
        )
        db.execute(
            "INSERT INTO reservations (id, session_id, amount_nano, expires_at, created_at)"
            " VALUES ('old', 's', ?, 1.0, 0.0)", (nano(1),),
        )
    status = tracker.check_budget("s")
    assert status.global_daily_spent_gbp == status.global_monthly_spent_gbp == 0
    assert status.spent_gbp == 2  # the session still has them


def test_a_reset_lowers_client_spend_of_the_period_but_never_global(tracker):
    spend(tracker, "alice:s")
    tracker.reset("alice:s")
    status = tracker.check_budget("alice:s")
    assert status.client_daily_spent_gbp == status.client_monthly_spent_gbp == 0
    assert status.global_daily_spent_gbp == pytest.approx(COST)


def test_retention_within_the_month_keeps_the_months_totals(monkeypatch, tracker, clock):
    clock.set("2026-12-02T10:00:00")
    spend(tracker, "alice:s")
    clock.set("2026-11-30T10:00:00")
    spend(tracker, "alice:s")  # last month
    clock.set("2026-12-05T10:00:00")
    before = tracker.check_budget("alice:s")
    monkeypatch.setattr(storage, "time", SimpleNamespace(
        time=clock, monotonic=time.monotonic, sleep=time.sleep,
    ))
    stats = tracker.apply_retention(1)
    assert stats.usage_pruned == 2
    after = tracker.check_budget("alice:s")
    assert after.global_monthly_spent_gbp == before.global_monthly_spent_gbp == pytest.approx(COST)
    assert after.client_monthly_spent_gbp == pytest.approx(COST)
    assert after.global_daily_spent_gbp == 0
    assert after.spent_gbp == before.spent_gbp == pytest.approx(2 * COST)
    with sqlite3.connect(tracker._path) as db:
        months = db.execute(
            "SELECT created_at FROM usage WHERE summary = 1 ORDER BY created_at"
        ).fetchall()
    assert months == [(at("2026-11-01T00:00:00"),), (at("2026-12-01T00:00:00"),)]
    # A second prune changes nothing.
    assert tracker.apply_retention(1).usage_pruned == 0


def test_concurrent_reservations_never_pass_a_daily_cap(monkeypatch, database):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.001")
    tracker = budget_store.get_tracker()
    held: list[str] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        for _ in range(5):
            found = reserve(tracker, f"s{index}", 0.0001)
            if found is not None:
                with lock:
                    held.append(found)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(held) == 10
    assert tracker.check_budget("s0").global_daily_reserved_gbp == 0.001


def test_daily_settings_fall_back_to_the_older_names(monkeypatch):
    for name in ("GLOBAL_DAILY_BUDGET_CAP_GBP", "CLIENT_DAILY_BUDGET_CAP_GBP"):
        monkeypatch.delenv(name)
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "0.7")
    monkeypatch.setenv("CLIENT_BUDGET_CAP_GBP", "0.2")
    settings = config.get_settings_without_secrets()
    assert (settings.global_budget_cap_gbp, settings.client_budget_cap_gbp) == (0.7, 0.2)
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.9")
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.3")
    settings = config.get_settings_without_secrets()
    assert (settings.global_budget_cap_gbp, settings.client_budget_cap_gbp) == (0.9, 0.3)
    assert settings.global_monthly_budget_cap_gbp == 100


def test_the_defaults(monkeypatch):
    for name in PERIOD_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    settings = config.get_settings_without_secrets()
    assert (
        settings.global_budget_cap_gbp, settings.global_monthly_budget_cap_gbp,
        settings.client_budget_cap_gbp, settings.client_monthly_budget_cap_gbp,
        settings.session_budget_cap_gbp, settings.budget_alert_threshold_pct,
    ) == (0.50, 5.00, 0.10, 1.00, 0.05, 80)


@pytest.mark.parametrize("value", ["100", "-1", "50.5", "x"])
def test_an_alert_threshold_outside_0_to_99_is_refused(monkeypatch, value):
    monkeypatch.setenv("BUDGET_ALERT_THRESHOLD_PCT", value)
    with pytest.raises(ConfigError, match="BUDGET_ALERT_THRESHOLD_PCT"):
        config.get_settings_without_secrets()


class SteppingClock(Clock):
    """Each reading one second after the last: a settlement that read the clock
    twice would see two different moments."""

    def __call__(self) -> float:
        found, self.now = self.now, self.now + 1
        return found


def test_one_settlement_lands_in_one_window_even_across_utc_midnight(monkeypatch, tracker, clock):
    clock.set("2026-12-02T23:00:00")
    held = reserve(tracker, "alice:s", 0.01, ttl_sec=7200)
    stepping = SteppingClock("2026-12-02T23:59:59")
    monkeypatch.setattr(budget_store, "time", SimpleNamespace(time=stepping))
    # Measured output plus unconfirmed output: a measured row and an estimated row.
    result = tracker.commit(held, TokenUsage(
        prompt_tokens=400, candidates_tokens=60, unconfirmed_output_tokens=100,
    ))
    assert result.estimated
    with sqlite3.connect(tracker._path) as db:
        rows = db.execute("SELECT estimated, created_at FROM usage ORDER BY id").fetchall()
    assert [estimated for estimated, _ in rows] == [0, 1]
    assert {created for _, created in rows} == {at("2026-12-02T23:59:59")}
    budget = result.budget
    assert budget.global_daily_spent_gbp == budget.client_daily_spent_gbp == result.cost_gbp
    assert budget.global_daily_reserved_gbp == 0
    stepping.set("2026-12-03T00:00:05")
    after = tracker.check_budget("alice:s")
    assert after.global_daily_spent_gbp == 0
    assert after.global_monthly_spent_gbp == result.cost_gbp
