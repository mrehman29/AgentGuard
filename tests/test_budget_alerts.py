"""Budget alerts (#39): raised at a threshold of a cap, recorded once per period,
streamed on /api/run, and never showing a client the global cap.
"""

import asyncio
import sqlite3
from types import SimpleNamespace

import pytest

from app.main import app, lifespan
from core import auth, budget_store
from core.schemas import BudgetAlert, BudgetStatus, TokenUsage
from storage_helpers import RATES, between_batches, reserve
import test_auth
from test_auth import TestClient, call, mcp_over_http, run

# Fixtures of test_auth, used here by name.
keys, model, required_mode = test_auth.keys, test_auth.model, test_auth.required_mode
from test_budget_periods import Clock

USAGE = TokenUsage(prompt_tokens=400, candidates_tokens=60)


@pytest.fixture(autouse=True)
def caps(monkeypatch, required_mode):
    for name, value in (
        ("SESSION_BUDGET_CAP_GBP", "0.001"),
        ("CLIENT_DAILY_BUDGET_CAP_GBP", "100"),
        ("CLIENT_MONTHLY_BUDGET_CAP_GBP", "100"),
        ("GLOBAL_DAILY_BUDGET_CAP_GBP", "100"),
        ("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "100"),
        ("BUDGET_ALERT_THRESHOLD_PCT", "80"),
    ):
        monkeypatch.setenv(name, value)


@pytest.fixture
def clock(monkeypatch):
    found = Clock("2026-12-02T12:00:00")
    monkeypatch.setattr(budget_store, "time", SimpleNamespace(time=found))
    return found


@pytest.fixture
def tracker():
    return budget_store.get_tracker()


def alert_rows(tracker):
    with sqlite3.connect(tracker._path) as db:
        return db.execute(
            "SELECT scope, target, window, period_key, threshold_pct FROM budget_alerts"
            " ORDER BY scope, window"
        ).fetchall()


def alert_entries(tracker):
    with sqlite3.connect(tracker._path) as db:
        return db.execute(
            "SELECT json_extract(entry, '$.session_id'), reason FROM entries"
            " WHERE json_extract(entry, '$.label') = 'budget alert' ORDER BY id"
        ).fetchall()


def test_an_alert_is_active_from_the_threshold_and_recorded_once(tracker):
    assert reserve(tracker, "s", 0.00079) is not None
    assert tracker.check_budget("s").alerts == []
    assert tracker.take_new_alerts("s") == []
    held = reserve(tracker, "s", 0.00001)  # 0.0008 of 0.001: exactly 80%
    status = tracker.check_budget("s")
    assert status.alerts == [
        BudgetAlert(scope="session", window="session", used_gbp=0.0008, cap_gbp=0.001, pct=80)
    ]
    assert alert_rows(tracker) == [("session", "s", "session", "s", 80)]
    assert alert_entries(tracker) == [("s", "Session budget at 80%: £0.0008 of £0.001 used.")]
    raised = tracker.take_new_alerts("s")
    assert [alert for _, alert in raised] == status.alerts
    assert raised[0][0].alerts == status.alerts
    assert tracker.take_new_alerts("s") == []  # taken once
    tracker.commit(held, TokenUsage())  # still above: not raised again
    assert reserve(tracker, "s", 0.0001) is not None
    assert len(alert_entries(tracker)) == 1 and tracker.take_new_alerts("s") == []


def test_an_alert_clears_when_use_falls_and_a_reset_raises_it_again(tracker):
    held = reserve(tracker, "alice:s", 0.0009)
    tracker.charge_estimated(held)
    assert [a.scope for a in tracker.check_budget("alice:s").alerts] == ["session"]
    assert tracker.reset("alice:s").alerts == []
    assert alert_rows(tracker) == []  # a new generation of the session
    tracker.charge_estimated(reserve(tracker, "alice:s", 0.0009))
    assert len(alert_entries(tracker)) == 2
    assert [a for _, a in tracker.take_new_alerts("alice:s")][-1].scope == "session"


def charge(tracker, session, amount):
    tracker.charge_estimated(reserve(tracker, session, amount))


RESET_SCOPES = pytest.mark.parametrize("scope", ["session", "client"])


def reset(tracker, scope):
    return tracker.reset("alice:s") if scope == "session" else tracker.reset_client("alice")


@pytest.fixture
def old_spend(monkeypatch, tracker, scope):
    """Seven rows of spend at 84% of the scope's cap, its alert raised and collected."""
    if scope == "client":
        monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "100")
        monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.001")
    for _ in range(7):
        charge(tracker, "alice:s", 0.00012)
    assert [a.scope for _, a in tracker.take_new_alerts("alice:s")] == [scope]


def in_the_last_gap(monkeypatch, action):
    """Clear 3, 3 and 1 of the seven rows, and run action() before the last one."""
    gaps = [action, lambda: None]
    between_batches(monkeypatch, lambda: gaps.pop()())


@RESET_SCOPES
@pytest.mark.parametrize("settled", [True, False], ids=["settled", "in flight"])
def test_spend_kept_by_a_reset_in_batches_raises_its_alert(
    monkeypatch, tracker, scope, old_spend, settled
):
    """As if the call had come after the reset, which it was not cleared by."""
    act = charge if settled else reserve

    def outcome(run):
        seen = len(alert_entries(tracker))
        run()
        return (
            alert_entries(tracker)[seen:], [a for _, a in tracker.take_new_alerts("alice:s")],
            alert_rows(tracker), tracker.check_budget("alice:s").alerts,
        )

    in_the_last_gap(monkeypatch, lambda: act(tracker, "alice:s", 0.00085))
    batched = outcome(lambda: reset(tracker, scope))
    between_batches(monkeypatch, lambda: None)

    def reset_then_call():
        with sqlite3.connect(tracker._path) as db:
            db.execute("DELETE FROM reservations")  # a reset would keep the hold
        reset(tracker, scope)
        act(tracker, "alice:s", 0.00085)

    assert batched == outcome(reset_then_call)
    entries, events, markers, active = batched
    assert len(entries) == len(markers) == 1 and events == active and len(active) == 1
    assert active[0].scope == scope and active[0].pct == 85


@RESET_SCOPES
def test_an_alert_raised_during_a_reset_is_not_raised_twice(
    monkeypatch, tracker, scope, old_spend
):
    with sqlite3.connect(tracker._path) as db:
        db.execute("DELETE FROM budget_alerts")  # the call below raises it at once
    seen = len(alert_entries(tracker))
    in_the_last_gap(monkeypatch, lambda: charge(tracker, "alice:s", 0.00085))
    reset(tracker, scope)
    assert len(alert_entries(tracker)) == seen + 1
    assert len(tracker.take_new_alerts("alice:s")) == len(alert_rows(tracker)) == 1


@RESET_SCOPES
@pytest.mark.parametrize("other", ["another client", "the same scope"])
def test_a_second_reset_in_a_gap_does_not_double_an_alert(
    monkeypatch, tracker, scope, old_spend, other
):
    """It deletes the newest marker, so the next one gets a rowid used before."""
    if other == "another client":
        charge(tracker, "bob:t", 0.00085)
        with sqlite3.connect(tracker._path) as db:
            db.execute("DELETE FROM budget_alerts WHERE target LIKE 'alice%'")
        assert [row[1][:3] for row in alert_rows(tracker)] == ["bob"]
    seen = len(alert_entries(tracker))

    def reset_and_call():
        if other == "another client":
            tracker.reset_client("bob")
        else:
            reset(tracker, scope)
        assert alert_rows(tracker) == []
        charge(tracker, "alice:s", 0.00085)

    in_the_last_gap(monkeypatch, reset_and_call)
    reset(tracker, scope)
    assert len(alert_entries(tracker)) == seen + 1
    assert [a.scope for _, a in tracker.take_new_alerts("alice:s")] == [scope]
    assert [row[0] for row in alert_rows(tracker)] == [scope]


@RESET_SCOPES
def test_a_reset_in_batches_rearms_an_alert_no_longer_active(
    monkeypatch, tracker, scope, old_spend
):
    seen = len(alert_entries(tracker))
    between_batches(monkeypatch, lambda: charge(tracker, "alice:s", 0.00001))
    reset(tracker, scope)
    assert alert_rows(tracker) == [] and tracker.take_new_alerts("alice:s") == []
    assert len(alert_entries(tracker)) == seen
    charge(tracker, "alice:s", 0.0008)
    assert len(alert_entries(tracker)) == seen + 1
    assert [a.scope for _, a in tracker.take_new_alerts("alice:s")] == [scope]


def test_raising_a_cap_clears_its_alert(tracker):
    tracker.charge_estimated(reserve(tracker, "s", 0.0009))
    assert tracker.check_budget("s").alerts
    tracker.set_budget_limits({"session_cap_gbp": 1})
    assert tracker.check_budget("s").alerts == []


def test_client_and_global_alerts_are_kept_out_of_sessions(monkeypatch, tracker):
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.0005")
    monkeypatch.setenv("GLOBAL_MONTHLY_BUDGET_CAP_GBP", "0.0005")
    tracker.commit(reserve(tracker, "alice:s", 0.0004), USAGE)  # 0.000216
    tracker.charge_estimated(reserve(tracker, "alice:t", 0.00025))
    entries = dict(alert_entries(tracker))
    assert set(entries) == {"alice:budget", "budget"}
    assert entries["alice:budget"].startswith("Client daily budget at 80%")
    assert entries["budget"].startswith("Global monthly budget at 80%")
    assert [(s, w) for s, _, w, _, _ in alert_rows(tracker)] == [
        ("client", "daily"), ("global", "monthly"),
    ]
    # A client never reads the global one.
    assert {e.session_id for e in tracker.recent_entries(client_id="alice")} >= {"alice:budget"}
    assert "budget" not in {e.session_id for e in tracker.recent_entries(client_id="alice")}


def test_alerts_are_raised_again_in_a_new_period(monkeypatch, clock):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.001")
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "100")
    tracker = budget_store.get_tracker()
    tracker.charge_estimated(reserve(tracker, "a", 0.0009))
    tracker.charge_estimated(reserve(tracker, "b", 0.00001))
    assert len(alert_entries(tracker)) == 1
    clock.set("2026-12-03T08:00:00")
    tracker.charge_estimated(reserve(tracker, "a", 0.0009))
    assert [row[3] for row in alert_rows(tracker)] == ["2026-12-02", "2026-12-03"]
    assert len(alert_entries(tracker)) == 2


def test_a_new_threshold_raises_an_alert_already_passed(tracker):
    tracker.charge_estimated(reserve(tracker, "s", 0.0009))
    tracker.set_budget_limits({"alert_threshold_pct": 50})
    assert tracker.check_budget("s").alert_threshold_pct == 50
    tracker.charge_estimated(reserve(tracker, "s", 0.00001))
    assert sorted(row[4] for row in alert_rows(tracker)) == [50, 80]


def test_threshold_zero_raises_none(monkeypatch, tracker):
    monkeypatch.setenv("BUDGET_ALERT_THRESHOLD_PCT", "0")
    tracker.charge_estimated(reserve(tracker, "s", 0.001))
    status = tracker.check_budget("s")
    assert status.is_exceeded and status.alerts == []
    assert alert_rows(tracker) == [] and alert_entries(tracker) == []


def test_record_unsettled_raises_an_alert(tracker):
    held = reserve(tracker, "s", 0.0001)
    assert tracker.take_new_alerts("s") == []
    # Unconfirmed output: kept as an estimate, never a block. 0.0008 GBP.
    tracker.record_unsettled(held, TokenUsage(unconfirmed_output_tokens=400))
    assert tracker.check_budget("s").reserved_gbp == pytest.approx(0.0008)
    assert [a.scope for _, a in tracker.take_new_alerts("s")] == ["session"]


def status_with(**fields):
    base = dict(
        session_id="alice:s", prompt_tokens=0, candidates_tokens=0, thoughts_tokens=0,
        total_tokens=0, spent_gbp=0.01, reserved_gbp=0.0, cap_gbp=0.05, remaining_gbp=0.0,
        global_spent_gbp=0.5, global_cap_gbp=0.5, is_exceeded=True, client_id="alice",
        client_spent_gbp=0.02, client_reserved_gbp=0.01, client_cap_gbp=0.1,
        client_daily_spent_gbp=0.02, client_daily_reserved_gbp=0.01, client_daily_cap_gbp=0.1,
        client_monthly_spent_gbp=0.9, client_monthly_reserved_gbp=0.01,
        client_monthly_cap_gbp=1.0, global_daily_spent_gbp=0.5, global_daily_cap_gbp=0.5,
        global_monthly_spent_gbp=1.0, global_monthly_cap_gbp=5.0,
        alerts=[
            BudgetAlert(scope="global", window="daily", used_gbp=0.5, cap_gbp=0.5, pct=100),
            BudgetAlert(scope="client", window="monthly", used_gbp=0.91, cap_gbp=1.0, pct=91),
        ],
    )
    return BudgetStatus(**{**base, **fields})


def test_a_client_is_not_told_of_the_global_cap():
    alice = auth.Principal(name="alice", role="client", namespace="alice")
    seen = auth.public_budget(status_with(), alice)
    for name in ("global_spent_gbp", "global_cap_gbp", "global_daily_spent_gbp",
                 "global_daily_reserved_gbp", "global_daily_cap_gbp",
                 "global_monthly_spent_gbp", "global_monthly_reserved_gbp",
                 "global_monthly_cap_gbp"):
        assert getattr(seen, name) is None
    assert [a.scope for a in seen.alerts] == ["client"]
    # Exceeded only by the global cap: not exceeded, as the client sees it.
    assert seen.is_exceeded is False
    assert seen.remaining_gbp == pytest.approx(0.04)  # the session's 0.05 - 0.01
    assert seen.session_id == "s"
    tight = auth.public_budget(status_with(client_monthly_spent_gbp=0.99), alice)
    assert tight.remaining_gbp == 0 and tight.is_exceeded is False
    used = auth.public_budget(status_with(client_daily_spent_gbp=0.1), alice)
    assert used.is_exceeded is True
    admin = auth.public_budget(status_with(), auth.LOCAL)
    assert admin.global_monthly_cap_gbp == 5.0 and len(admin.alerts) == 2 and admin.is_exceeded


def test_alert_messages():
    alert = BudgetAlert(scope="global", window="monthly", used_gbp=4.1, cap_gbp=5, pct=82)
    message = budget_store.alert_message(alert)
    assert message == "Global monthly budget at 82%: £4.10 of £5.00 used."
    assert budget_store.is_global_alert(message)
    client = BudgetAlert(scope="client", window="daily", used_gbp=0.09, cap_gbp=0.1, pct=90)
    assert not budget_store.is_global_alert(budget_store.alert_message(client))


def test_run_streams_new_alerts_and_a_client_gets_only_its_own(monkeypatch, keys, model):
    # A run reserves 0.001264 GBP to screen the prompt: 84% of these.
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.05")
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0015")
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.0015")
    with TestClient(app) as web:
        events = run(web, keys["alice"])
        alerts = [e for e in events if e["type"] == "budget_alert"]
        assert alerts, [e["type"] for e in events]
        assert all(e["message"].startswith("Client daily") for e in alerts)
        for event in alerts:
            assert event["budget"]["global_daily_cap_gbp"] is None
            assert all(a["scope"] != "global" for a in event["budget"]["alerts"])
        # The global alert was raised and recorded, but only an admin sees it.
        assert any(s == "budget" for s, _ in alert_entries(budget_store.get_tracker()))
        # An admin is sent global alerts.
        monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.003")
        monkeypatch.setenv("BUDGET_ALERT_THRESHOLD_PCT", "50")
        events = run(web, keys["root"], session_id="other")
        assert any(
            e["type"] == "budget_alert" and e["message"].startswith("Global daily")
            and e["budget"]["global_daily_cap_gbp"] == 0.003
            for e in events
        ), [e.get("message") for e in events]


async def test_mcp_budget_status_hides_global_periods_and_alerts(monkeypatch, keys, model):
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0001")
    async with asyncio.timeout(60), lifespan(app):
        tracker = budget_store.get_tracker()
        tracker.charge_estimated(tracker.reserve("local", 0.0001, rates=RATES, ttl_sec=60))
        async with mcp_over_http(keys["alice"]) as (alice, _, _):
            mine = await call(alice, "guard_get_budget_status")
            for name in ("global_daily_spent_gbp", "global_daily_cap_gbp",
                         "global_monthly_spent_gbp", "global_monthly_cap_gbp"):
                assert mine[name] is None
            assert mine["alerts"] == [] and mine["is_exceeded"] is False
            assert mine["remaining_gbp"] > 0
            refused = await call(
                alice, "guard_check_action", tool_name="execute_python",
                args_json='{"code": "print(1)"}',
            )
            assert refused["decision"] == "BLOCK"
            assert refused["reason"] == "Budget cap: the call was not made."
            ran = await call(alice, "guard_execute_sandbox", code="print(1)", session_id="x")
            assert ran["budget"]["global_daily_cap_gbp"] is None
            assert ran["budget"]["alerts"] == []
        async with mcp_over_http(keys["root"]) as (root, _, _):
            admin = await call(root, "guard_get_budget_status")
            assert admin["global_daily_cap_gbp"] == 0.0001 and admin["is_exceeded"] is True
            assert ("global", "daily") in {(a["scope"], a["window"]) for a in admin["alerts"]}


@pytest.mark.parametrize("scope", ["session", "client", "global"])
@pytest.mark.parametrize("window", ["session", "daily", "monthly"])
def test_only_a_global_alert_reads_as_global(scope, window):
    alert = BudgetAlert(scope=scope, window=window, used_gbp=0.9, cap_gbp=1.0, pct=90)
    assert budget_store.is_global_alert(budget_store.alert_message(alert)) is (scope == "global")


def test_a_client_reset_raises_its_client_and_session_alerts_again_but_not_global(
    monkeypatch, tracker
):
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.001")
    monkeypatch.setenv("CLIENT_DAILY_BUDGET_CAP_GBP", "0.001")
    # 0.0045 spent below is 82% of it, and alice's 0.00085 more still fits.
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0055")
    tracker.charge_estimated(reserve(tracker, "alice:s", 0.0009))
    for local in range(4):
        tracker.charge_estimated(reserve(tracker, f"local{local}", 0.0009))
    before = alert_rows(tracker)
    assert ("client", "alice", "daily") in {row[:3] for row in before}
    assert ("session", "alice:s", "session") in {row[:3] for row in before}
    assert ("global", "*", "daily") in {row[:3] for row in before}

    tracker.reset_client("alice")
    left = {row[:3] for row in alert_rows(tracker)}
    assert not any(target == "alice" or target.startswith("alice:") for _, target, _ in left)
    assert ("global", "*", "daily") in left
    tracker.take_new_alerts("alice:s")

    # Spend again: alice's alerts are raised again, the global one is not (still recorded).
    tracker.charge_estimated(reserve(tracker, "alice:s", 0.00085))
    raised = {(a.scope, a.window) for _, a in tracker.take_new_alerts("alice:s")}
    assert raised == {("session", "session"), ("client", "daily")}
    scopes = [session for session, _ in alert_entries(tracker)]
    assert scopes.count("budget") == 1  # the global alert, recorded once
    assert scopes.count("alice:budget") == 2 and scopes.count("alice:s") == 2
