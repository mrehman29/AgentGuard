"""Admin view and adjustment of budget limits (#39), with sign-in required.

Real ledger and key databases in a temporary directory.
"""

import json
import sqlite3

import pytest

from core import auth, budget_store
from core.config import MAX_AMOUNT_NANO, NANO_PER_GBP
from storage_helpers import reserve
import test_auth
from app.main import app
from test_auth import TestClient, bearer, writes

# Fixtures of test_auth, used here by name: keys, and the autouse required_mode.
keys, required_mode = test_auth.keys, test_auth.required_mode


@pytest.fixture(autouse=True)
def periods(monkeypatch):
    for name in ("GLOBAL_DAILY_BUDGET_CAP_GBP", "GLOBAL_MONTHLY_BUDGET_CAP_GBP",
                 "CLIENT_DAILY_BUDGET_CAP_GBP", "CLIENT_MONTHLY_BUDGET_CAP_GBP",
                 "BUDGET_ALERT_THRESHOLD_PCT"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def web():
    with TestClient(app) as client:
        yield client


def limits(web, key):
    response = web.get("/api/budget/limits", headers=bearer(key))
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    return response.json()


def put(web, key, body, path="/api/budget/limits"):
    content = body if isinstance(body, str) else json.dumps(body)
    return web.put(
        path, content=content, headers={**writes(key), "Content-Type": "application/json"}
    )


def test_an_admin_sees_the_limits_in_force_and_whose_they_are(web, keys):
    found = limits(web, keys["root"])
    assert found["global"]["daily"] == {
        "cap_gbp": 0.50, "source": "default", "spent_gbp": 0.0, "reserved_gbp": 0.0,
    }
    assert found["global"]["monthly"]["cap_gbp"] == 5.00
    assert found["client_default"] == {
        "daily": {"cap_gbp": 0.10, "source": "default"},
        "monthly": {"cap_gbp": 1.00, "source": "default"},
    }
    assert found["session"] == {"cap_gbp": 0.05, "source": "default"}
    assert found["alert_threshold_pct"] == 80
    assert [c["client"] for c in found["clients"]] == ["alice", "bob", "root"]


@pytest.mark.parametrize("method, path", [
    ("GET", "/api/budget/limits"),
    ("PUT", "/api/budget/limits"),
    ("PUT", "/api/clients/alice/limits"),
])
def test_a_client_may_neither_see_nor_change_limits(web, keys, method, path):
    response = web.request(
        method, path, content=json.dumps({"daily_cap_gbp": 9}),
        headers={**writes(keys["alice"]), "Content-Type": "application/json"},
    )
    assert response.status_code == 403
    assert limits(web, keys["root"])["global"]["daily"]["source"] == "default"


def test_raising_a_reached_cap_opens_it_at_once_and_keeps_history(web, keys, monkeypatch):
    tracker = budget_store.get_tracker()
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.0002")
    held = reserve(tracker, "local-run", 0.0002)
    tracker.charge_estimated(held)
    assert reserve(tracker, "local-run", 0.0001) is None
    with sqlite3.connect(tracker._path) as db:
        before = db.execute("SELECT COUNT(*), SUM(cost_nano) FROM usage").fetchone()
    response = put(web, keys["root"], {"global_daily_cap_gbp": 1.0})
    assert response.status_code == 200, response.text
    assert response.json()["global"]["daily"] == {
        "cap_gbp": 1.0, "source": "override", "spent_gbp": 0.0002, "reserved_gbp": 0.0,
    }
    assert reserve(tracker, "local-run", 0.0001) is not None
    with sqlite3.connect(tracker._path) as db:
        assert db.execute("SELECT COUNT(*), SUM(cost_nano) FROM usage").fetchone() == before
    # Lowered again, and then cleared back to the environment's value.
    assert put(web, keys["root"], {"global_daily_cap_gbp": 0.0001}).status_code == 200
    assert reserve(tracker, "local-run", 0.0001) is None
    cleared = put(web, keys["root"], {"global_daily_cap_gbp": None}).json()
    assert cleared["global"]["daily"]["cap_gbp"] == 0.0002
    assert cleared["global"]["daily"]["source"] == "default"


def test_every_limit_can_be_set_and_is_used(web, keys):
    body = {
        "global_daily_cap_gbp": 2, "global_monthly_cap_gbp": 20,
        "client_daily_cap_gbp": 0.2, "client_monthly_cap_gbp": 2,
        "session_cap_gbp": 0.07, "alert_threshold_pct": 50,
    }
    found = put(web, keys["root"], body).json()
    assert found["session"] == {"cap_gbp": 0.07, "source": "override"}
    assert found["alert_threshold_pct"] == 50 and found["alert_threshold_source"] == "override"
    status = budget_store.get_tracker().check_budget("alice:s")
    assert (status.cap_gbp, status.client_daily_cap_gbp, status.client_monthly_cap_gbp,
            status.global_daily_cap_gbp, status.global_monthly_cap_gbp,
            status.alert_threshold_pct) == (0.07, 0.2, 2, 2, 20, 50)
    config = web.get("/api/config", headers=bearer(keys["root"])).json()
    assert (config["session_cap_gbp"], config["global_cap_gbp"],
            config["global_monthly_cap_gbp"], config["alert_threshold_pct"]) == (0.07, 2, 20, 50)
    theirs = web.get("/api/config", headers=bearer(keys["alice"])).json()
    assert theirs["global_cap_gbp"] is None and theirs["global_monthly_cap_gbp"] is None
    assert theirs["session_cap_gbp"] == 0.07


def test_a_session_cap_set_lower_for_one_session_stays_lower(web, keys):
    tracker = budget_store.get_tracker()
    tracker.set_session_cap("loop", 0.001)
    put(web, keys["root"], {"session_cap_gbp": 1})
    assert tracker.check_budget("loop").cap_gbp == 0.001
    assert tracker.check_budget("other").cap_gbp == 1


def test_a_clients_own_limits_come_before_the_default(web, keys):
    path = "/api/clients/alice/limits"
    found = put(web, keys["root"], {"daily_cap_gbp": 0.3, "monthly_cap_gbp": 3}, path).json()
    alice = next(c for c in found["clients"] if c["client"] == "alice")
    bob = next(c for c in found["clients"] if c["client"] == "bob")
    assert alice["daily"]["cap_gbp"] == 0.3 and alice["daily"]["source"] == "override"
    assert alice["monthly"]["cap_gbp"] == 3
    assert bob["daily"] == {"cap_gbp": 0.1, "source": "default", "spent_gbp": 0.0,
                            "reserved_gbp": 0.0}
    tracker = budget_store.get_tracker()
    assert tracker.check_budget("alice:s").client_daily_cap_gbp == 0.3
    put(web, keys["root"], {"client_daily_cap_gbp": 0.4})
    assert tracker.check_budget("alice:s").client_daily_cap_gbp == 0.3
    assert tracker.check_budget("bob:s").client_daily_cap_gbp == 0.4
    put(web, keys["root"], {"daily_cap_gbp": None}, path)
    assert tracker.check_budget("alice:s").client_daily_cap_gbp == 0.4
    assert tracker.check_budget("alice:s").client_monthly_cap_gbp == 3


def test_limits_outlive_the_process(web, keys, monkeypatch):
    put(web, keys["root"], {"global_monthly_cap_gbp": 7, "alert_threshold_pct": 0})
    monkeypatch.setattr(budget_store, "_tracker", None)
    status = budget_store.get_tracker().check_budget("s")
    assert status.global_monthly_cap_gbp == 7 and status.alert_threshold_pct == 0


LARGEST = MAX_AMOUNT_NANO / NANO_PER_GBP


@pytest.mark.parametrize("body", [
    {"global_daily_cap_gbp": 0},
    {"global_daily_cap_gbp": 0.0000000005},
    {"global_daily_cap_gbp": -1},
    {"global_daily_cap_gbp": True},
    {"global_daily_cap_gbp": "1"},
    '{"global_daily_cap_gbp": NaN}',
    '{"global_daily_cap_gbp": Infinity}',
    {"global_daily_cap_gbp": LARGEST * 2},
    {"alert_threshold_pct": 100},
    {"alert_threshold_pct": -1},
    {"alert_threshold_pct": 50.5},
    {"alert_threshold_pct": False},
    {"session_cap_gbp": 1, "global_cap_gbp": 1},
    {},
    [],
    "not json",
])
def test_invalid_limits_are_refused_and_change_nothing(web, keys, body):
    response = put(web, keys["root"], body)
    assert response.status_code == 422, response.text
    found = limits(web, keys["root"])
    assert found["global"]["daily"]["source"] == "default"
    assert found["session"]["source"] == "default"
    assert found["alert_threshold_source"] == "default"


@pytest.mark.parametrize("name, body", [
    ("local", {"daily_cap_gbp": 1}),
    ("bad name!", {"daily_cap_gbp": 1}),
    ("alice", {"daily_cap_gbp": 0}),
    ("alice", {"weekly_cap_gbp": 1}),
])
def test_invalid_client_limits_are_refused(web, keys, name, body):
    assert put(web, keys["root"], body, f"/api/clients/{name}/limits").status_code == 422


def test_each_change_is_audited_without_spend(web, keys):
    put(web, keys["root"], {"global_daily_cap_gbp": 1, "alert_threshold_pct": 60})
    put(web, keys["root"], {"monthly_cap_gbp": 2}, "/api/clients/alice/limits")
    with sqlite3.connect(budget_store.get_tracker()._path) as db:
        rows = db.execute(
            "SELECT json_extract(entry, '$.label'), json_extract(entry, '$.session_id'), reason"
            " FROM entries ORDER BY id"
        ).fetchall()
    assert rows == [
        ("budget limits", "root:limits",
         "global_daily: 0.50->1.00; alert_threshold_pct: 80->60"),
        ("budget limits", "root:limits", "alice monthly: 1.00->2.00"),
    ]


def test_limit_names_cover_the_api():
    assert set(budget_store.LIMIT_NAMES) == {
        "global_daily_cap_gbp", "global_monthly_cap_gbp", "client_daily_cap_gbp",
        "client_monthly_cap_gbp", "session_cap_gbp", "alert_threshold_pct",
    }
    assert auth.is_client_name("alice")
    assert budget_store.check_cap_gbp(1, "x") == 1.0
    with pytest.raises(ValueError):
        budget_store.check_cap_gbp(float("nan"), "x")
    with pytest.raises(ValueError, match="finite number above zero"):
        budget_store.check_cap_gbp(0.0000000005, "x")


def test_a_failed_audit_entry_rolls_the_change_back(keys, monkeypatch):
    tracker = budget_store.get_tracker()
    real = budget_store._insert_entry

    def broken(db, entry):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(budget_store, "_insert_entry", broken)
    with pytest.raises(sqlite3.OperationalError):
        tracker.set_budget_limits({"global_daily_cap_gbp": 2}, audit_session_id="root:limits")
    with pytest.raises(sqlite3.OperationalError):
        tracker.set_client_limits("alice", {"daily_cap_gbp": 2}, audit_session_id="root:limits")
    with TestClient(app, raise_server_exceptions=False) as web:
        assert put(web, keys["root"], {"session_cap_gbp": 1}).status_code == 500
        monkeypatch.setattr(budget_store, "_insert_entry", real)
        found = limits(web, keys["root"])
    assert found["global"]["daily"]["source"] == found["session"]["source"] == "default"
    assert next(c for c in found["clients"] if c["client"] == "alice")["daily"]["source"] == (
        "default"
    )
    with sqlite3.connect(tracker._path) as db:
        assert db.execute("SELECT COUNT(*) FROM budget_limits").fetchone() == (0,)
        assert db.execute(
            "SELECT COUNT(*) FROM entries WHERE json_extract(entry, '$.label') = 'budget limits'"
        ).fetchone() == (0,)


def test_stored_client_override_without_key_or_activity_appears_in_limits(web, keys):
    response = put(web, keys["root"], {"daily_cap_gbp": 0.25}, "/api/clients/ghost/limits")
    assert response.status_code == 200, response.text
    assert "ghost" in budget_store.get_tracker().client_ids()
    found = limits(web, keys["root"])
    ghost = next(c for c in found["clients"] if c["client"] == "ghost")
    assert ghost["daily"] == {
        "cap_gbp": 0.25, "source": "override", "spent_gbp": 0.0, "reserved_gbp": 0.0,
    }


def test_limit_and_alert_audit_entries_use_transaction_now(monkeypatch):
    from datetime import UTC, datetime
    from types import SimpleNamespace

    fixed = 1_800_000_000.0
    monkeypatch.setattr(budget_store, "time", SimpleNamespace(time=lambda: fixed))
    monkeypatch.setenv("GLOBAL_DAILY_BUDGET_CAP_GBP", "0.001")
    monkeypatch.setenv("BUDGET_ALERT_THRESHOLD_PCT", "80")
    tracker = budget_store.get_tracker()
    tracker.set_budget_limits({"global_daily_cap_gbp": 0.001}, audit_session_id="root:limits")
    held = reserve(tracker, "s1", 0.0009)
    assert held is not None
    tracker.charge_estimated(held)
    with sqlite3.connect(tracker._path) as db:
        rows = db.execute(
            "SELECT json_extract(entry, '$.label'), created_at FROM entries ORDER BY id"
        ).fetchall()
    assert rows == [("budget limits", fixed), ("budget alert", fixed)]
    assert budget_store.audit.plain_entry(
        "r1", session_id="s1", source="web", label="x", outcome="OK", now=fixed
    ).time == datetime.fromtimestamp(fixed, UTC)
