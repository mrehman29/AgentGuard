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
    assert kinds[begin] == "BEGIN IMMEDIATE"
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
    assert conn.execute("PRAGMA user_version").fetchone() == (storage.CURRENT_SCHEMA_VERSION,)
    row = conn.execute(
        "SELECT entry, created_at, request_id, stage, input_truncated FROM entries"
    ).fetchone()
    assert row == ('{"a": 1}', 5.0, None, None, 0)
    assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone() == (storage.CURRENT_SCHEMA_VERSION,)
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
    assert conn.execute("PRAGMA user_version").fetchone() == (storage.CURRENT_SCHEMA_VERSION,)
    assert sorted(
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
    ) == sorted({**storage._TRIGGERS, **storage._USAGE_TRIGGERS})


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
    assert conn.execute("PRAGMA user_version").fetchone() == (storage.CURRENT_SCHEMA_VERSION,)


# --- AC1 and AC2: what each decision records ---

import ast
import hashlib
import json
from pathlib import Path

from core import audit, auth, budget_store, guard_core, pipeline
from core.config import ConfigError, get_settings
from core.providers import gemini
from core.schemas import LedgerEntry
from test_guard_core import SAFE_CALL, reply
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(monkeypatch, tmp_path):
    values = {
        "GEMINI_API_KEY": "fake-key-for-tests",
        "GEMINI_MODEL": "gemini-3.5-flash-lite",
        "INPUT_COST_PER_1M_USD": "0.30",
        "OUTPUT_COST_PER_1M_USD": "2.50",
        "SQLITE_DB_PATH": str(tmp_path / "guard.db"),
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(budget_store, "_tracker", None)
    state = SimpleNamespace(response=reply(), error=None, calls=[])

    async def generate_content(**kwargs):
        state.calls.append(kwargs)
        if state.error:
            raise state.error
        return state.response

    client = SimpleNamespace(
        aio=SimpleNamespace(models=SimpleNamespace(generate_content=generate_content))
    )
    monkeypatch.setattr(gemini, "_client", lambda api_key, base_url: client)
    state.db = tmp_path / "guard.db"
    return state


def rows(env, where="1"):
    conn = sqlite3.connect(env.db)
    conn.row_factory = sqlite3.Row
    return conn.execute(f"SELECT * FROM entries WHERE {where} ORDER BY id").fetchall()


def db_bytes(path):
    wal = Path(f"{path}-wal")
    return path.read_bytes() + (wal.read_bytes() if wal.exists() else b"")


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


async def test_an_allow_stores_every_field(env):
    guard = await guard_core.evaluate_action(*SAFE_CALL, "k:s", source="mcp", label="check")
    [row] = rows(env)
    assert len(row["request_id"]) == 32 and int(row["request_id"], 16) >= 0
    assert (row["stage"], row["risk_score"], row["owasp_tag"], row["reason"]) == (
        "OWASP_LLM", 1, "SAFE: Compliant Action", "because",
    )
    assert row["model"] == "gemini/gemini-3.5-flash-lite"
    assert row["input_sha256"] == sha(audit.classifier_payload(*SAFE_CALL))
    assert row["client_id"] == "k" and row["screened_input"] is None
    assert guard.stage.value == row["stage"]


async def test_a_regex_block_stores_no_model(env):
    await guard_core.evaluate_action("execute_python", {"code": "rm -rf /"}, "s")
    [row] = rows(env)
    assert (row["stage"], row["model"]) == ("REGEX", None)
    assert row["input_sha256"] == sha(
        audit.classifier_payload("execute_python", {"code": "rm -rf /"})
    )
    assert env.calls == []


async def test_an_error_after_the_model_was_called_keeps_the_model(env):
    env.response = reply(text="not json")
    await guard_core.evaluate_action(*SAFE_CALL, "s")
    [row] = rows(env)
    assert row["model"] == "gemini/gemini-3.5-flash-lite" and row["stage"] == "OWASP_LLM"


async def test_a_one_character_change_changes_the_hash(env):
    await guard_core.evaluate_action("execute_python", {"code": "1"}, "s")
    await guard_core.evaluate_action("execute_python", {"code": "2"}, "s")
    first, second = rows(env)
    assert first["input_sha256"] != second["input_sha256"]
    assert first["request_id"] != second["request_id"]


async def test_a_long_reason_is_cut(env):
    env.response = reply(
        text=json.dumps(
            {"decision": "ALLOW", "risk_score": 1, "owasp_tag": "SAFE: Compliant Action",
             "reason": "r" * 900}
        )
    )
    await guard_core.evaluate_action(*SAFE_CALL, "s")
    assert len(rows(env)[0]["reason"]) == 500


async def test_rejected_input_is_hashed_as_received(env):
    args = {"code": float("nan")}
    result = await pipeline.execute_guarded("i", "execute_python", args, "s")
    assert result.guard.decision.value == "BLOCK"
    [row] = rows(env)
    assert row["input_sha256"] == sha(audit.classifier_payload("execute_python", args))
    assert row["input_sha256"] != sha(audit.classifier_payload("execute_python", {}))


def test_input_without_a_text_form_has_no_hash():
    deep = current = []
    for _ in range(100_000):
        current.append([])
        current = current[0]
    assert audit.trace("a" * 32, "t", {"x": deep}, store_input=True).input_sha256 is None
    assert audit.trace("a" * 32, "t", {1: object()}).input_sha256 is None


def test_a_lone_surrogate_is_hashed_and_stored_escaped():
    tr = audit.trace("a" * 32, "t", {"x": "\ud800"}, store_input=True)
    assert tr.input_sha256 == sha(audit.classifier_payload("t", {"x": "\ud800"}))
    assert tr.input_text is not None and "\\ud800" in tr.input_text
    tr.input_text.encode("utf-8")


def test_a_raw_envelope_is_hashed_for_text_refused_before_screening():
    tr = audit.trace("a" * 32, "check", None, raw="{bad")
    assert tr.input_sha256 == sha(json.dumps({"tool_name": "check", "raw": "{bad"}))


def test_audit_never_reaches_serialisation():
    entry = audit.plain_entry(
        "a" * 32, session_id="s", source="web", label="reset", outcome="OK", model="p/m"
    )
    assert "audit" not in entry.model_dump() and "request_id" not in entry.model_dump_json()
    assert "audit" not in repr(entry)
    bare = LedgerEntry.model_validate_json(entry.model_dump_json())
    assert bare.audit is None and bare == entry and hash(bare) == hash(entry)


# --- AC2: full input is optional and off by default ---


async def test_input_is_not_stored_unless_asked(env, monkeypatch):
    monkeypatch.delenv("AUDIT_STORE_INPUT", raising=False)
    marker = "UNIQUE-MARKER-123"
    args = {"code": f"print('{marker}')"}
    await guard_core.evaluate_action("execute_python", args, "s")
    data = db_bytes(env.db)
    assert marker.encode() not in data
    monkeypatch.setenv("AUDIT_STORE_INPUT", "1")
    await guard_core.evaluate_action("execute_python", args, "s")
    [off, on] = rows(env)
    assert off["screened_input"] is None and off["input_truncated"] == 0
    assert on["screened_input"] == audit.classifier_payload("execute_python", args)


async def test_stored_input_is_cut_but_the_hash_covers_all(env, monkeypatch):
    monkeypatch.setenv("AUDIT_STORE_INPUT", "1")
    monkeypatch.setattr(audit, "MAX_INPUT_CHARS", 50)
    args = {"code": "x" * 500}
    await guard_core.evaluate_action("execute_python", args, "s")
    [row] = rows(env)
    assert len(row["screened_input"]) == 50 and row["input_truncated"] == 1
    assert row["input_sha256"] == sha(audit.classifier_payload("execute_python", args))


async def test_an_invalid_input_setting_stops_the_start_and_fails_closed(env, monkeypatch):
    budget_store.get_tracker()  # already open before setting becomes invalid
    monkeypatch.setenv("AUDIT_STORE_INPUT", "yes")
    with pytest.raises(ConfigError):
        get_settings()
    with pytest.raises(ConfigError):
        audit.store_input_enabled()
    with pytest.raises(ConfigError):
        audit.trace("a" * 32, "execute_python", {"code": "1"})
    guard = await guard_core.evaluate_action("execute_python", {"code": "1"}, "s")
    assert guard.decision.value == "BLOCK"
    [row] = rows(env)
    assert row["screened_input"] is None


# --- entry points ---


async def test_mcp_results_carry_the_id_of_their_entry(env, monkeypatch):
    from app import mcp_server

    monkeypatch.setattr(auth, "_stdio", True)
    ok = await mcp_server.guard_check_action("execute_python", '{"code": "1"}', "s")
    bad = await mcp_server.guard_check_action("execute_python", "{nope", "s")
    for result, expected in ((ok, "ALLOW"), (bad, "BLOCK error")):
        [row] = rows(env, f"request_id = '{result['request_id']}'")
        assert json.loads(row["entry"])["outcome"] == expected
    [bad_row] = rows(env, f"request_id = '{bad['request_id']}'")
    assert bad_row["input_sha256"] == sha(json.dumps({"tool_name": "execute_python", "raw": "{nope"}, ensure_ascii=False))
    assert bad_row["stage"] == "OWASP_LLM" and bad_row["model"] is None
    assert ok["request_id"] != bad["request_id"]


async def test_a_run_shares_one_request_id_with_its_run_id(env, monkeypatch):
    from app import agent_loop

    async def caller(prompt, settings):
        return _usage(), "hi", None

    monkeypatch.setattr(agent_loop, "model_caller", caller)
    events = [e async for e in agent_loop.run_agent_workflow("hello", session_id="s")]
    run_id = events[0].run_id
    assert run_id.startswith("run_") and len(run_id) == 36
    request_id = run_id[4:]
    labels = [(r["entry"], r["model"]) for r in rows(env, f"request_id = '{request_id}'")]
    assert len(labels) == 2  # the screen and the agent turn
    assert not rows(env, f"request_id != '{request_id}'")
    turn = [r for r in rows(env) if json.loads(r["entry"])["label"] == "agent turn"][0]
    assert turn["model"] == "gemini/gemini-3.5-flash-lite" and turn["input_sha256"] is None


def _usage():
    from core.schemas import TokenUsage

    return TokenUsage(prompt_tokens=10, candidates_tokens=5, thoughts_tokens=0)


def test_entries_are_built_only_in_the_audit_module():
    found = []
    for path in [*(ROOT / "core").glob("*.py"), *(ROOT / "app").glob("*.py")]:
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", None) == "LedgerEntry"
            ):
                found.append(path.name)
    assert found == ["audit.py", "audit.py"]


# --- remaining AC1/AC2/AC3/AC4 tests ---

import asyncio
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.main import app


def test_unbounded_input_logs_warning(monkeypatch, caplog):
    monkeypatch.setenv("AUDIT_STORE_INPUT", "1")
    monkeypatch.setenv("LEDGER_RETENTION_DAYS", "0")
    with caplog.at_level("WARNING"):
        audit.warn_if_unbounded_input(get_settings())
    assert "kept for ever" in caplog.text


async def test_cancellation_stores_model_only_when_entered(env, monkeypatch):
    entered = asyncio.Event()
    release = asyncio.Event()

    async def slow_generate(**kwargs):
        entered.set()
        await release.wait()
        return reply()

    client = SimpleNamespace(
        aio=SimpleNamespace(models=SimpleNamespace(generate_content=slow_generate))
    )
    monkeypatch.setattr(gemini, "_client", lambda api_key, base_url: client)

    task = asyncio.create_task(guard_core.evaluate_action(*SAFE_CALL, "s"))
    try:
        entered_wait = asyncio.create_task(entered.wait())
        _, pending = await asyncio.wait(
            {entered_wait, task}, timeout=5, return_when=asyncio.FIRST_COMPLETED
        )
        for pending_task in pending - {task}:
            pending_task.cancel()
        if not entered.is_set():
            raise AssertionError(f"classifier was not entered; task={task}")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    [row] = rows(env)
    assert row["model"] == "gemini/gemini-3.5-flash-lite"
    assert row["stage"] == "OWASP_LLM"
    assert json.loads(row["entry"])["outcome"] == "BLOCK error"


async def test_agent_turn_budget_refusal_uses_decision_entry(env, monkeypatch):
    from app import agent_loop

    tracker = budget_store.get_tracker()
    tracker.set_session_cap("s", 0.001)
    # Screen passes with ALLOW; then spend everything before agent turn reserves.
    async def allow_screen(*args, **kwargs):
        tracker.set_session_cap("s", 0.0)
        return guard_core.GuardEvaluation(
            decision=guard_core.Decision.ALLOW, risk_score=0,
            owasp_tag=guard_core.OwaspTag.SAFE, reason="ok",
            stage=guard_core.Stage.OWASP_LLM, latency_ms=0, gates_passed=[], cost_gbp=0.0,
        )

    monkeypatch.setattr(guard_core, "evaluate_action", allow_screen)
    events = [e async for e in agent_loop.run_agent_workflow("hello", session_id="s")]
    run_id = events[0].run_id
    [row] = rows(env)
    assert row["request_id"] == run_id[4:]
    assert row["stage"] == "BUDGET"
    assert row["model"] is None
    assert json.loads(row["entry"])["outcome"] == "BLOCK budget"


async def test_mcp_budget_status_invalid_session_records_decision(env, monkeypatch):
    from app import mcp_server

    monkeypatch.setattr(auth, "_stdio", True)
    res = await mcp_server.guard_get_budget_status("..")
    assert res == {"error": "Invalid session_id", "session_id": "invalid"}
    [row] = rows(env)
    assert row["stage"] == "OWASP_LLM" and row["model"] is None
    assert row["input_sha256"] == sha(
        json.dumps({"tool_name": "guard_get_budget_status", "raw": ".."}, ensure_ascii=False)
    )


def test_ledger_recent_withholds_audit_and_stored_input_for_client(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard.db"))
    monkeypatch.setenv("AUDIT_STORE_INPUT", "1")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr(budget_store, "_tracker", None)

    alice_key = auth.create_key("alice", role="client")
    secret_marker = "SECRET-USER-PROMPT-XYZ"
    tracker = budget_store.get_tracker()
    tr = audit.trace("a" * 32, "execute_python", {"code": secret_marker}, store_input=True)
    tr.model = "gemini/gemini-3.5-flash-lite"
    guard = guard_core.GuardEvaluation(
        decision=guard_core.Decision.BLOCK,
        risk_score=90,
        owasp_tag=guard_core.OwaspTag.LLM06,
        reason="Budget: model blocked after a charge above its reservation; sensitive admin detail",
        stage=guard_core.Stage.BUDGET,
        latency_ms=1,
        gates_passed=[],
        cost_gbp=0.0,
    )
    tracker.record(
        audit.decision_entry(tr, guard, session_id="alice:s1", source="web", label="screen")
    )

    with TestClient(app) as client:
        resp = client.get("/api/ledger/recent", headers={"Authorization": f"Bearer {alice_key}"})
    assert resp.status_code == 200
    body_text = resp.text
    assert secret_marker not in body_text
    assert "request_id" not in body_text
    assert "gemini-3.5-flash-lite" not in body_text
    assert "sensitive admin detail" not in body_text
    [item] = resp.json()
    assert set(item) == {
        "time", "source", "session_id", "label", "outcome", "cost_gbp", "estimated", "client"
    }


def _seed_export_db(db_path):
    storage.prepare_database(db_path)
    conn = sqlite3.connect(db_path, isolation_level=None)
    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
    records = [
        # (created_at, client_id, stored_session, source, label, outcome, req_id, stage, risk, tag, reason, model, sha, inp, trunc)
        (t0.timestamp(), "alice", "alice:s1", "web", "screen", "ALLOW", "r1" * 16, "OWASP_LLM", 5, "SAFE: Compliant Action", "ok", "gemini/m1", "h1", '{"a":1}', 0),
        ((t0 + timedelta(seconds=10)).timestamp(), "bob", "bob:s2", "mcp", "check", "BLOCK regex", "r2" * 16, "REGEX", 100, "LLM06: Excessive Agency", "rm\x1b[31m\u202e", None, "h2", "raw-bob", 1),
        ((t0 + timedelta(seconds=20)).timestamp(), None, "legacy:key", "web", "execute", "FLAG", "r3" * 16, "OWASP_LLM", 60, "LLM01: Prompt Injection", "sus", "openai/m2", "h3", None, 0),
        ((t0 + timedelta(seconds=30)).timestamp(), None, "demo", "web", "reset", "OK", "r4" * 16, None, None, None, None, None, None, None, 0),
    ]
    for ts, cid, sess, src, lbl, out, rid, stg, rsk, tag, rsn, mdl, h, inp, trc in records:
        entry_json = json.dumps({
            "time": datetime.fromtimestamp(ts, UTC).isoformat(),
            "source": src,
            "session_id": sess,
            "label": lbl,
            "outcome": out,
            "cost_gbp": 0.0,
            "estimated": False,
        })
        conn.execute(
            "INSERT INTO entries (entry, created_at, client_id, request_id, stage, risk_score,"
            " owasp_tag, reason, model, input_sha256, screened_input, input_truncated)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (entry_json, ts, cid, rid, stg, rsk, tag, rsn, mdl, h, inp, trc),
        )
    conn.close()
    return t0


def test_audit_export_filters_and_auth(monkeypatch, tmp_path, caplog):
    db_path = tmp_path / "guard.db"
    t0 = _seed_export_db(db_path)
    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_path))
    monkeypatch.setenv("AUDIT_STORE_INPUT", "0")
    monkeypatch.setattr(budget_store, "_tracker", None)

    admin_key = auth.create_key("root", role="admin")
    client_key = auth.create_key("alice", role="client")

    with TestClient(app) as client:
        assert client.get("/api/audit/export").status_code == 401
        assert client.get(
            "/api/audit/export", headers={"Authorization": f"Bearer {client_key}"}
        ).status_code == 403

        # Unknown param, naive time, session_id without client -> 422
        assert client.get(
            "/api/audit/export?bogus=1", headers={"Authorization": f"Bearer {admin_key}"}
        ).status_code == 422
        assert client.get(
            "/api/audit/export?since=2026-11-29T12:00:00",
            headers={"Authorization": f"Bearer {admin_key}"},
        ).status_code == 422
        assert client.get(
            "/api/audit/export?session_id=s1",
            headers={"Authorization": f"Bearer {admin_key}"},
        ).status_code == 422

        # SQL metacharacters match nothing and change nothing
        inj = client.get(
            "/api/audit/export",
            params={"client": "alice' OR '1'='1"},
            headers={"Authorization": f"Bearer {admin_key}"},
        )
        assert inj.status_code == 200 and inj.text == ""

        # Full export with include_input=1 works even when AUDIT_STORE_INPUT=0
        with caplog.at_level("INFO"):
            full = client.get(
                "/api/audit/export?include_input=1",
                headers={"Authorization": f"Bearer {admin_key}"},
            )
        assert full.status_code == 200
        assert full.headers["cache-control"] == "no-store"
        assert full.headers["x-content-type-options"] == "nosniff"
        assert "attachment" in full.headers["content-disposition"]
        assert "X-Next-After" not in full.headers
        assert "admin=root rows=4 include_input=True" in caplog.text
        exported = [json.loads(line) for line in full.text.splitlines()]
        assert [r["client"] for r in exported] == ["alice", "bob", "local", "local"]
        assert exported[2]["session_id"] == "legacy:key"  # v1-era key not split
        assert exported[1]["input_text"] == "raw-bob" and exported[1]["input_truncated"] is True
        # Control & bidi chars escaped on wire
        assert "\\u001b" in full.text and "\\u202e" in full.text

        # Individual filters & boundary times
        r_local = client.get(
            "/api/audit/export?client=local", headers={"Authorization": f"Bearer {admin_key}"}
        )
        assert len(r_local.text.splitlines()) == 2
        r_sess = client.get(
            "/api/audit/export?client=alice&session_id=s1",
            headers={"Authorization": f"Bearer {admin_key}"},
        )
        assert len(r_sess.text.splitlines()) == 1
        r_time = client.get(
            "/api/audit/export",
            params={
                "since": (t0 + timedelta(seconds=10)).isoformat(),
                "until": (t0 + timedelta(seconds=20)).isoformat(),
            },
            headers={"Authorization": f"Bearer {admin_key}"},
        )
        assert [json.loads(r_time.text)["request_id"]] == ["r2" * 16]

        # Paging at limit=1
        pages = []
        after = 0
        while True:
            page = client.get(
                f"/api/audit/export?after={after}&limit=1",
                headers={"Authorization": f"Bearer {admin_key}"},
            )
            assert page.status_code == 200
            for line in page.text.splitlines():
                pages.append(json.loads(line))
            if "X-Next-After" not in page.headers:
                break
            after = int(page.headers["X-Next-After"])
        assert [r["id"] for r in pages] == [1, 2, 3, 4]
        assert "input_text" not in pages[0]


def test_sparse_filter_pages_over_10000_rows(tmp_path):
    db_path = tmp_path / "sparse.db"
    storage.prepare_database(db_path)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("BEGIN")
    blank = json.dumps({
        "time": "2026-11-29T12:00:00+00:00",
        "source": "web", "session_id": "s", "label": "screen",
        "outcome": "ALLOW", "cost_gbp": 0.0,
    })
    conn.executemany(
        "INSERT INTO entries (entry, created_at, request_id) VALUES (?, 1.0, ?)",
        [(blank, f"id{i}") for i in range(10_500)],
    )
    conn.execute(
        "INSERT INTO entries (entry, created_at, request_id) VALUES (?, 1.0, 'needle')",
        (blank,),
    )
    conn.execute("COMMIT")
    found = []
    after = 0
    pages = 0
    while True:
        page = storage.audit_page(conn, storage.AuditQuery(request_id="needle"), after=after)
        pages += 1
        found.extend(page.rows)
        if page.next_after is None:
            break
        after = page.next_after
    conn.close()
    assert pages == 2 and len(found) == 1 and found[0]["request_id"] == "needle"


def test_cli_audit_export_matches_and_protects_output(tmp_path):
    db_path = tmp_path / "guard.db"
    _seed_export_db(db_path)
    out = tmp_path / "export.ndjson"
    res = subprocess.run(
        [sys.executable, "-m", "core.storage", "audit-export", "--db", str(db_path),
         "--client", "bob", "--include-input", "--out", str(out)],
        capture_output=True, text=True, check=True,
    )
    assert "Exported 1" in res.stdout
    assert (out.stat().st_mode & 0o777) == 0o600
    assert json.loads(out.read_text())["input_text"] == "raw-bob"
    # Refuses overwrite
    again = subprocess.run(
        [sys.executable, "-m", "core.storage", "audit-export", "--db", str(db_path), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert again.returncode == 1
    # Refuses v3 ledger
    v3_path = make_v3(tmp_path / "v3.db")
    v3_res = subprocess.run(
        [sys.executable, "-m", "core.storage", "audit-export", "--db", str(v3_path)],
        capture_output=True, text=True,
    )
    assert v3_res.returncode == 1 and f"schema version {storage.CURRENT_SCHEMA_VERSION}" in v3_res.stderr


def test_source_has_no_unwanted_entry_mutations():
    deletes = 0
    updates = 0
    for path in [*(ROOT / "core").glob("*.py"), *(ROOT / "app").glob("*.py")]:
        text = path.read_text()
        deletes += text.count("DELETE FROM entries")
        updates += text.count("UPDATE entries")
    assert deletes == 1 and updates == 1  # _prune and v1->v2 timestamp backfill only


async def test_non_string_mcp_inputs_produce_null_hash(env, monkeypatch):
    from app import mcp_server

    monkeypatch.setattr(auth, "_stdio", True)
    await mcp_server.guard_check_action("execute_python", 123, "s")
    await mcp_server.guard_execute_sandbox(123, "s")
    await mcp_server.guard_get_budget_status(123)
    recorded = rows(env)
    assert len(recorded) == 3
    assert all(r["input_sha256"] is None for r in recorded)


# --- R3 CodeRabbit fixes ---


async def test_mcp_and_agent_loop_handle_invalid_audit_store_input_after_startup(
    env, monkeypatch
):
    from app import agent_loop, mcp_server

    tracker = budget_store.get_tracker()
    settings = get_settings()

    def broken_store_input():
        raise ConfigError("AUDIT_STORE_INPUT must be 0 or 1")

    monkeypatch.setattr(audit, "store_input_enabled", broken_store_input)
    monkeypatch.setattr(auth, "_stdio", True)

    res_check = await mcp_server.guard_check_action("execute_python", '{"code": "1"}', "s")
    assert res_check["decision"] == "BLOCK" and res_check["request_id"]
    res_exec = await mcp_server.guard_execute_sandbox("print(1)", "s")
    assert res_exec["decision"] == "BLOCK" and res_exec["request_id"]
    res_budget = await mcp_server.guard_get_budget_status("..")
    assert res_budget["error"] == "Invalid session_id"

    queue: asyncio.Queue = asyncio.Queue()
    await agent_loop._run_standard_workflow(
        queue, "run_" + "a" * 32, "hello", "s", None, None, None, settings, tracker, "a" * 32
    )
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert events[-1].type == "run_finished"
    assert events[2].type == "step_finished"
    assert events[2].result.guard.decision.value == "BLOCK"

    recorded = rows(env)
    assert len(recorded) == 4
    assert all(r["screened_input"] is None for r in recorded)


def test_ledger_entry_hash_matches_equality_across_timezones():
    t_utc = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
    t_plus1 = t_utc.astimezone(timezone(timedelta(hours=1)))
    e1 = LedgerEntry(
        time=t_utc, source="web", session_id="s", label="screen", outcome="ALLOW", cost_gbp=0.0
    )
    e2 = LedgerEntry(
        time=t_plus1, source="web", session_id="s", label="screen", outcome="ALLOW", cost_gbp=0.0
    )
    assert e1 == e2 and hash(e1) == hash(e2)
    assert len({e1, e2}) == 1


def test_audit_export_rejects_after_above_sqlite_max_int(monkeypatch, tmp_path):
    db_path = tmp_path / "guard.db"
    _seed_export_db(db_path)
    conn = connect(db_path)
    with pytest.raises(ValueError, match="after"):
        storage.audit_page(conn, storage.AuditQuery(), after=2**63)
    conn.close()

    monkeypatch.setenv("AUTH_MODE", "required")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_path))
    monkeypatch.setattr(budget_store, "_tracker", None)
    admin_key = auth.create_key("root", role="admin")
    with TestClient(app) as client:
        resp = client.get(
            f"/api/audit/export?after={2**63}",
            headers={"Authorization": f"Bearer {admin_key}"},
        )
    assert resp.status_code == 422


def test_export_audit_ndjson_uses_single_read_transaction(tmp_path):
    db_path = tmp_path / "multi.db"
    storage.prepare_database(db_path)
    conn = connect(db_path)
    conn.execute("BEGIN")
    blank = json.dumps({
        "time": "2026-11-29T12:00:00+00:00",
        "source": "web", "session_id": "s", "label": "screen",
        "outcome": "ALLOW", "cost_gbp": 0.0,
    })
    conn.executemany(
        "INSERT INTO entries (entry, created_at, request_id) VALUES (?, 1.0, ?)",
        [(blank, f"id{i}") for i in range(1050)],
    )
    conn.execute("COMMIT")

    tx_events = []
    conn.set_trace_callback(
        lambda sql: tx_events.append(sql.strip())
        if sql.strip().startswith(("BEGIN", "COMMIT", "ROLLBACK"))
        else None
    )
    out = tmp_path / "out.ndjson"
    count = storage.export_audit_ndjson(conn, storage.AuditQuery(), out_path=out)
    conn.close()
    assert count == 1050
    assert tx_events == ["BEGIN", "COMMIT"]


def test_restore_rejects_backup_with_altered_v4_trigger(db, tmp_path):
    backup = storage.backup_database(db, tmp_path / "bad_trigger.db")
    bconn = connect(backup)
    bconn.execute("DROP TRIGGER entries_no_delete")
    bconn.execute(
        "CREATE TRIGGER entries_no_delete BEFORE DELETE ON entries BEGIN SELECT 1; END"
    )
    bconn.close()

    target = tmp_path / "target.db"
    with pytest.raises(ValueError, match="altered"):
        storage.restore_database(backup, target, force=True)
    assert not target.exists()

    # Missing trigger in backup is still accepted and repaired on open
    missing_bak = storage.backup_database(db, tmp_path / "missing_trigger.db")
    mconn = connect(missing_bak)
    mconn.execute("DROP TRIGGER entries_no_update")
    mconn.close()
    storage.restore_database(missing_bak, target, force=True)
    storage.prepare_database(target)
    assert target.exists()
