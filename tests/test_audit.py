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


def test_an_invalid_input_setting_stops_the_start(monkeypatch):
    monkeypatch.setenv("AUDIT_STORE_INPUT", "yes")
    with pytest.raises(ConfigError):
        get_settings()
    assert audit.store_input_enabled() is False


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
        return reply().usage if False else _usage(), "hi", None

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
