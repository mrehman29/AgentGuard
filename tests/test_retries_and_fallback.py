"""Tests for Issue #40: retries, clear errors, optional fallback, and client shutdown (AC 1-5)."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from app import agent_loop, mcp_server
from app.main import app
from core import budget_store, guard_core, pipeline, providers
from core.config import ConfigError, get_settings, token_cost_gbp
from core.providers import (
    ModelError,
    ModelReply,
    gemini as gemini_provider,
    openai as openai_provider,
)
from core.providers.base import ModelProvider
from core.schemas import CommitCancelled, Decision, OwaspTag, OwaspVerdict, Stage, TokenUsage
from core.storage import AuditQuery

USAGE = TokenUsage(prompt_tokens=20, candidates_tokens=10)
ALLOW_REPLY = ModelReply(
    text=OwaspVerdict(
        decision=Decision.ALLOW,
        risk_score=0,
        owasp_tag=OwaspTag.SAFE,
        reason="safe",
    ).model_dump_json(),
    usage=USAGE,
    finished=True,
)


@pytest.fixture(autouse=True)
def _isolate_state(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "guard_state.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "key-111")
    monkeypatch.setenv("MODEL_MAX_RETRIES", "2")
    monkeypatch.setenv("MODEL_RETRY_BACKOFF_SEC", "0.01")
    monkeypatch.setattr(budget_store, "_tracker", None)
    yield
    monkeypatch.setattr(budget_store, "_tracker", None)


class _StubProvider(ModelProvider):
    def __init__(self, model, outcomes: list[Exception | ModelReply], seen: list[str]) -> None:
        super().__init__(model)
        self._outcomes = outcomes
        self._seen = seen

    def classify_input_bound(self, system: str, payload: str, schema) -> int:
        return 100

    def agent_input_bound(self, system: str, prompt: str, tools) -> int:
        return 100

    async def classify(self, system: str, payload: str, schema) -> ModelReply:
        self._seen.append(f"{self.model.provider}/{self.model.model}")
        item = self._outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def agent_turn(self, system: str, prompt: str, tools) -> ModelReply:
        raise NotImplementedError


# --- AC1 & AC2: Bounded retries with backoff on 429/503, per-attempt budgeting, fail closed ---


@pytest.mark.asyncio
async def test_classifier_retries_429_then_succeeds_and_releases_429(monkeypatch):
    seen: list[str] = []
    outcomes: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", 429, "TOO_MANY_REQUESTS", billable=False),
        ALLOW_REPLY,
    ]
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes, seen))
    monkeypatch.setattr(guard_core.asyncio, "sleep", fake_sleep)

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id="r-429")
    assert ev.decision is Decision.ALLOW
    assert len(seen) == 2
    assert len(sleeps) == 1 and sleeps[0] > 0


@pytest.mark.asyncio
async def test_classifier_retries_503_then_succeeds_and_accumulates_billable_cost(monkeypatch):
    seen: list[str] = []
    outcomes: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", 503, "UNAVAILABLE", billable=True),
        ALLOW_REPLY,
    ]
    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes, seen))

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(guard_core.asyncio, "sleep", no_sleep)

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id="r-503")
    assert ev.decision is Decision.ALLOW
    assert len(seen) == 2
    # First 503 attempt was billed as estimated + second attempt was billed
    assert ev.cost_estimated is True
    assert ev.cost_gbp > 0


@pytest.mark.asyncio
async def test_classifier_stops_retrying_when_budget_exhausted(monkeypatch):
    # Cap allows ~1 reservation, not 2
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.002")
    seen: list[str] = []
    outcomes: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", 503, "UNAVAILABLE", billable=True),
        ALLOW_REPLY,
    ]
    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes, seen))

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(guard_core.asyncio, "sleep", no_sleep)

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id="r-cap")
    assert ev.decision is Decision.BLOCK
    assert ev.stage is Stage.BUDGET
    assert len(seen) == 1
    # The refused retry keeps the cost the first attempt settled at: its full estimate.
    settings = get_settings()
    model = settings.classifier
    settled = token_cost_gbp(settings.rates_for(model), 100, model.max_output_tokens)
    assert settled > 0
    assert ev.cost_gbp == pytest.approx(settled)
    assert ev.cost_estimated is True
    status = await budget_store.get_tracker().acheck_budget("r-cap")
    assert ev.cost_gbp == pytest.approx(status.spent_gbp)


async def _run_screened(session_id):
    await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id=session_id)


async def _run_pipeline(session_id):
    await pipeline.execute_guarded("Add.", "execute_python", {"code": "print(1)"}, session_id)


@pytest.mark.parametrize("run", [_run_screened, _run_pipeline])
@pytest.mark.parametrize("where", ["backoff", "second attempt"])
@pytest.mark.asyncio
async def test_cancellation_after_a_billable_503_records_every_attempts_cost(
    monkeypatch, run, where
):
    waiting = asyncio.Event()
    outcomes: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", 503, "UNAVAILABLE", billable=True)
    ]

    async def hang(*_):
        waiting.set()
        await asyncio.Event().wait()

    class _Provider(_StubProvider):
        async def classify(self, system: str, payload: str, schema) -> ModelReply:
            if not self._outcomes:
                await hang()
            return await super().classify(system, payload, schema)

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(guard_core, "get_provider", lambda m: _Provider(m, outcomes, []))
    monkeypatch.setattr(guard_core.asyncio, "sleep", hang if where == "backoff" else no_sleep)

    task = asyncio.create_task(run("r-cancel"))
    async with asyncio.timeout(10):
        await waiting.wait()
        task.cancel("stop")
        with pytest.raises(CommitCancelled) as caught:
            await task
    assert caught.value.args == ("stop",)

    settings = get_settings()
    model = settings.classifier
    attempt = token_cost_gbp(settings.rates_for(model), 100, model.max_output_tokens)
    expected = attempt * (1 if where == "backoff" else 2)
    tracker = budget_store.get_tracker()
    status = await tracker.acheck_budget("r-cancel")
    assert status.spent_gbp == pytest.approx(expected) and status.reserved_gbp == 0
    page = await tracker.aaudit_page(AuditQuery(), limit=10)
    assert len(page.rows) == 1
    assert page.rows[0]["cost_gbp"] == pytest.approx(status.spent_gbp)
    assert page.rows[0]["estimated"]
    assert caught.value.result.cost_gbp == pytest.approx(expected)


@pytest.mark.parametrize(
    "exc",
    [
        ModelError("HTTPStatus", 400, "BAD_REQUEST", billable=False),
        ModelError("HTTPStatus", 401, "UNAUTHORIZED", billable=False),
        ModelError("HTTPStatus", 500, "INTERNAL", billable=True),
        TimeoutError(),
    ],
)
@pytest.mark.asyncio
async def test_non_retryable_errors_do_not_retry(monkeypatch, exc):
    seen: list[str] = []
    outcomes: list[Exception | ModelReply] = [exc, ALLOW_REPLY]
    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes, seen))

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id="r-noretry")
    assert ev.decision is Decision.BLOCK
    assert len(seen) == 1


@pytest.mark.parametrize(
    ("var", "val"),
    [
        ("MODEL_MAX_RETRIES", "-1"),
        ("MODEL_MAX_RETRIES", "6"),
        ("MODEL_RETRY_BACKOFF_SEC", "0"),
        ("MODEL_RETRY_BACKOFF_SEC", "10.1"),
        ("CLASSIFIER_FALLBACK_PROVIDER", "openai"),
    ],
)
def test_invalid_retry_or_partial_fallback_raises_config_error(monkeypatch, var, val):
    monkeypatch.setenv(var, val)
    with pytest.raises(ConfigError):
        get_settings()


# --- AC3: Clear "rate limited" / "model unavailable" messages in guard, agent_loop, and MCP ---


@pytest.mark.parametrize(
    ("code", "status", "billable", "phrase"),
    [
        (429, "TOO_MANY_REQUESTS", False, "rate limited"),
        (503, "UNAVAILABLE", True, "model unavailable"),
    ],
)
@pytest.mark.asyncio
async def test_exhausted_retries_report_clear_reason_in_guard_and_mcp(
    monkeypatch, code, status, billable, phrase
):
    seen: list[str] = []
    outcomes: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", code, status, billable=billable) for _ in range(3)
    ]
    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes, seen))

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(guard_core.asyncio, "sleep", no_sleep)

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id=f"ex-{code}")
    assert ev.decision is Decision.BLOCK
    assert ev.owasp_tag is OwaspTag.NA
    assert phrase in ev.reason.lower()
    assert len(seen) == 3

    # MCP guard_check_action surfaces the same clear reason
    outcomes2: list[Exception | ModelReply] = [
        ModelError("HTTPStatus", code, status, billable=billable) for _ in range(3)
    ]
    monkeypatch.setattr(guard_core, "get_provider", lambda m: _StubProvider(m, outcomes2, []))
    monkeypatch.setattr(mcp_server.auth, "is_stdio", lambda: True)
    mcp_res = await mcp_server.guard_check_action(
        tool_name="read_file", args_json='{"path": "README.md"}', session_id="m1"
    )
    assert phrase in mcp_res["reason"].lower()


@pytest.mark.asyncio
async def test_agent_loop_retries_and_fallback_and_clear_error(monkeypatch):
    # 1. Primary 429 -> 429 -> 429 -> agent_fallback succeeds
    monkeypatch.setenv("AGENT_FALLBACK_PROVIDER", "gemini")
    monkeypatch.setenv("AGENT_FALLBACK_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("AGENT_FALLBACK_INPUT_COST_PER_1M_USD", "0.30")
    monkeypatch.setenv("AGENT_FALLBACK_OUTPUT_COST_PER_1M_USD", "2.50")

    guard_outcomes: list[Exception | ModelReply] = [ALLOW_REPLY]
    monkeypatch.setattr(
        guard_core, "get_provider", lambda m: _StubProvider(m, guard_outcomes, [])
    )

    seen_models: list[str] = []

    async def fake_caller(prompt: str, settings):
        seen_models.append(settings.agent.model)
        if settings.agent.model != "gemini-2.5-flash":
            raise ModelError("HTTPStatus", 429, "TOO_MANY_REQUESTS", billable=False)
        return USAGE, "ok from fallback", None

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(agent_loop, "model_caller", fake_caller)
    monkeypatch.setattr(agent_loop.asyncio, "sleep", no_sleep)

    events = [ev async for ev in agent_loop.run_agent_workflow("hello", session_id="ag-fb")]
    assert seen_models == [
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash-lite",
        "gemini-2.5-flash",
    ]
    assert any(ev.type == "agent_reply" and ev.text == "ok from fallback" for ev in events)

    # 2. Exhausted 503 with no fallback -> clear "model unavailable" run_error
    monkeypatch.delenv("AGENT_FALLBACK_PROVIDER", raising=False)
    monkeypatch.delenv("AGENT_FALLBACK_MODEL", raising=False)
    monkeypatch.delenv("AGENT_FALLBACK_INPUT_COST_PER_1M_USD", raising=False)
    monkeypatch.delenv("AGENT_FALLBACK_OUTPUT_COST_PER_1M_USD", raising=False)
    guard_outcomes2: list[Exception | ModelReply] = [ALLOW_REPLY]
    monkeypatch.setattr(
        guard_core, "get_provider", lambda m: _StubProvider(m, guard_outcomes2, [])
    )

    async def always_503(prompt: str, settings):
        raise ModelError("HTTPStatus", 503, "UNAVAILABLE", billable=True)

    monkeypatch.setattr(agent_loop, "model_caller", always_503)
    events_503 = [ev async for ev in agent_loop.run_agent_workflow("hello", session_id="ag-503")]
    errs = [ev for ev in events_503 if ev.type == "run_error"]
    assert len(errs) == 1
    assert "model unavailable" in errs[0].message.lower()


# --- AC4: Optional classifier fallback, off by default ---


@pytest.mark.asyncio
async def test_classifier_fallback_off_by_default_and_used_when_configured(monkeypatch):
    assert get_settings().classifier_fallback is None
    assert get_settings().agent_fallback is None

    monkeypatch.setenv("CLASSIFIER_FALLBACK_PROVIDER", "openai")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_BASE_URL", "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_MODEL", "llama3")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_NO_API_KEY", "true")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_FREE_MODEL", "true")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_INPUT_COST_PER_1M_USD", "0")
    monkeypatch.setenv("CLASSIFIER_FALLBACK_OUTPUT_COST_PER_1M_USD", "0")

    seen: list[str] = []

    class _ProviderPerModel(ModelProvider):
        def classify_input_bound(self, system: str, payload: str, schema) -> int:
            return 100

        def agent_input_bound(self, system: str, prompt: str, tools) -> int:
            return 100

        async def classify(self, system: str, payload: str, schema) -> ModelReply:
            seen.append(f"{self.model.provider}/{self.model.model}")
            if self.model.provider == "gemini":
                raise ModelError("HTTPStatus", 429, "TOO_MANY_REQUESTS", billable=False)
            return ALLOW_REPLY

        async def agent_turn(self, system: str, prompt: str, tools) -> ModelReply:
            raise NotImplementedError

    monkeypatch.setattr(guard_core, "get_provider", lambda m: _ProviderPerModel(m))

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(guard_core.asyncio, "sleep", no_sleep)

    ev = await guard_core.evaluate_action("read_file", {"path": "README.md"}, session_id="fb-cls")
    assert ev.decision is Decision.ALLOW
    assert seen == [
        "gemini/gemini-3.5-flash-lite",
        "gemini/gemini-3.5-flash-lite",
        "gemini/gemini-3.5-flash-lite",
        "openai/llama3",
    ]
    page = await budget_store.get_tracker().aaudit_page(AuditQuery(), limit=10)
    assert page.rows[0]["model"] == "openai/llama3"


# --- AC5: Model clients are reused and closed cleanly ---


@pytest.mark.asyncio
async def test_client_reuse_and_clean_shutdown(monkeypatch):
    openai_provider._clients.clear()
    c1 = openai_provider._client("key-111", "http://127.0.0.1:11434/v1")
    c2 = openai_provider._client("key-111", "http://127.0.0.1:11434/v1")
    assert c1 is c2
    assert not c1.is_closed

    await providers.aclose_clients()
    assert c1.is_closed
    assert len(openai_provider._clients) == 0


def test_lifespan_shutdown_closes_cached_clients():
    openai_provider._clients.clear()
    gemini_provider._clients.clear()

    async def make_clients():
        openai_client = openai_provider._client("key-111", "http://127.0.0.1:11434/v1")
        gemini_client = gemini_provider._client("key-111", "")
        return [openai_client, *gemini_provider._http_clients[gemini_client]], gemini_client

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        assert client.get("/health").status_code == 200
        # On the loop of the lifespan, as a request would.
        http_clients, gemini_client = client.portal.call(make_clients)
        # The HTTP clients that the SDK really uses.
        api = gemini_client._api_client
        assert http_clients[1:] == [api._async_httpx_client, api._httpx_client]
        assert [http.is_closed for http in http_clients] == [False] * 3
        assert len(openai_provider._clients) == len(gemini_provider._clients) == 1

    assert [http.is_closed for http in http_clients] == [True] * 3
    assert openai_provider._clients == {} and gemini_provider._clients == {}
    assert gemini_client not in gemini_provider._http_clients
