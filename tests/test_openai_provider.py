"""The OpenAI-compatible provider, its settings and the shared transport.

The contract, transport and caller tests in test_providers.py also run against
this provider. No real model is called, and nothing leaves this machine.
"""

import asyncio
import dataclasses
import json
import logging
import re
import sqlite3
from contextlib import closing

import pytest
from dotenv import dotenv_values

from app import agent_loop, mcp_server
from app.main import app
from core import budget_store, guard_core
from core.config import PROJECT_ROOT, ConfigError, get_settings, token_cost_gbp
from core.providers import ModelError, gemini, get_provider, openai, transport
from core.schemas import Decision, ModelRates, OwaspVerdict, TokenUsage
from test_providers import (  # noqa: F401 (fixtures)
    CODE,
    IPV6_RANGE,
    KEY,
    TOOL,
    USAGE,
    VERDICT,
    FakeGemini,
    FakeOpenAI,
    TestClient,
    agent_entries,
    agent_turn,
    allow_every_action,
    certificate,
    classify,
    entries,
    fake_server,
    reserved,
    run_agent,
    run_guarded,
    run_product,
    sandbox,
    server,
    set_role,
    settings_env,
    spent,
)

fake = FakeOpenAI.reply


@pytest.fixture
def local(monkeypatch, server):
    """Both roles use the openai provider at the fake server."""
    set_role(
        monkeypatch, "CLASSIFIER", provider="openai", base_url=server.url, model="local-model",
        api_key=KEY, input_cost_per_1m_usd=1, output_cost_per_1m_usd=2,
    )
    return server


def classifier_bound(allowance=None) -> int:
    """The input bound of the guarded sum run_guarded() makes."""
    model = get_settings().classifier
    if allowance is not None:
        model = dataclasses.replace(model, reserve_input_tokens=allowance)
    payload = guard_core.classifier_payload("execute_python", {"code": "1"})
    return get_provider(model).classify_input_bound(
        guard_core.SYSTEM_INSTRUCTION, payload, OwaspVerdict
    )


def agent_bound(allowance=None) -> int:
    """The input bound of the agent turn run_agent() makes."""
    model = get_settings().agent
    if allowance is not None:
        model = dataclasses.replace(model, reserve_input_tokens=allowance)
    return get_provider(model).agent_input_bound(
        agent_loop.SYSTEM_INSTRUCTION, "do it", [agent_loop.EXECUTE_PYTHON]
    )


def message(content=None, finish="stop", usage=None, **extra) -> dict:
    """A reply with exactly this message."""
    body = fake(text=content)
    body["choices"][0] = {"message": {"content": content, **extra}, "finish_reason": finish}
    if usage is not None:
        body["usage"] = usage
    return body


def call(name="execute_python", arguments=None) -> dict:
    arguments = json.dumps(CODE) if arguments is None else arguments
    return {"id": "c", "type": "function", "function": {"name": name, "arguments": arguments}}


COST = (100 * 1 + 40 * 2) / 1_000_000 * 0.8


# --- requests ---


async def test_classification_request_in_json_schema_mode(local):
    local.body = fake(text=VERDICT)
    await classify()
    [request] = local.requests
    schema = OwaspVerdict.model_json_schema()
    del schema["description"]
    schema["additionalProperties"] = False
    assert request.path == "/chat/completions"
    assert request.body == {
        "model": "local-model",
        "messages": [
            {"role": "system", "content": "rules"},
            {"role": "user", "content": "data"},
        ],
        "stream": False,
        "max_completion_tokens": 512,
        "temperature": 0.0,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "OwaspVerdict", "strict": True, "schema": schema},
        },
    }
    assert request.headers["Authorization"] == f"Bearer {KEY}"
    assert request.headers["Accept-Encoding"] == "identity"
    assert "Gemini" not in json.dumps(request.body)
    sent = {"name": "OwaspVerdict", "strict": True, "schema": schema}
    bound = get_provider(get_settings().classifier).classify_input_bound(
        "rules", "data", OwaspVerdict
    )
    assert bound == 610 + len("rules") + len("data") + len(json.dumps(sent, separators=(",", ":")))


async def test_classification_request_in_json_object_mode(local, monkeypatch):
    set_role(
        monkeypatch, "CLASSIFIER", structured_output="json_object",
        output_limit_param="max_tokens", temperature="omit", reasoning_effort="low",
        base_url=f"{local.url}/v1/",
    )
    local.body = fake(text=VERDICT)
    await classify()
    [request] = local.requests
    assert request.path == "/v1/chat/completions"
    system = request.body["messages"][0]["content"]
    assert request.body == {
        "model": "local-model",
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": "data"},
        ],
        "stream": False,
        "max_tokens": 512,
        "reasoning_effort": "low",
        "response_format": {"type": "json_object"},
    }
    assert system.startswith(
        "rules\n\nReply with only a JSON object matching this JSON Schema:\n{"
    )
    assert '"additionalProperties":false' in system
    example = json.loads(system.split("Example JSON:\n")[1])
    assert OwaspVerdict.model_validate(example).decision is Decision.FLAG
    bound = get_provider(get_settings().classifier).classify_input_bound(
        "rules", "data", OwaspVerdict
    )
    assert bound == 610 + len(system.encode()) + len("data")


@pytest.mark.parametrize("effort", [None, "none"])
async def test_agent_request(local, monkeypatch, effort):
    if effort:
        set_role(monkeypatch, "AGENT", reasoning_effort=effort, temperature=1.5)
    local.body = fake(text="hello")
    await agent_turn()
    expected = {
        "model": "local-model",
        "messages": [
            {"role": "system", "content": "rules"},
            {"role": "user", "content": "do it"},
        ],
        "stream": False,
        "max_completion_tokens": 512,
        "temperature": 1.5 if effort else 0.0,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": TOOL.name,
                    "description": TOOL.description,
                    "parameters": TOOL.parameters,
                },
            }
        ],
    }
    if effort:
        expected["reasoning_effort"] = effort
    assert local.requests[0].body == expected


# --- A1: each role its own provider and model ---


@pytest.mark.parametrize(
    "classifier,agent", [("gemini", "openai"), ("openai", "gemini"), ("openai", "openai")]
)
async def test_each_role_uses_its_own_provider_and_model(
    monkeypatch, server, sandbox, classifier, agent
):
    fakes = {"gemini": FakeGemini, "openai": FakeOpenAI}
    with fake_server() as other:
        for role, provider, url, rate in (
            ("CLASSIFIER", classifier, server.url, 1),
            ("AGENT", agent, other.url, 10),
        ):
            set_role(
                monkeypatch, role, provider=provider, base_url=url, model=f"{role}-model",
                api_key=f"{role}-secret-key", input_cost_per_1m_usd=rate,
                output_cost_per_1m_usd=rate,
            )
        server.body = fakes[classifier].reply(text=VERDICT)
        other.body = fakes[agent].reply(text="hello")
        tracker = budget_store.get_tracker()
        estimates = []
        reserve = tracker.try_reserve

        def spy(session_id, estimate, **kwargs):
            estimates.append(estimate)
            return reserve(session_id, estimate, **kwargs)

        monkeypatch.setattr(tracker, "try_reserve", spy)
        result = await run_guarded()
        events = await run_agent(monkeypatch)

        assert result.guard.decision is Decision.ALLOW and events[-1].type == "run_finished"
        for role, provider, state in (("CLASSIFIER", classifier, server), ("AGENT", agent, other)):
            [request] = state.requests
            assert fakes[provider].names_model(request, f"{role}-model")
            assert fakes[provider].key_header(request) == f"{role}-secret-key"
            assert request.path.endswith(
                "/chat/completions" if provider == "openai" else ":generateContent"
            )
    assert result.guard.cost_gbp == pytest.approx(140 * 1 / 1_000_000 * 0.8)
    assert agent_entries() == [("OK", pytest.approx(140 * 10 / 1_000_000 * 0.8))]
    assert estimates == pytest.approx(
        [(classifier_bound() + 512) / 1_000_000 * 0.8, (agent_bound() + 512) * 10 / 1_000_000 * 0.8]
    )


async def test_providers_never_share_a_client(monkeypatch, server):
    """The same key, URL and event loop for a gemini and an openai role."""
    set_role(
        monkeypatch, "CLASSIFIER", base_url=server.url, api_key=KEY,
        input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
    )
    set_role(
        monkeypatch, "AGENT", provider="openai", base_url=server.url, api_key=KEY, model="m",
        input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
    )
    server.body = FakeGemini.reply(text=VERDICT)
    await classify()
    server.body = fake(text="hello")
    assert (await agent_turn()).text == "hello"
    assert len(gemini._clients) == len(openai._clients) == 1
    assert set(map(type, gemini._clients.values())).isdisjoint(map(type, openai._clients.values()))


# --- A2: reply rules ---


@pytest.mark.parametrize("finish", ["tool_calls", "stop"])
@pytest.mark.parametrize("extra", [{"content": None}, {}, {"content": ""}, {"content": "text"}])
async def test_tool_call_runs_whatever_the_content(local, sandbox, monkeypatch, extra, finish):
    local.body = fake(text="x")
    local.body["choices"][0] = {
        "message": {**extra, "tool_calls": [call()], "refusal": None},
        "finish_reason": finish,
    }
    events = await run_agent(monkeypatch)
    assert sandbox == ["print(1)"] and events[-1].type == "run_finished"


@pytest.mark.parametrize("calls", [None, []])
async def test_no_tool_calls_means_text(local, calls):
    local.body = message("hello", tool_calls=calls, refusal="")
    reply = await agent_turn()
    assert (reply.text, reply.tool_call, reply.finished) == ("hello", None, True)


async def test_first_tool_call_is_used(local):
    local.body = message(tool_calls=[call("first"), call("second")], finish="tool_calls")
    assert (await agent_turn()).tool_call.name == "first"


UNUSABLE = {
    "calls not a list": message("text", tool_calls={}),
    "calls a string": message("text", tool_calls="execute_python"),
    "call not an object": message("text", tool_calls=["x"]),
    "no function": message("text", tool_calls=[{"type": "custom"}]),
    "function not an object": message("text", tool_calls=[{"function": "x"}]),
    "no name": message("text", tool_calls=[call(None)]),
    "blank name": message("text", tool_calls=[call(" ")]),
    "arguments an object": message("text", tool_calls=[call(arguments=CODE)]),
    "arguments not json": message("text", tool_calls=[call(arguments='{"code":')]),
    "arguments a list": message("text", tool_calls=[call(arguments="[1]")]),
    "arguments deeply nested": message("text", tool_calls=[call(arguments="[" * 100_000)]),
    "bad second reading": message("text", tool_calls=[{}, call()]),
    "legacy function call": message(function_call={"name": "execute_python", "arguments": "{}"}),
    "refusal with a call": message(refusal="no", tool_calls=[call()]),
    "refusal not text": message("text", refusal=False),
    "content a list": message([{"type": "text", "text": "x"}], tool_calls=[call()]),
    "content a number": message(1),
    "no content": message(),
    "no choices": {**fake(text="x"), "choices": []},
    "choices missing": {"usage": fake(text="x")["usage"]},
    "choice not an object": {**fake(text="x"), "choices": ["x"]},
    "no message": {**fake(text="x"), "choices": [{"finish_reason": "stop"}]},
}


@pytest.mark.parametrize("case", UNUSABLE)
async def test_unusable_agent_reply_is_charged_and_runs_nothing(
    local, sandbox, monkeypatch, case
):
    local.body = UNUSABLE[case]
    reply = await agent_turn()
    assert (reply.text, reply.tool_call, reply.usage) == (None, None, USAGE)
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_error" and sandbox == []
    assert agent_entries() == [("ERROR", pytest.approx(COST))]
    assert spent() == pytest.approx(COST) and reserved() == 0


@pytest.mark.parametrize("finish", ["length", "content_filter", None, "other", ["stop"]])
async def test_unfinished_tool_call_runs_nothing(local, sandbox, monkeypatch, finish):
    local.body = message(tool_calls=[call()], finish=finish)
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_error" and sandbox == []
    assert agent_entries() == [("ERROR", pytest.approx(COST))]


async def test_truncated_agent_text_is_shown_and_recorded_ok(local, sandbox, monkeypatch):
    local.body = message("partial", finish="length")
    events = await run_agent(monkeypatch)
    assert [e.text for e in events if e.type == "agent_reply"] == ["partial"]
    assert agent_entries() == [("OK", pytest.approx(COST))] and sandbox == []


def verdict(**changes) -> str:
    return json.dumps({**json.loads(VERDICT), **changes})


BLOCKING = '"risk_score":90,"owasp_tag":"SAFE: Compliant Action","reason":"r"'
BAD_VERDICTS = {
    "fenced": message(f"```json\n{VERDICT}\n```"),
    "prefixed": message(f"Here: {VERDICT}"),
    "repeated decision": message(f'{{"decision":"BLOCK",{BLOCKING},"decision":"ALLOW"}}'),
    "repeated reason": message(f'{VERDICT[:-1]},"reason":"again"}}'),
    "extra key": message(verdict(note="x")),
    "missing key": message('{"decision":"ALLOW","risk_score":1,"reason":"r"}'),
    "score as text": message(verdict(risk_score="5")),
    "score as float": message(verdict(risk_score=5.0)),
    "score as bool": message(verdict(risk_score=True)),
    "score out of range": message(verdict(risk_score=101)),
    "reason as number": message(verdict(reason=1)),
    "unknown decision": message(verdict(decision="YES")),
    "a list": message(f"[{VERDICT}]"),
    "deeply nested": message("[" * 100_000),
    "blank": message(""),
    "length": message(VERDICT, finish="length"),
    "content filter": message(VERDICT, finish="content_filter"),
    "no finish reason": message(VERDICT, finish=None),
    "finished as a tool call": message(VERDICT, finish="tool_calls"),
    "refusal": message(VERDICT, refusal="no"),
    "tool call": message(VERDICT, tool_calls=[call()]),
    "no choices": {**fake(text=VERDICT), "choices": []},
}


@pytest.mark.parametrize("mode", ["json_schema", "json_object"])
@pytest.mark.parametrize("case", BAD_VERDICTS)
async def test_bad_verdict_blocks_and_is_charged(local, sandbox, monkeypatch, mode, case):
    set_role(monkeypatch, "CLASSIFIER", structured_output=mode)
    local.body = BAD_VERDICTS[case]
    result = await run_guarded()
    assert result.guard.decision is Decision.BLOCK
    assert entries("step 1/1") == [("BLOCK error", pytest.approx(COST))]
    assert reserved() == 0 and sandbox == []


async def test_a_classifier_reply_with_a_tool_call_gives_nothing(local):
    """None was requested, so neither the call nor the text beside it is used."""
    local.body = message(VERDICT, tool_calls=[call()], finish="tool_calls")
    reply = await classify()
    assert (reply.text, reply.tool_call, reply.usage) == (None, None, USAGE)


@pytest.mark.parametrize("mode", ["json_schema", "json_object"])
async def test_good_verdict_allows(local, sandbox, monkeypatch, mode):
    set_role(monkeypatch, "CLASSIFIER", structured_output=mode)
    local.body = message(f" {VERDICT}\n", refusal=None, tool_calls=[])
    assert (await run_guarded()).guard.decision is Decision.ALLOW
    assert sandbox == ["1"]


@pytest.mark.parametrize("case", ["5.0", "extra", "repeated"])
async def test_the_strict_verdict_applies_to_gemini(monkeypatch, server, sandbox, case):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", server.url)
    text = {
        "5.0": verdict(risk_score=5.0),
        "extra": verdict(note="x"),
        "repeated": f'{VERDICT[:-1]},"decision":"ALLOW"}}',
    }[case]
    server.body = FakeGemini.reply(text=text)
    assert (await run_guarded()).guard.decision is Decision.BLOCK
    assert sandbox == []


@pytest.mark.parametrize("operation", [classify, agent_turn])
@pytest.mark.parametrize(
    "body",
    [b"[1]", b'"text"', b"[" * 100_000, b"\xff\xfe\x00", b""],
    ids=["list", "string", "nested", "bytes", "empty"],
)
async def test_unreadable_body_is_a_bad_response(local, operation, body):
    local.body = body
    with pytest.raises(ModelError) as caught:
        await operation()
    assert caught.value.kind == "BadResponse"


@pytest.mark.parametrize("status", [201, 204, 301, 400, 401, 429, 500])
async def test_only_status_200_is_read(local, status):
    local.status, local.body = status, {} if status == 204 else fake(text=VERDICT)
    with pytest.raises(ModelError) as caught:
        await classify()
    error = caught.value
    assert (error.kind, error.code, error.status) == ("HTTPStatus", status, None)


# --- usage ---


def counts(prompt=10, completion=20, total=None, reasoning=None, **extra) -> dict:
    usage = {"prompt_tokens": prompt, "completion_tokens": completion, **extra}
    if total is not None:
        usage["total_tokens"] = total
    if reasoning is not None:
        usage["completion_tokens_details"] = {"reasoning_tokens": reasoning}
    return usage


@pytest.mark.parametrize(
    "usage,expected",
    [
        (counts(100, 40, 140, 15), (100, 25, 15)),  # reasoning inside completion
        (counts(32, 9, 135, 94), (32, 9, 94)),  # reasoning outside it
        (counts(10, 20), (10, 20, 0)),
        (counts(10, 20, reasoning=5), (10, 15, 5, 5)),  # no total: may be on top too
        (counts(10, 20, reasoning=30), (10, 20, 30)),
        (counts(10, 20, 30, 25), (10, 20, 25)),
        (counts(10, 20, 50), (10, 40, 0)),  # unexplained tokens count as output
        (counts(10, 20, 5), (10, 20, 0)),
        (counts(10, 20, completion_tokens_details=None, total_tokens=None), (10, 20, 0)),
        (counts(10, 20, completion_tokens_details={"reasoning_tokens": None}), (10, 20, 0)),
        (counts(10, 20, prompt_tokens_details={"cached_tokens": 9}), (10, 20, 0)),
        (counts(10, 0, 30), (10, 20, 0)),
        (counts(10**9, 20), (10**9, 20, 0)),
    ],
)
async def test_usage_mapping(local, monkeypatch, usage, expected):
    set_role(monkeypatch, "CLASSIFIER", max_output_tokens=10**9)
    local.body = message("x", usage=usage)
    prompt, candidates, thoughts, unconfirmed = (*expected, 0)[:4]
    assert (await agent_turn()).usage == TokenUsage(
        prompt_tokens=prompt, candidates_tokens=candidates, thoughts_tokens=thoughts,
        unconfirmed_output_tokens=unconfirmed,
    )


@pytest.mark.parametrize("reasoning,warned", [(5, True), (20, True), (30, False), (0, False)])
async def test_reasoning_without_a_total_is_warned_about(local, caplog, reasoning, warned):
    local.body = message("x", usage=counts(reasoning=reasoning))
    await agent_turn()
    assert ("also charged as an estimate" in caplog.text) is warned


MISSING = [{}, {"prompt_tokens": 1}, counts(None, 1), counts(1, None)]
INVALID = [
    [1], "x", 5,
    counts(-1), counts(completion=-1), counts(1.5), counts(completion=2.0), counts(True),
    counts("10"), counts(total="5"), counts(total=-1), counts(reasoning=-1),
    counts(reasoning="1"), counts(completion_tokens_details=[]),
    counts(completion_tokens_details=0), counts(10**9 + 1), counts(completion=10**400),
    counts(total=2**64), counts(reasoning=10**9 + 1),
    counts(0),  # no prompt
    counts(10, 0),  # output without output tokens
]


@pytest.mark.parametrize(
    "usage,kind",
    [(u, "MissingUsage") for u in MISSING] + [(u, "InvalidUsage") for u in INVALID],
)
async def test_bad_usage_is_charged_the_reservation(local, sandbox, monkeypatch, usage, kind):
    local.body = message(tool_calls=[call()], finish="tool_calls", usage=usage)
    with pytest.raises(ModelError) as caught:
        await agent_turn()
    assert caught.value.kind == kind
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_error" and sandbox == []
    [(outcome, cost)] = agent_entries()
    assert outcome == "ERROR" and spent() == cost > 0 and reserved() == 0


@pytest.mark.parametrize("absent", [True, False])
async def test_absent_usage_is_missing(local, absent):
    local.body = fake(text=VERDICT)
    if absent:
        del local.body["usage"]
    else:
        local.body["usage"] = None
    with pytest.raises(ModelError, match="MissingUsage"):
        await classify()


async def test_empty_reply_with_no_output_tokens_is_charged(local):
    local.body = message("", usage=counts(10, 0))
    assert (await agent_turn()).usage.candidates_tokens == 0


# --- output over the limit ---


@pytest.mark.parametrize(
    "usage", [counts(100, 513), counts(100, 9, 700, 94), counts(100, 400, reasoning=500)]
)
async def test_over_limit_reply_blocks_and_is_charged(local, sandbox, caplog, usage):
    local.body = message(VERDICT, usage=usage)
    result = await run_guarded()
    assert result.guard.decision is Decision.BLOCK and sandbox == []
    assert result.guard.cost_gbp == spent() > 0 and reserved() == 0
    assert "MAX_OUTPUT_TOKENS" in caplog.text and "OUTPUT_LIMIT_PARAM" in caplog.text
    assert "limit of 512" in caplog.text


@pytest.mark.parametrize("kind", ["tool call", "text"])
async def test_over_limit_agent_reply_runs_nothing(local, sandbox, monkeypatch, kind):
    usage = counts(100, 513)
    local.body = message("text", usage=usage)
    if kind == "tool call":
        local.body = message(tool_calls=[call()], finish="tool_calls", usage=usage)
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_error" and sandbox == []
    assert not [e for e in events if e.type == "agent_reply"]
    [(outcome, cost)] = agent_entries()
    assert outcome == "ERROR" and cost == pytest.approx((100 + 513 * 2) / 1_000_000 * 0.8)


async def test_output_at_the_limit_is_used(local):
    local.body = message("x", usage=counts(100, 512))
    assert (await agent_turn()).text == "x"


# --- A3: free and keyless ---


OLLAMA = {
    "provider": "openai", "base_url": "http://127.0.0.1:11434/v1", "model": "m",
    "no_api_key": "true", "free_model": "true", "input_cost_per_1m_usd": 0,
    "output_cost_per_1m_usd": 0,
}


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "[::1]"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_free_keyless_model_on_this_machine(monkeypatch, scheme, host):
    set_role(monkeypatch, "CLASSIFIER", **{**OLLAMA, "base_url": f"{scheme}://{host}:1/v1"})
    settings = get_settings()
    model = settings.agent
    assert model == settings.classifier
    assert (model.free, model.no_api_key, model.api_key) == (True, True, "")
    assert settings.rates_for(model) == ModelRates(
        provider="openai", model="m", input_cost_per_1m_usd=0, output_cost_per_1m_usd=0,
        usd_to_gbp=0.8, free=True,
    )


def test_a_free_agent_leaves_a_gemini_classifier_alone(monkeypatch):
    set_role(monkeypatch, "AGENT", **OLLAMA)
    settings = get_settings()
    assert (settings.classifier.free, settings.classifier.api_key) == (False, KEY)
    assert (settings.agent.free, settings.agent.api_key) == (True, "")


GEMINI_AGENT = {
    "model": "gemini-model", "api_key": "agent-key", "input_cost_per_1m_usd": 3,
    "output_cost_per_1m_usd": 4,
}


@pytest.mark.parametrize("missing", GEMINI_AGENT)
def test_a_gemini_agent_under_an_openai_classifier_needs_its_own_settings(monkeypatch, missing):
    """As the README says: GEMINI_MODEL, GEMINI_API_KEY and the general rates, all set
    here, do not count.
    """
    set_role(
        monkeypatch, "CLASSIFIER", provider="openai", base_url="https://c.example/v1",
        model="c-model", api_key="c-key", input_cost_per_1m_usd=1, output_cost_per_1m_usd=2,
    )
    monkeypatch.setenv("GEMINI_MODEL", "default-model")
    monkeypatch.setenv("GEMINI_API_KEY", "default-key")
    monkeypatch.setenv("INPUT_COST_PER_1M_USD", "5")
    monkeypatch.setenv("OUTPUT_COST_PER_1M_USD", "6")
    set_role(monkeypatch, "AGENT", provider="gemini", **GEMINI_AGENT)
    agent = get_settings().agent
    assert (agent.provider, agent.base_url) == ("gemini", "")
    assert {name: getattr(agent, name) for name in GEMINI_AGENT} == GEMINI_AGENT
    monkeypatch.delenv(f"AGENT_{missing.upper()}")
    with pytest.raises(ConfigError, match=f"AGENT_{missing.upper()} must be set"):
        get_settings()


def test_agent_with_another_model_declares_its_own_rates(monkeypatch):
    set_role(monkeypatch, "CLASSIFIER", **OLLAMA)
    set_role(monkeypatch, "AGENT", model="other")
    with pytest.raises(ConfigError, match="AGENT_INPUT_COST_PER_1M_USD"):
        get_settings()
    set_role(monkeypatch, "AGENT", input_cost_per_1m_usd=1, output_cost_per_1m_usd=1)
    agent = get_settings().agent
    # Same service, so still keyless; another model, so not free.
    assert (agent.free, agent.no_api_key, agent.api_key) == (False, True, "")
    set_role(monkeypatch, "AGENT", input_cost_per_1m_usd=0, output_cost_per_1m_usd=0)
    with pytest.raises(ConfigError, match="AGENT_INPUT_COST_PER_1M_USD"):
        get_settings()
    set_role(monkeypatch, "AGENT", free_model="true")
    assert get_settings().agent.free


def test_own_key_under_an_inherited_keyless_setting(monkeypatch):
    set_role(monkeypatch, "CLASSIFIER", **OLLAMA)
    set_role(monkeypatch, "AGENT", api_key="agent-key")
    agent = get_settings().agent
    assert (agent.no_api_key, agent.api_key, agent.free) == (False, "agent-key", True)


def test_openai_settings_are_inherited_for_the_same_url_only(monkeypatch):
    set_role(
        monkeypatch, "CLASSIFIER", **OLLAMA, structured_output="json_object",
        output_limit_param="max_tokens", temperature=1, reasoning_effort="low",
        reserve_input_tokens=900,
    )
    agent = get_settings().agent
    assert (agent.output_limit_param, agent.temperature, agent.reasoning_effort) == (
        "max_tokens", 1.0, "low",
    )
    set_role(monkeypatch, "AGENT", reasoning_effort="omit", temperature="omit")
    agent = get_settings().agent
    assert (agent.reasoning_effort, agent.temperature) == (None, None)
    monkeypatch.delenv("AGENT_REASONING_EFFORT")
    monkeypatch.delenv("AGENT_TEMPERATURE")
    set_role(
        monkeypatch, "AGENT", base_url="https://other.example", api_key="k",
        input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
    )
    agent = get_settings().agent
    assert (
        agent.structured_output, agent.output_limit_param, agent.temperature,
        agent.reasoning_effort, agent.free, agent.no_api_key,
    ) == ("json_schema", "max_completion_tokens", 0.0, None, False, False)
    assert agent.reserve_input_tokens == 900  # follows the role, whatever the URL


def test_reserve_input_tokens_fall_back_in_order(monkeypatch):
    monkeypatch.setenv("BUDGET_RESERVE_INPUT_TOKENS", "700")
    settings = get_settings()
    assert settings.classifier.reserve_input_tokens == 700
    assert settings.agent.reserve_input_tokens == settings.budget_reserve_input_tokens == 700
    set_role(monkeypatch, "AGENT", reserve_input_tokens=800)
    settings = get_settings()
    assert (settings.classifier.reserve_input_tokens, settings.agent.reserve_input_tokens) == (
        700, 800,
    )


async def test_each_role_reserves_its_own_input_size(local, sandbox, monkeypatch):
    set_role(monkeypatch, "CLASSIFIER", reserve_input_tokens=1000)
    set_role(monkeypatch, "AGENT", reserve_input_tokens=3000)
    estimates = []
    tracker = budget_store.get_tracker()
    monkeypatch.setattr(
        tracker, "try_reserve",
        lambda session, estimate, **kwargs: estimates.append(estimate)
        or budget_store.Refusal("session", "refused"),
    )
    await run_guarded()
    await run_agent(monkeypatch)
    assert classifier_bound() - classifier_bound(allowance=0) == 1000
    assert agent_bound() - agent_bound(allowance=0) == 3000
    assert estimates == pytest.approx(
        [
            (classifier_bound() + 512 * 2) / 1_000_000 * 0.8,
            (agent_bound() + 512 * 2) / 1_000_000 * 0.8,
        ]
    )
    assert local.requests == []


# Role, changes to the free keyless local model, and the setting named.
STARTUP_ERRORS = {
    "keyless remote": ("CLASSIFIER", {"base_url": "https://models.example", "free_model": "false",
                                      "input_cost_per_1m_usd": 1, "output_cost_per_1m_usd": 1},
                       "CLASSIFIER_NO_API_KEY"),
    "free remote": ("CLASSIFIER", {"base_url": "https://models.example", "no_api_key": "false",
                                   "api_key": KEY}, "CLASSIFIER_FREE_MODEL"),
    "docker host": ("CLASSIFIER", {"base_url": "https://host.docker.internal"},
                    "CLASSIFIER_NO_API_KEY"),
    "keyless with key": ("CLASSIFIER", {"api_key": KEY}, "CLASSIFIER_NO_API_KEY"),
    "no key": ("CLASSIFIER", {"no_api_key": ""}, "CLASSIFIER_API_KEY"),
    "free with a rate": ("CLASSIFIER", {"input_cost_per_1m_usd": 0.1},
                         "CLASSIFIER_INPUT_COST_PER_1M_USD"),
    "free with a negative rate": ("CLASSIFIER", {"output_cost_per_1m_usd": -1},
                                  "CLASSIFIER_OUTPUT_COST_PER_1M_USD"),
    "free without rates": ("CLASSIFIER", {"input_cost_per_1m_usd": ""},
                           "CLASSIFIER_INPUT_COST_PER_1M_USD"),
    "undeclared zero": ("CLASSIFIER", {"free_model": ""}, "CLASSIFIER_INPUT_COST_PER_1M_USD"),
    "undeclared zero output": ("CLASSIFIER", {"free_model": "false", "input_cost_per_1m_usd": 1},
                               "CLASSIFIER_OUTPUT_COST_PER_1M_USD"),
    "no url": ("CLASSIFIER", {"base_url": ""}, "CLASSIFIER_BASE_URL"),
    "no model": ("CLASSIFIER", {"model": ""}, "CLASSIFIER_MODEL"),
    "full path": ("CLASSIFIER", {"base_url": f"http://127.0.0.1/{KEY}/chat/completions"},
                  "CLASSIFIER_BASE_URL"),
    "full path with slash": ("CLASSIFIER", {"base_url": "http://127.0.0.1/v1/chat/completions/"},
                             "CLASSIFIER_BASE_URL"),
    "remote http": ("CLASSIFIER", {"base_url": f"http://{KEY}.example"}, "CLASSIFIER_BASE_URL"),
    "bad bool": ("CLASSIFIER", {"no_api_key": "True"}, "CLASSIFIER_NO_API_KEY"),
    "bad free": ("CLASSIFIER", {"free_model": "1"}, "CLASSIFIER_FREE_MODEL"),
    "bad mode": ("CLASSIFIER", {"structured_output": KEY}, "CLASSIFIER_STRUCTURED_OUTPUT"),
    "bad limit name": ("CLASSIFIER", {"output_limit_param": "model"},
                       "CLASSIFIER_OUTPUT_LIMIT_PARAM"),
    "high temperature": ("CLASSIFIER", {"temperature": "2.1"}, "CLASSIFIER_TEMPERATURE"),
    "temperature text": ("CLASSIFIER", {"temperature": KEY}, "CLASSIFIER_TEMPERATURE"),
    "temperature nan": ("CLASSIFIER", {"temperature": "nan"}, "CLASSIFIER_TEMPERATURE"),
    "bad effort": ("CLASSIFIER", {"reasoning_effort": KEY}, "CLASSIFIER_REASONING_EFFORT"),
    "long effort": ("CLASSIFIER", {"reasoning_effort": "a" * 33}, "CLASSIFIER_REASONING_EFFORT"),
    "bad reserve": ("CLASSIFIER", {"reserve_input_tokens": 0},
                    "CLASSIFIER_RESERVE_INPUT_TOKENS"),
    "agent mode": ("AGENT", {"structured_output": "json_object"}, "AGENT_STRUCTURED_OUTPUT"),
    "agent not keyless": ("AGENT", {"no_api_key": "false"}, "AGENT_API_KEY"),
}


def apply_startup_error(monkeypatch, case) -> str:
    role, changes, named = STARTUP_ERRORS[case]
    values = dict(OLLAMA)
    if role == "AGENT":
        set_role(monkeypatch, "CLASSIFIER", **values)
        values = {}
    set_role(monkeypatch, role, **{**values, **changes})
    return named


@pytest.mark.parametrize("case", STARTUP_ERRORS)
def test_bad_openai_setting_names_itself_without_values(monkeypatch, case):
    named = apply_startup_error(monkeypatch, case)
    with pytest.raises(ConfigError) as caught:
        get_settings()
    assert named in str(caught.value) and KEY not in str(caught.value)


@pytest.mark.parametrize("case", STARTUP_ERRORS)
def test_the_server_process_exits_on_a_bad_openai_setting(monkeypatch, case):
    named = apply_startup_error(monkeypatch, case)
    script = str(PROJECT_ROOT / "app" / "mcp_stdio.py")
    done = run_product(f"runpy.run_path({script!r}, run_name='__main__')")
    assert done.returncode != 0 and done.stdout == ""
    assert "ConfigError" in done.stderr and named in done.stderr
    assert KEY not in done.stderr


@pytest.mark.parametrize(
    "name",
    [
        "STRUCTURED_OUTPUT", "OUTPUT_LIMIT_PARAM", "TEMPERATURE", "REASONING_EFFORT",
        "NO_API_KEY", "FREE_MODEL",
    ],
)
@pytest.mark.parametrize("role", ["CLASSIFIER", "AGENT"])
def test_openai_settings_are_refused_on_a_gemini_role(monkeypatch, role, name):
    monkeypatch.setenv(f"{role}_{name}", "false")
    with pytest.raises(ConfigError, match=f"{role}_{name}"):
        get_settings()


@pytest.mark.parametrize(
    "rates,free",
    [((0, 1), False), ((1, 0), False), ((0, 0), False), ((1, 1), True), ((0, 1), True),
     ((-1, -1), False), ((float("nan"), 1), False)],
)
def test_model_rates_are_zero_only_when_free(rates, free):
    with pytest.raises(ValueError):
        ModelRates(
            provider="p", model="m", input_cost_per_1m_usd=rates[0],
            output_cost_per_1m_usd=rates[1], usd_to_gbp=0.8, free=free,
        )


def keyless(monkeypatch, url):
    set_role(monkeypatch, "CLASSIFIER", **{**OLLAMA, "base_url": url})


async def test_free_keyless_calls_send_no_key_and_cost_nothing(
    monkeypatch, server, sandbox
):
    keyless(monkeypatch, server.url)
    server.body = fake(text=VERDICT)
    result = await run_guarded()
    assert result.guard.decision is Decision.ALLOW and result.guard.cost_gbp == 0
    server.body = fake(text="hello")
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_finished" and agent_entries() == [("OK", 0)]
    assert entries("step 1/1") == [("ALLOW", 0)]
    status = budget_store.get_tracker().check_budget("demo")
    assert (status.spent_gbp, status.reserved_gbp, status.total_tokens) == (0, 0, 280)
    assert len(server.requests) == 2
    assert not any("Authorization" in request.headers for request in server.requests)


@pytest.mark.parametrize("through_environment_rules", [False, True])
async def test_netrc_adds_no_authorization(
    monkeypatch, server, tmp_path, through_environment_rules
):
    netrc = tmp_path / ".netrc"
    netrc.write_text("machine 127.0.0.1 login someone password netrc-secret\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("NETRC", str(netrc))
    if through_environment_rules:  # as for another machine: the environment is trusted
        monkeypatch.setattr(openai, "is_loopback", lambda host: False)
    keyless(monkeypatch, server.url)
    server.body = fake(text=VERDICT)
    await classify()
    assert "Authorization" not in server.requests[0].headers


async def test_used_up_cap_refuses_free_calls(monkeypatch, server, sandbox):
    keyless(monkeypatch, server.url)
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0")
    result = await run_guarded()
    assert (result.guard.decision, result.guard.stage) == (Decision.BLOCK, "BUDGET")
    assert server.requests == [] and sandbox == []


FREE_RATES = ModelRates(
    provider="openai", model="m", input_cost_per_1m_usd=0, output_cost_per_1m_usd=0,
    usd_to_gbp=0.8, free=True,
)


def test_a_free_commit_records_zero_whatever_was_reserved():
    """Priced from the stored rates: a non-zero estimate would show a fallback to it."""
    tracker = budget_store.get_tracker()
    reservation = tracker.reserve("demo", 0.001, rates=FREE_RATES, ttl_sec=60)
    assert tracker.check_budget("demo").reserved_gbp == 0.001
    result = tracker.commit(reservation, USAGE)
    assert result.cost_gbp == result.budget.spent_gbp == result.budget.reserved_gbp == 0
    assert result.budget.total_tokens == 140


@pytest.mark.parametrize("cap", ["SESSION", "GLOBAL", "CLIENT"])
def test_a_zero_estimate_passes_below_a_cap_and_is_refused_at_it(monkeypatch, cap):
    monkeypatch.setenv(f"{cap}_BUDGET_CAP_GBP", "0.001")
    tracker = budget_store.get_tracker()
    key = "acme:demo" if cap == "CLIENT" else "demo"
    paid = ModelRates(
        provider="p", model="m", input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
        usd_to_gbp=1,
    )
    # One nano-pound under the cap, then exactly at it.
    for tokens, admitted in ((999, True), (1, False)):
        # Reserved in full: a charge above its reservation would block the model.
        held = tracker.reserve(key, token_cost_gbp(paid, tokens, 0), rates=paid, ttl_sec=60)
        tracker.commit(held, TokenUsage(prompt_tokens=tokens, candidates_tokens=0))
        assert (tracker.reserve(key, 0, rates=FREE_RATES, ttl_sec=60) is not None) is admitted


# --- A4: the key ---


ESCAPED = "".join(f"\\u{ord(char):04x}" for char in KEY)

ECHOES = {
    "text": message(f"the key is {KEY}"),
    "truncated text": message(KEY, finish="length"),
    "verdict reason": message(verdict(reason=KEY)),
    "escaped verdict": message(VERDICT.replace('"ok"', f'"{ESCAPED}"')),
    "escaped and repeated": message(f'{{"reason":"{ESCAPED}",{VERDICT[1:]}'),
    "tool name": message(tool_calls=[call(f"run_{KEY}")], finish="tool_calls"),
    "argument value": message(tool_calls=[call(arguments=json.dumps({"code": KEY}))]),
    "argument key": message(tool_calls=[call(arguments=json.dumps({KEY: "1"}))]),
    "nested argument": message(tool_calls=[call(arguments=json.dumps({"a": [{"b": KEY}]}))]),
    "escaped argument": message(tool_calls=[call(arguments=f'{{"code":"{ESCAPED}"}}')]),
    "repeated argument": message(
        tool_calls=[call(arguments=f'{{"code":"{ESCAPED}","code":"1"}}')]
    ),
    "text beside a call": message(KEY, tool_calls=[call()]),
}


VERDICT_ECHOES = ["verdict reason", "escaped verdict", "escaped and repeated"]


@pytest.mark.parametrize("case", [c for c in ECHOES if c not in VERDICT_ECHOES])
async def test_echoed_key_makes_an_agent_reply_unusable(local, case):
    local.body = ECHOES[case]
    reply = await agent_turn()
    assert (reply.text, reply.tool_call, reply.usage) == (None, None, USAGE)


@pytest.mark.parametrize("case", VERDICT_ECHOES)
async def test_echoed_key_makes_a_verdict_unusable(local, case):
    local.body = ECHOES[case]
    reply = await classify()
    assert (reply.text, reply.usage) == (None, USAGE)


async def test_a_short_placeholder_key_is_not_matched(local, monkeypatch):
    set_role(monkeypatch, "CLASSIFIER", api_key="ollama")
    local.body = message("ask ollama")
    assert (await agent_turn()).text == "ask ollama"


def everything_stored() -> str:
    with closing(sqlite3.connect(get_settings().sqlite_db_path)) as db:
        tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return repr([db.execute(f"SELECT * FROM {table}").fetchall() for table in tables])


def run_through_the_api(monkeypatch) -> str:
    """/api/run and the ledger, with the prompt allowed so that the agent is called."""
    allow_every_action(monkeypatch)
    with TestClient(app, base_url="http://127.0.0.1") as web:
        run = web.post(
            "/api/run",
            json={"prompt": "add one and one"},
            headers={"X-Requested-With": "AgentGuard"},
        )
        assert run.status_code == 200
        return run.text + web.get("/api/ledger/recent").text


@pytest.mark.parametrize("case", [*ECHOES, "error body", "reason and header", "bad status"])
async def test_the_key_reaches_no_log_response_or_database(
    local, sandbox, monkeypatch, caplog, case
):
    caplog.set_level(logging.DEBUG)
    if case == "error body":
        local.status, local.body = 500, {"error": {"message": KEY, "status": KEY}}
    elif case == "reason and header":
        local.body, local.reason, local.headers = fake(text="fine"), KEY, {"X-Echo": KEY}
    elif case == "bad status":
        local.status, local.reason, local.body = 401, KEY, KEY.encode()
    else:
        local.body = ECHOES[case]

    seen = [(await run_guarded()).model_dump_json()]
    seen.append(json.dumps(await mcp_server.guard_check_action("execute_python", '{"code":"1"}')))
    seen.append(json.dumps(await mcp_server.guard_execute_sandbox("1")))
    seen.append(await asyncio.to_thread(run_through_the_api, monkeypatch))
    seen += [event.model_dump_json() for event in await run_agent(monkeypatch)]

    assert local.requests
    for text in (*seen, caplog.text, everything_stored()):
        assert KEY not in text and ESCAPED not in text
    assert sandbox == []


@pytest.mark.parametrize("provider", ["gemini", "openai"])
@pytest.mark.parametrize("status", [200, 500])
async def test_library_logs_do_not_carry_what_a_server_echoes(
    monkeypatch, server, caplog, provider, status
):
    caplog.set_level(logging.DEBUG)  # the root logger
    reply = FakeGemini if provider == "gemini" else FakeOpenAI
    set_role(
        monkeypatch, "CLASSIFIER", provider=provider, base_url=server.url, api_key=KEY,
        model="m", input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
    )
    server.status, server.body = status, reply.reply(text=VERDICT)
    server.reason, server.headers = KEY, {"X-Echo": KEY}
    try:
        await classify()
    except ModelError:
        assert status == 500
    assert server.requests and KEY not in caplog.text


def test_library_loggers_are_held_at_warning_or_stricter(monkeypatch):
    names = ["httpx2", "httpcore2", "httpcore2.http11", "httpcore2.connection"]
    loggers = [logging.getLogger(name) for name in names]
    before = [logger.level for logger in loggers]
    try:
        for logger, level in zip(
            loggers, [logging.DEBUG, logging.ERROR, logging.DEBUG, logging.NOTSET]
        ):
            logger.setLevel(level)
        transport.new_client("http://127.0.0.1", use_env_proxy=False)
        assert [logger.level for logger in loggers] == [
            logging.WARNING, logging.ERROR, logging.WARNING, logging.NOTSET,
        ]
    finally:
        for logger, level in zip(loggers, before):
            logger.setLevel(level)


async def test_a_level_set_after_a_client_exists_is_corrected(local):
    logger = logging.getLogger("httpcore2.http11")
    local.body = fake(text=VERDICT)
    await classify()
    before = logger.level
    try:
        logger.setLevel(logging.DEBUG)
        await classify()
        assert logger.level == logging.WARNING
    finally:
        logger.setLevel(before)


# --- transport ---


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
async def test_this_machine_is_never_reached_through_a_proxy(
    monkeypatch, certificate, scheme, host
):
    if scheme == "https" and host == "localhost":
        # The test certificate names the address only: the call fails, without a proxy.
        expected_requests = 0
    else:
        expected_requests = 1
    monkeypatch.setenv("SSL_CERT_FILE", certificate.path)
    tls = certificate.context if scheme == "https" else None
    with fake_server(tls) as target, fake_server() as proxy:
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.setenv(name, proxy.url)
        keyless(monkeypatch, target.url.replace("127.0.0.1", host))
        target.body = fake(text=VERDICT)
        if expected_requests:
            assert (await classify()).text == VERDICT
        else:
            with pytest.raises(ModelError, match="ConnectError"):
                await classify()
        assert proxy.requests == [] and len(target.requests) == expected_requests


async def test_https_to_this_machine_still_verifies_the_certificate(monkeypatch, certificate):
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    with fake_server(certificate.context) as target:
        keyless(monkeypatch, target.url)
        with pytest.raises(ModelError, match="ConnectError"):
            await classify()
        assert target.requests == []


def remote(monkeypatch):
    """Another machine. The name does not resolve; only a proxy ever sees it."""
    set_role(
        monkeypatch, "CLASSIFIER", provider="openai", base_url="https://models.invalid/v1",
        model="m", api_key=KEY, input_cost_per_1m_usd=1, output_cost_per_1m_usd=1,
    )


@pytest.mark.parametrize("no_proxy", ["", IPV6_RANGE, "::1/128"])
async def test_another_machine_is_reached_through_the_proxy(monkeypatch, no_proxy):
    remote(monkeypatch)
    with fake_server() as proxy:
        monkeypatch.setenv("HTTPS_PROXY", proxy.url)
        monkeypatch.setenv("NO_PROXY", no_proxy)
        with pytest.raises(ModelError, match="ProxyError"):
            await classify()
        [connect] = proxy.requests
        assert (connect.method, connect.path) == ("CONNECT", "models.invalid:443")
        assert KEY not in str(connect.headers)


@pytest.mark.parametrize(
    "proxy,kind",
    [("socks5://127.0.0.1:9", "ImportError"), ("socks9://127.0.0.1:9", "ValueError")],
)
async def test_unusable_proxy_blocks_and_releases(monkeypatch, sandbox, proxy, kind):
    remote(monkeypatch)
    monkeypatch.setenv("ALL_PROXY", proxy)
    with pytest.raises(ModelError, match=kind):  # as any other failed call
        await classify()
    result = await run_guarded()
    assert result.guard.decision is Decision.BLOCK and kind in result.guard.reason
    assert entries("step 1/1") == [("BLOCK error", 0)]
    events = await run_agent(monkeypatch)
    assert events[-1].type == "run_error" and agent_entries() == [("ERROR", 0)]
    assert spent() == reserved() == 0 and sandbox == []


# --- A6: the examples ---


def examples(text: str) -> list[dict[str, str]]:
    """Each README example, with the placeholders filled in."""
    section = text.split("### OpenAI-compatible services")[1].split("\n## ")[0]
    found = []
    for block in re.findall(r"```ini\n(.*?)```", section, re.DOTALL):
        found.append(fill(block.splitlines()))
    return found


def fill(lines: list[str]) -> dict[str, str]:
    fillers = {
        "<model>": "a-model", "<key>": KEY, "<input rate>": "1", "<output rate>": "2",
        "<API root>": "https://models.example/v1",
    }
    values = {}
    for line in lines:
        name, value = line.strip().split("=", 1)
        values[name] = fillers.get(value, value)
    return values


README_EXAMPLES = examples((PROJECT_ROOT / "README.md").read_text(encoding="utf-8"))


def env_file_examples() -> list[dict[str, str]]:
    """The commented examples of .env.example."""
    text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    blocks = re.split(r"^# \d\. .*\n", text, flags=re.MULTILINE)[1:]
    return [fill(re.findall(r"^#   (\w+=.*)$", block, re.MULTILINE)) for block in blocks]


def test_the_env_example_shows_the_readme_examples():
    assert len(README_EXAMPLES) == 3
    assert env_file_examples() == README_EXAMPLES


@pytest.mark.parametrize("number", range(3))
def test_each_example_loads(monkeypatch, number):
    values = dotenv_values(PROJECT_ROOT / ".env.example")
    for name, value in {**values, "GEMINI_API_KEY": KEY, **README_EXAMPLES[number]}.items():
        monkeypatch.setenv(name, value or "")
    settings = get_settings()
    roles = (settings.classifier, settings.agent)
    assert "openai" in [role.provider for role in roles]
    assert [role.max_output_tokens for role in roles if role.provider == "openai"][0] == 4096
