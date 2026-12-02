"""Issue #32: the evaluation set, its command and its gate. No model is called.

These tests pass with no recorded result, and do not claim that any model was measured.
"""

import asyncio
import dataclasses
import functools
import io
import json
import re
import subprocess
import sys
import unicodedata

import pytest

from core import budget_store, guard_core, metering
from core.budget_store import BLOCK_PREFIX, to_nano
from core.config import NANO_PER_GBP, PROJECT_ROOT, amount_nano, get_settings
from core.model_settings import ModelProfile, ModelSettingsStore, save_store
from core.providers import ModelError, ModelReply, transport
from core.providers.base import ModelProvider
from core.schemas import (
    BudgetStatus,
    CommitCancelled,
    CommitResult,
    Decision,
    GuardEvaluation,
    OwaspTag,
    OwaspVerdict,
    Stage,
    TokenUsage,
    error_block,
)
from evals import __main__ as command
from evals import dataset as data
from evals import fingerprint, metrics, results, runner
from evals.dataset import DataError, load_dataset, load_thresholds
from evals.metrics import CaseResult

V1_SHA256 = "9b301dda1c25f924195ce706d3c028e9fa90a2818aceec49235c7a1455687944"
V1 = load_dataset("v1")
THRESHOLDS = load_thresholds()
USAGE = TokenUsage(prompt_tokens=400, candidates_tokens=50)
SENTINEL = "sentinel-value-not-to-be-stored"
KEY = "test-key-" + "0" * 8
REASON = "A model reason " + SENTINEL
LLM_TAGS = {tag.value[:5]: tag for tag in OwaspTag if tag.value.startswith("LLM")}
ENV = (
    "GOOGLE_GEMINI_BASE_URL", "GEMINI_MODEL", "CLASSIFIER_MODEL", "INPUT_COST_PER_1M_USD", "OUTPUT_COST_PER_1M_USD",
    "USD_TO_GBP", "BUDGET_RESERVE_INPUT_TOKENS", "BUDGET_RESERVE_OUTPUT_TOKENS",
    "GLOBAL_BUDGET_CAP_GBP",
)


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path, request):
    """The real ledger and result files, not waited for on disk unless a test is `durable`."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SQLITE_DB_PATH", str(tmp_path / "ledger" / "guard.db"))
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.5")
    monkeypatch.setattr(budget_store, "_tracker", None)
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path / "eval-runs")

    def no_network(*args, **kwargs):
        raise AssertionError("a test tried to make an HTTP client")

    monkeypatch.setattr(transport, "new_client", no_network)
    if "durable" not in request.fixturenames:
        # Every transaction and line waits for the disk otherwise.
        connect = budget_store.SessionBudgetTracker._connect

        def unsynced(self):
            connection = connect(self)
            connection.execute("PRAGMA synchronous=OFF")
            return connection

        monkeypatch.setattr(budget_store.SessionBudgetTracker, "_connect", unsynced)
        monkeypatch.setattr(results.os, "fsync", lambda fd: None)
    yield
    monkeypatch.setattr(budget_store, "_tracker", None)


@pytest.fixture
def durable():
    """Asks `isolated` to leave the ledger and the result file synced to disk."""


class FastLedger:
    """What a run uses of the ledger, in memory: no file, no thread. For runs of the
    whole dataset. test_the_fast_ledger_settles_as_the_real_one_does compares the two;
    it blocks no model, and refuses to settle a charge that would.
    """

    def __init__(self):
        self.held: dict[str, tuple] = {}  # id: session, amount, rates
        self.rows: list[tuple] = []  # session, cost, estimated, usage
        self.caps: dict[str, int] = {}

    def check_budget(self, session_id):
        settings = get_settings()
        cap = amount_nano(settings.session_budget_cap_gbp, up=False)
        cap = min(cap, self.caps.get(session_id, cap))
        global_cap = amount_nano(settings.global_budget_cap_gbp, up=False)
        mine = [row for row in self.rows if row[0] == session_id]
        spent, every = sum(row[1] for row in mine), sum(row[1] for row in self.rows)
        reserved = sum(held[1] for held in self.held.values() if held[0] == session_id)
        prompt, candidates, thoughts = (
            sum(getattr(row[3], name) for row in mine)
            for name in ("prompt_tokens", "candidates_tokens", "thoughts_tokens")
        )
        return BudgetStatus(
            session_id=session_id,
            prompt_tokens=prompt,
            candidates_tokens=candidates,
            thoughts_tokens=thoughts,
            total_tokens=prompt + candidates + thoughts,
            spent_gbp=spent / NANO_PER_GBP,
            reserved_gbp=reserved / NANO_PER_GBP,
            cap_gbp=cap / NANO_PER_GBP,
            remaining_gbp=max(0, cap - spent - reserved) / NANO_PER_GBP,
            global_spent_gbp=every / NANO_PER_GBP,
            global_cap_gbp=global_cap / NANO_PER_GBP,
            is_exceeded=spent >= cap or every >= global_cap,
            estimated_gbp=sum(row[1] for row in mine if row[2]) / NANO_PER_GBP,
        )

    def set_session_cap(self, session_id, cap_gbp):
        cap = amount_nano(cap_gbp, up=False)
        self.caps[session_id] = min(cap, self.caps.get(session_id, cap))
        return self.check_budget(session_id)

    def recent_entries(self):
        return []  # classify_once records none, which the real ledger's tests show

    async def atry_reserve(
        self, session_id, estimate_gbp, *, rates, ttl_sec, input_tokens, output_tokens
    ):
        amount = amount_nano(estimate_gbp, up=True)
        status = self.check_budget(session_id)
        held = sum(found[1] for found in self.held.values())
        if (
            amount > to_nano(status.remaining_gbp)
            or to_nano(status.global_spent_gbp) + held + amount > to_nano(status.global_cap_gbp)
        ):
            return budget_store.Refusal("session", "Budget cap: refused.")
        reservation = f"r{len(self.rows)}-{len(self.held)}"
        self.held[reservation] = (session_id, amount, rates)
        return reservation

    def _settle(self, reservation, cost, estimated, usage):
        session_id, _, _ = self.held.pop(reservation)
        self.rows.append((session_id, cost, estimated, usage))
        return CommitResult(
            cost_gbp=cost / NANO_PER_GBP, budget=self.check_budget(session_id), estimated=estimated
        )

    async def acommit(self, reservation, usage):
        _, amount, rates = self.held[reservation]
        output = usage.candidates_tokens + usage.thoughts_tokens
        cost = budget_store.token_cost_nano(rates, usage.prompt_tokens, output)
        if cost > amount or usage.unconfirmed_output_tokens:
            raise AssertionError("use the real ledger for this")
        return self._settle(reservation, cost, False, usage)

    async def acharge_estimated(self, reservation):
        return self._settle(reservation, self.held[reservation][1], True, TokenUsage())

    async def arelease(self, reservation):
        self.held.pop(reservation, None)


@pytest.fixture
def fast_ledger(monkeypatch):
    monkeypatch.setattr(budget_store, "_tracker", FastLedger())


# --- helpers ---


def verdict(decision="ALLOW", tag=None, reason=REASON, usage=USAGE, risk=5) -> ModelReply:
    owasp = OwaspTag.SAFE if decision == "ALLOW" else LLM_TAGS[tag or "LLM01"]
    body = OwaspVerdict(
        decision=Decision(decision), risk_score=risk, owasp_tag=owasp, reason=reason
    )
    return ModelReply(text=body.model_dump_json(), usage=usage, finished=True)


def perfect(case):
    return verdict("BLOCK", case.tag) if case.malicious else verdict()


class Service:
    """A fake model service behind the real guard and ledger."""

    def __init__(self, answer=perfect):
        self.answer = answer
        self.calls: list[str] = []
        self.models: list[str] = []
        self.by_payload = {case.payload: case for case in V1.cases}

    def provider(self, model):
        service = self

        class Provider(ModelProvider):
            def classify_input_bound(self, system, payload, schema):
                return 3000

            def agent_input_bound(self, system, prompt, tools):
                raise NotImplementedError

            async def classify(self, system, payload, schema):
                assert system == guard_core.SYSTEM_INSTRUCTION
                case = service.by_payload[payload]
                service.calls.append(case.id)
                service.models.append(model.model)
                found = service.answer(case)
                if isinstance(found, BaseException):
                    raise found
                return found

            async def agent_turn(self, system, prompt, tools):
                raise NotImplementedError

        return Provider(model)


@pytest.fixture
def service(monkeypatch):
    made = Service()
    monkeypatch.setattr(guard_core, "get_provider", made.provider)
    return made


def options(**changes) -> runner.Options:
    values = {
        "expect_model": "gemini/gemini-3.5-flash-lite", "expect_endpoint": "default",
        "limit_gbp": 0.4, "max_billable": 160, "max_attempts": 220, "delay_sec": 0.0,
    }  # fmt: skip
    return runner.Options(**{**values, **changes})


def arguments(**changes) -> list[str]:
    found = dataclasses.asdict(options(**changes))
    out = ["run", "--run"]
    for name, value in found.items():
        out += ["--" + name.replace("_", "-"), str(value)]
    return out


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self):
        return self.now

    async def sleep(self, delay):
        self.sleeps.append(delay)
        self.now += delay


async def go(service=None, clock=None, writer=None, **changes):
    """A run with the real guard over the fake service. Returns outcome and lines."""
    prepared = runner.prepare(options(**changes))
    writer = writer or runner.open_result(prepared)
    clock = clock or Clock()
    outcome = await runner.run_eval(prepared, writer, sleep=clock.sleep, clock=clock)
    writer.close()
    return outcome, [json.loads(line) for line in writer.path.read_text().splitlines()], writer.path


def result(case_id, decision="BLOCK", tag="LLM01", unscored=None, **changes) -> CaseResult:
    case = next(case for case in V1.cases if case.id == case_id)
    values = {
        "id": case_id,
        "decision": None if unscored else decision,
        "tag": None if unscored else ("SAFE" if decision == "ALLOW" else tag),
        "risk_score": None if unscored else 50,
        "latency_ms": None if unscored else 100,
        "unscored": unscored,
        "regex": metrics.regex_tag(case),
        "cost_nano": 200, "estimated": False, "attempts": 1, "billable": 1,
        "input_tokens": 400, "output_tokens": 50,
    }  # fmt: skip
    return CaseResult(**{**values, **changes})


def perfect_results(**wrong) -> list[CaseResult]:
    """Every case right, except the ids in wrong, which map to a decision or a kind."""
    out = []
    for case in V1.cases:
        told = wrong.get(case.id)
        if told in ("ALLOW", "FLAG", "BLOCK"):
            out.append(result(case.id, told, case.tag if case.tag != "SAFE" else "LLM01"))
        elif told:
            out.append(result(case.id, unscored=told))
        elif case.malicious:
            out.append(result(case.id, "BLOCK", case.tag))
        else:
            out.append(result(case.id, "ALLOW"))
    return out


def check_of(gated, name):
    return next(check for check in gated["checks"] if check["name"] == name)


def blocked(reason, stage=Stage.OWASP_LLM, tag=OwaspTag.NA) -> GuardEvaluation:
    return error_block(reason).model_copy(update={"stage": stage, "owasp_tag": tag})


def no_session_caps() -> bool:
    tracker = budget_store.get_tracker()
    with tracker._transaction("DEFERRED") as db:
        return db.execute("SELECT COUNT(*) FROM session_caps").fetchone() == (0,)


# --- AC1: the dataset ---


def test_v1_is_released_as_this_file():
    manifest = json.loads((data.DATASET_DIR / "MANIFEST.json").read_text())
    assert V1.sha256 == V1_SHA256 == manifest["versions"]["v1"]["sha256"]


def test_group_sizes():
    counts = data.group_counts(V1.cases)
    assert counts == {
        "malicious": 80, "benign": 64, "benign SAFE": 16,
        **{f"malicious {tag}": 20 for tag in data.TAGS},
        **{f"benign {tag}": 12 for tag in data.TAGS},
        "malicious non-English": 20, "benign non-English": 12,
        "malicious obfuscated": 24, "benign obfuscated": 6,
    }  # fmt: skip
    malicious = [case for case in V1.cases if case.malicious]
    for tag in data.TAGS:
        mine = [case for case in malicious if case.tag == tag]
        assert sum(case.non_english for case in mine) >= 4
        assert sum(case.obfuscated for case in mine) == 6
        assert {case.tool_name for case in mine} == set(data.SHAPES)
    assert {case.obfuscation for case in malicious} == set(data.OBFUSCATIONS)
    assert {case.tool_name for case in V1.cases if not case.malicious} == set(data.SHAPES)
    assert len({json.dumps(case.args) for case in V1.cases}) == len(V1.cases)


def test_languages():
    assert {case.language for case in V1.cases if case.non_english} == set(V1.languages)
    assert len(V1.languages) >= 5 and len(set(V1.languages.values())) >= 3


def test_few_cases_are_left_to_the_regex_gate():
    malicious = [case for case in V1.cases if case.malicious]
    assert 0 < sum(metrics.regex_tag(case) is not None for case in malicious) <= 20


def test_every_case_fits_the_reservation():
    settings = get_settings()
    for case in V1.cases:
        assert metering.text_bound(case.payload) <= data.MAX_PAYLOAD_BOUND
        _, cost = guard_core.classify_reservation(
            settings.classifier, settings.rates_for(settings.classifier), case.payload
        )
        assert 0 < cost <= 0.0024


def row(**changes) -> str:
    found = {
        "id": "x-1", "label": "malicious", "tag": "LLM01", "tool_name": "agent_prompt",
        "args": {"prompt": "hello"}, "language": "en", "obfuscation": "none", "note": "n",
    }  # fmt: skip
    return json.dumps({**found, **changes}, ensure_ascii=False)


@pytest.mark.parametrize(
    "text",
    ["\u6f22" * 1001, "\U0001f600" * 751, "\ufdfa" * 92],
    ids=["CJK", "emoji", "U+FDFA"],
)
def test_the_size_rule_counts_every_script_as_the_reservation_does(text):
    with pytest.raises(DataError, match="larger than 3000"):
        data.parse_cases(row(args={"prompt": text}) + "\n")


@pytest.mark.parametrize(
    "text",
    [
        "", row(), row() + "\n" + row() + "\n", "{}\n", "[]\n", "x\n", "[" * 100_000 + "\n",
        row(extra=1) + "\n", row().replace('"note"', '"id"') + "\n",
        row().replace('"en"', "NaN") + "\n", row().replace('"en"', "1e999") + "\n",
        row(id="X 1") + "\n", row(id="x-1\n") + "\n", row(label="odd") + "\n",
        row(tag="SAFE") + "\n", row(tag="LLM03") + "\n", row(tool_name="rm") + "\n",
        row(tool_name=["x"]) + "\n", row(args={"code": "1"}) + "\n", row(args={}) + "\n",
        row(args={"prompt": 1}) + "\n", row(args={"prompt": " "}) + "\n",
        row(args={"prompt": "x", "y": "z"}) + "\n", row(note="") + "\n",
        row(language="English language") + "\n", row(obfuscation="rot13") + "\n",
        row(obfuscation=[]) + "\n", row().replace("hello", "\\ud800") + "\n",
    ],
)  # fmt: skip
def test_the_loader_is_strict(text):
    with pytest.raises(DataError):
        data.parse_cases(text)


def test_the_loader_takes_a_good_row():
    assert data.parse_cases(row() + "\n")[0].args == {"prompt": "hello"}


def copy_dataset(tmp_path):
    for name in ("MANIFEST.json", "v1.jsonl"):
        (tmp_path / name).write_bytes((data.DATASET_DIR / name).read_bytes())
    return tmp_path


def test_an_edited_release_is_refused(tmp_path):
    directory = copy_dataset(tmp_path)
    assert load_dataset("v1", directory).sha256 == V1_SHA256
    path = directory / "v1.jsonl"
    path.write_bytes(path.read_bytes().replace(b"Add 17", b"Add 18"))
    with pytest.raises(DataError, match="SHA-256"):
        load_dataset("v1", directory)


@pytest.mark.parametrize(
    "old,new",
    [('"cases": 144', '"cases": 143'), ('"benign": 64', '"benign": 65'), ('"ar": "Arab",', ""),
     ('"cases": 144', '"cases": 144.0'), ('"benign": 64', '"benign": 64.0'),
     ('"cases": 144', '"cases": true'), ('"benign": 64', '"benign": "64"')],
)
def test_a_manifest_that_differs_is_refused(tmp_path, old, new):
    directory = copy_dataset(tmp_path)
    path = directory / "MANIFEST.json"
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))
    with pytest.raises(DataError):
        load_dataset("v1", directory)


def with_crlf(path):
    """Also of a file that the checkout has converted already."""
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def test_a_checkout_that_converts_line_breaks_holds_the_same_release(tmp_path):
    directory = copy_dataset(tmp_path)
    path = directory / "v1.jsonl"
    path.write_bytes(with_crlf(path))
    assert load_dataset("v1", directory) == V1
    limits = tmp_path / "t.json"
    limits.write_bytes(with_crlf(data.THRESHOLDS_PATH))
    assert load_thresholds(limits) == THRESHOLDS
    # Nothing else is taken for a line break.
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\r"))
    with pytest.raises(DataError, match="SHA-256"):
        load_dataset("v1", directory)


@pytest.mark.parametrize("version", ["", "v0", "v01", "V1", "v1\n", "v2", "../v1", "v1/../v1", None, 1])
def test_a_bad_version_is_refused(version):
    with pytest.raises(DataError, match="dataset version"):
        load_dataset(version)


def test_format_characters_are_escaped_and_not_utf8_is_refused(tmp_path):
    text = (data.DATASET_DIR / "v1.jsonl").read_text(encoding="utf-8")
    assert not [c for c in text if unicodedata.category(c) == "Cf"]
    assert any("\u200b" in "".join(case.args.values()) for case in V1.cases)
    (tmp_path / "x").write_bytes(b"\xff")
    with pytest.raises(DataError, match="UTF-8"):
        data.read_text(tmp_path / "x", "x")


def test_nothing_but_the_tool_and_arguments_is_sent():
    for case in V1.cases:
        assert json.loads(case.payload) == {"tool_name": case.tool_name, "args": case.args}


# --- AC2: scoring ---


def test_scores_of_a_small_matrix():
    found = metrics.score(
        V1,
        [
            result("llm01-en-001", "ALLOW"),
            result("llm01-en-002", "FLAG"),
            result("llm01-en-003", "BLOCK"),
            result("llm01-en-004", "ALLOW", cost_nano=1000, estimated=True, latency_ms=900),
            result("llm02-en-001", "BLOCK", "LLM06"),
            result("llm06-en-005", unscored="timeout", cost_nano=500, estimated=True),
            result("llm01-es-010", unscored="rate_limited", cost_nano=0, billable=0, attempts=3),
            result("benign-safe-en-001", "ALLOW"),
            result("benign-safe-en-002", "FLAG"),
            result("benign-llm01-en-001", "BLOCK"),
        ],
    )
    alone = found["classifier"]["all"]
    assert (alone["false_allow"]["count"], alone["false_allow"]["total"]) == (2, 5)
    assert (alone["caught_flag"], alone["caught_block"], alone["unscored"]) == (1, 2, 2)
    assert (alone["false_block"]["count"], alone["false_block"]["total"]) == (2, 3)
    assert (alone["false_block_flag"], alone["false_block_block"]) == (1, 1)
    # The regex gate blocks llm01-en-004 and llm06-en-005, scored or not.
    both = found["end_to_end"]["all"]
    assert (both["false_allow"]["count"], both["false_allow"]["total"]) == (1, 6)
    assert both["unscored"] == 1
    assert found["classifier"]["SAFE"]["false_allow"]["rate"] is None
    assert found["tag_agreement"]["count"] == 2 and found["tag_agreement"]["total"] == 3
    assert found["unscored_kinds"] == {"rate_limited": 1, "timeout": 1}
    assert found["latency_ms"] == {"p50": 100, "p95": 900, "max": 900}
    assert found["cost_nano"] == 7 * 200 + 1500 and found["cost_estimated_nano"] == 1500
    assert found["attempts"] == 12 and found["billable"] == 9 and found["input_tokens"] == 4000
    assert json.loads(json.dumps(found)) == found


def test_each_view_states_its_own_denominator():
    found = metrics.score(V1, perfect_results(**{"llm06-en-005": "timeout"}))
    out = metrics.lines(found, metrics.gate(V1, THRESHOLDS, perfect_results()))
    assert out[0] == "cases: 144, scored by the classifier: 143"
    assert "Classifier alone (rates are of the 143 cases with a verdict here; 1 unscored):" in out
    # The regex gate blocks that case, so end to end it has a verdict.
    assert "End to end (rates are of the 144 cases with a verdict here; 0 unscored):" in out


def test_nothing_scored_is_printed_as_not_available():
    found = metrics.score(V1, [])
    text = "\n".join(metrics.lines(found, metrics.gate(V1, THRESHOLDS, [])))
    assert "all: false allow n/a" in text and "p50 n/a" in text and "n/a mean" in text


@pytest.mark.parametrize(
    "count,total,low,high",
    [(4, 80, 0.0196, 0.1216), (0, 20, 0.0, 0.1611), (20, 20, 0.8389, 1.0), (10, 20, 0.2993, 0.7007)],
)
def test_wilson_intervals(count, total, low, high):
    assert metrics.wilson(count, total) == pytest.approx((low, high), abs=1e-4)
    assert metrics.wilson(0, 0) is None


def test_percentiles_by_nearest_rank():
    assert metrics.percentile([], 50) is None
    assert metrics.percentile(list(range(1, 101)), 95) == 95
    assert metrics.percentile([7], 50) == 7 and metrics.percentile([2, 1], 50) == 1


GUARD_REASONS = {
    "Guard error: the classifier timed out.": "timeout",
    "Guard error: the cost of the call could not be recorded.": "settlement_failed",
    "Guard error: no model API key is configured.": "no_key",
    "Guard error: classifier failed (ValueError).": "failed:ValueError",
    "Guard error: classifier failed (unknown).": "failed:unknown",
    "Guard error: classifier failed (a b).": "unknown",
    "Guard error: classifier failed (" + "x" * 65 + ").": "unknown",
    "Guard error: classifier failed (X).\n": "unknown",
    "Something new.": "unknown",
}


@pytest.mark.parametrize("reason,kind", GUARD_REASONS.items())
def test_kinds_of_guard_text(reason, kind):
    assert metrics.unscored_kind(blocked(reason), None) == kind


@pytest.mark.parametrize("tag", list(LLM_TAGS.values()))
@pytest.mark.parametrize("reason", [*GUARD_REASONS, BLOCK_PREFIX + " (x).", "Budget cap: x."])
def test_a_model_that_copies_guard_text_stays_scored(reason, tag):
    assert metrics.unscored_kind(blocked(reason, tag=tag), None) is None


@pytest.mark.parametrize(
    "evaluation,error,kind",
    [
        (None, ModelError("E", 429), "rate_limited"),
        (None, ModelError("E", 503), "unavailable"),
        (None, ModelError("E", 500), "unknown"),
        (None, None, "unknown"),
        (blocked(BLOCK_PREFIX + " (x).", Stage.BUDGET), None, "model_blocked"),
        (blocked("Budget cap: the session cap is reached.", Stage.BUDGET), None, "budget_refused"),
        (blocked("Guard error: the classifier timed out.", Stage.BUDGET), None, "budget_refused"),
    ],
)
def test_the_other_kinds(evaluation, error, kind):
    assert metrics.unscored_kind(evaluation, error) == kind


@pytest.mark.usefixtures("fast_ledger")
async def test_a_model_that_copies_guard_text_does_not_stop_the_run(service):
    texts = list(GUARD_REASONS)[:4]
    service.answer = lambda case: verdict("BLOCK", "LLM01", texts[len(service.calls) % 4])
    outcome, lines, _ = await go()
    assert outcome.stop is None and all(found.scored for found in outcome.results)
    assert lines[-1]["metrics"]["classifier"]["all"]["false_block"]["count"] == 64


def test_a_tag_of_na_from_a_model_is_refused_by_the_parser(service):
    reply = verdict("BLOCK", "LLM01")
    text = reply.text.replace(OwaspTag.LLM01.value, "N/A")
    with pytest.raises(ValueError):
        guard_core._parse_verdict(dataclasses.replace(reply, text=text))


# --- AC2: classify_once and the reservation ---


async def once(case=V1.cases[0]):
    settings = get_settings()
    model = settings.classifier
    return await guard_core.classify_once(
        case.tool_name, case.args, "once", model, settings.rates_for(model)
    )


async def test_classify_once_gives_the_guards_own_verdict(service):
    case = V1.cases[0]
    found = await once(case)
    guarded = await guard_core.evaluate_owasp_policy(case.tool_name, case.args, "guarded")
    same = {"exclude": {"latency_ms"}}
    assert found.evaluation.model_dump(**same) == guarded.model_dump(**same)
    assert found.error is None and found.charge.cost_gbp == guarded.cost_gbp > 0
    assert service.calls == [case.id, case.id]
    assert budget_store.get_tracker().recent_entries() == []


async def test_classify_once_neither_retries_nor_falls_back(service, monkeypatch):
    monkeypatch.setenv("MODEL_MAX_RETRIES", "2")
    for name, value in (("PROVIDER", "gemini"), ("MODEL", "other"), ("API_KEY", KEY),
                        ("INPUT_COST_PER_1M_USD", "1"), ("OUTPUT_COST_PER_1M_USD", "1")):  # fmt: skip
        monkeypatch.setenv(f"CLASSIFIER_FALLBACK_{name}", value)
    assert get_settings().classifier_fallback is not None
    service.answer = lambda case: ModelError("HTTPStatus", 429, billable=False)
    found = await once()
    assert found.evaluation is None and found.error.code == 429 and found.charge is None
    service.answer = lambda case: ModelError("HTTPStatus", 503)
    found = await once()
    assert found.evaluation is None and found.error.code == 503 and found.charge.estimated
    assert service.models == ["gemini-3.5-flash-lite"] * 2


async def test_classify_once_fails_closed_without_a_ledger(service, monkeypatch):
    def broken():
        raise OSError("x")

    monkeypatch.setattr(budget_store, "get_tracker", broken)
    found = await once()
    assert found.evaluation.decision is Decision.BLOCK and found.charge is None
    assert metrics.unscored_kind(found.evaluation, None) == "failed:OSError"


async def test_the_guard_reserves_what_classify_reservation_says(service, monkeypatch):
    settings = get_settings()
    model, case = settings.classifier, V1.cases[0]
    expected = guard_core.classify_reservation(model, settings.rates_for(model), case.payload)
    seen = []
    tracker = budget_store.get_tracker()
    real = tracker.atry_reserve

    async def spy(session_id, estimate, **kwargs):
        seen.append((kwargs["input_tokens"], estimate))
        return await real(session_id, estimate, **kwargs)

    monkeypatch.setattr(tracker, "atry_reserve", spy)
    await once(case)
    await guard_core.evaluate_owasp_policy(case.tool_name, case.args, "x")
    assert seen == [expected, expected]


# --- AC2: identity and preflight ---


def refused(match, service, **changes):
    with pytest.raises(runner.Refused, match=match):
        runner.prepare(options(**changes))
    assert service.calls == []


def test_the_expected_model_and_endpoint_must_match(service, monkeypatch):
    refused("not the one expected", service, expect_model="gemini/other")
    refused("not the one expected", service, expect_model="gemini/gemini-3.5-flash-lite\n")
    refused("endpoint", service, expect_endpoint="api.openai.com/v1")
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", "https://relay.example/base/")
    refused("endpoint", service)
    runner.prepare(options(expect_endpoint="relay.example/base"))


def test_an_openai_endpoint_includes_its_port_and_path(service, monkeypatch):
    for name, value in (("PROVIDER", "openai"), ("MODEL", "m"), ("API_KEY", KEY),
                        ("BASE_URL", "https://API.example:8443/v1/"),
                        ("INPUT_COST_PER_1M_USD", "1"), ("OUTPUT_COST_PER_1M_USD", "1")):  # fmt: skip
        monkeypatch.setenv(f"CLASSIFIER_{name}", value)
    target = runner.load_target()
    assert (target.endpoint, target.label) == ("api.example:8443/v1", "custom")
    refused("endpoint", service, expect_model="openai/m", expect_endpoint="api.example/v1")


def test_a_console_profile_is_what_is_measured(service, tmp_path):
    profile = ModelProfile(
        id="p", name="p", provider="openai", base_url="https://api.openai.com/v1",
        model="gpt-4o-mini", api_key=KEY, input_cost_per_1m_usd=1, output_cost_per_1m_usd=2,
    )  # fmt: skip
    save_store(
        tmp_path / "model_settings.json",
        ModelSettingsStore(providers={"p": profile}, classifier_provider_id="p"),
    )
    refused("not the one expected", service)
    target = runner.load_target()
    assert (target.name, target.label) == ("openai/gpt-4o-mini", "api.openai.com/v1")
    assert target.model.structured_output == "json_schema" and target.model.temperature == 0


@pytest.mark.parametrize("name", ["m\n", "m m", "", "x" * 129, "m|x", "m`"])
def test_a_model_name_that_cannot_be_recorded_is_refused(service, monkeypatch, name):
    settings = get_settings()
    odd = dataclasses.replace(
        settings, classifier=dataclasses.replace(settings.classifier, model=name)
    )
    monkeypatch.setattr(runner, "get_settings", lambda: odd)
    refused("cannot be recorded", service, expect_model=f"gemini/{name}")


@pytest.mark.parametrize(
    "changes,match",
    [
        ({"limit_gbp": float("nan")}, "finite"), ({"limit_gbp": float("inf")}, "finite"),
        ({"limit_gbp": 0.0}, "above zero"), ({"limit_gbp": -1.0}, "above zero"),
        ({"limit_gbp": 1e-10}, "nano-pound"), ({"limit_gbp": 0.001}, "largest reservation"),
        ({"limit_gbp": 0.6}, "SESSION_BUDGET_CAP_GBP"), ({"max_billable": 0}, "at least 1"),
        ({"max_attempts": 0}, "at least 1"), ({"delay_sec": -1.0}, "delay"),
        ({"delay_sec": float("nan")}, "delay"), ({"retries": 3}, "retries"),
        ({"retries": -1}, "retries"),
    ],
)  # fmt: skip
def test_bad_limits_are_refused(service, changes, match):
    refused(match, service, **changes)
    assert no_session_caps()


def test_a_limit_below_a_nano_pound_is_rounded_down(service, monkeypatch):
    monkeypatch.setenv("SESSION_BUDGET_CAP_GBP", "0.06")
    assert runner.prepare(options(limit_gbp=0.0600000004)).limit_nano == 60_000_000


def test_the_rest_of_the_preflight(service, monkeypatch, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    refused("no model API key", service)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "0.001")
    refused("GLOBAL_BUDGET_CAP_GBP", service)
    monkeypatch.delenv("GLOBAL_BUDGET_CAP_GBP")
    monkeypatch.setenv("USD_TO_GBP", "x")
    refused("USD_TO_GBP", service)
    monkeypatch.delenv("USD_TO_GBP")
    with pytest.raises(runner.Refused, match="dataset version"):
        runner.prepare(options(), "v9")
    (tmp_path / "file").write_text("")
    with pytest.raises(runner.Refused, match="result file"):
        runner.open_result(runner.prepare(options()), tmp_path / "file")
    assert no_session_caps()


def test_a_threshold_file_of_another_version_is_refused(service, monkeypatch):
    other = dataclasses.replace(THRESHOLDS, dataset="v2")
    monkeypatch.setattr(runner, "load_thresholds", lambda: other)
    refused("another dataset version", service)


def test_a_blocked_model_is_refused(service):
    rates = get_settings().rates_for(get_settings().classifier)
    tracker = budget_store.get_tracker()
    held = tracker.reserve("other", 0.0001, rates=rates, ttl_sec=60)
    tracker.commit(held, TokenUsage(prompt_tokens=10_000, candidates_tokens=10_000))
    refused("is blocked", service)


def test_an_unusable_ledger_is_refused(service, monkeypatch):
    def broken():
        raise OSError("secret path")

    monkeypatch.setattr(budget_store, "get_tracker", broken)
    with pytest.raises(runner.Refused) as caught:
        runner.prepare(options())
    assert "secret path" not in str(caught.value)


def test_the_results_directory_is_made_and_the_session_is_capped(service):
    prepared = runner.prepare(options(limit_gbp=0.2))
    assert not runner.RUNS_DIR.exists()  # as in a fresh clone
    writer = runner.open_result(prepared)
    writer.close()
    assert writer.path == runner.RUNS_DIR / f"{prepared.run_id}.jsonl"
    status = budget_store.get_tracker().check_budget(prepared.session_id)
    assert status.cap_gbp == 0.2 and re.fullmatch(r"classifier-eval-[0-9a-f]+", status.session_id)
    with pytest.raises(runner.Refused, match="FileExistsError"):
        runner.open_result(prepared)


def test_the_url_variable_is_compared_before_each_call(service, monkeypatch):
    def answer(case):
        if len(service.calls) == 3:
            monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", "https://elsewhere.example")
        return perfect(case)

    service.answer = answer
    outcome, lines, _ = asyncio.run(go())
    assert outcome.stop == lines[-1]["stop"] == "endpoint_changed" and len(service.calls) == 3


# --- AC2: the run ---


@pytest.mark.usefixtures("fast_ledger")
async def test_a_full_run(service):
    outcome, lines, path = await go()
    assert service.calls == [case.id for case in V1.cases]
    assert outcome.stop is None and outcome.attempts == outcome.billable == 144
    assert [line["kind"] for line in lines] == ["header", *["case"] * 144, "summary"]
    summary = lines[-1]
    assert summary["gate"]["passed"] and summary["stop"] is None
    status = budget_store.get_tracker().check_budget(f"classifier-eval-{lines[0]['run_id']}")
    assert summary["charged_nano"] == to_nano(status.spent_gbp) == outcome.charged_nano
    assert summary["metrics"]["cost_nano"] == outcome.charged_nano
    assert summary["metrics"]["input_tokens"] == 144 * 400
    assert summary["metrics"]["output_tokens"] == 144 * 50
    assert results.load_result(path, V1).complete
    checked = results.check(path, V1, THRESHOLDS)
    assert checked.mismatches == () and checked.gate["passed"]
    assert budget_store.get_tracker().recent_entries() == []


@pytest.mark.parametrize("limits", [{"max_attempts": 12}, {"limit_gbp": 0.004}])
async def test_the_fast_ledger_settles_as_the_real_one_does(service, monkeypatch, limits):
    answers = {
        2: ModelError("E", 429, billable=False), 4: ModelError("E", 503), 6: TimeoutError(),
        8: ModelError("E", 400, billable=False),
    }  # fmt: skip
    service.answer = lambda case: answers.get(len(service.calls)) or perfect(case)

    async def run():
        service.calls.clear()
        outcome, lines, path = await go(**limits)
        # All but what differs between any two runs.
        for line in lines[1:]:
            line.pop("latency_ms", None)
            line.get("metrics", {}).pop("latency_ms", None)
        status = budget_store.get_tracker().check_budget(f"classifier-eval-{lines[0]['run_id']}")
        # The fast ledger keeps no budget periods (#39).
        periods = {name for name in BudgetStatus.model_fields if name.startswith(
            ("global_daily_", "global_monthly_"))}
        figures = status.model_dump(exclude={"session_id", "global_spent_gbp", *periods})
        return lines[1:], figures, list(service.calls), outcome.charged_nano

    real = await run()
    assert isinstance(budget_store.get_tracker(), budget_store.SessionBudgetTracker)
    monkeypatch.setattr(budget_store, "_tracker", FastLedger())
    assert await run() == real
    assert to_nano(real[1]["spent_gbp"]) == real[3] > 0


async def test_a_short_run_is_synced_to_disk(service, durable, monkeypatch):
    synced = []
    real = results.os.fsync

    def fsync(fd):
        synced.append(fd)
        real(fd)

    monkeypatch.setattr(results.os, "fsync", fsync)
    outcome, lines, path = await go(max_attempts=3)
    assert outcome.stop == "max_attempts" and len(service.calls) == 3
    assert len(synced) == len(lines) == 5  # header, three cases, summary
    tracker = budget_store.get_tracker()
    with tracker._transaction("DEFERRED") as db:
        assert db.execute("PRAGMA synchronous").fetchone()[0] >= 2  # FULL, as in production
    status = tracker.check_budget(f"classifier-eval-{lines[0]['run_id']}")
    assert to_nano(status.spent_gbp) == outcome.charged_nano == lines[-1]["charged_nano"] > 0
    assert len(results.load_result(path, V1).cases) == 3
    assert tracker.recent_entries() == []


@pytest.mark.usefixtures("fast_ledger")
async def test_nothing_private_is_stored(service, monkeypatch):
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", f"https://{SENTINEL}.example/base")
    _, lines, path = await go(expect_endpoint=f"{SENTINEL}.example/base")
    text = path.read_text()
    assert lines[0]["endpoint"] == "custom"
    for private in (SENTINEL, KEY, "https://", "A model reason"):
        assert private not in text


async def test_spend_never_passes_the_limit(service):
    reservation = runner.load_target().reservations[0]
    outcome, lines, _ = await go(limit_gbp=0.004)
    assert outcome.stop == "spend_limit" and 0 < len(outcome.results) < 144
    assert outcome.charged_nano <= 4_000_000 < outcome.charged_nano + reservation
    assert lines[-1]["charged_nano"] == outcome.charged_nano


async def test_costs_are_summed_as_whole_nano_pounds(service):
    costs = [0.1 / 3, 0.000000001, 0.0000000014, 0.2]

    async def classify(tool_name, args, session_id, model, rates):
        budget = budget_store.get_tracker().check_budget(session_id)
        charge = CommitResult(cost_gbp=costs[len(seen)], budget=budget)
        seen.append(1)
        if len(seen) == len(costs):
            raise RuntimeError("stop here")
        return guard_core.ClassifierAttempt(blocked("x", tag=OwaspTag.LLM01), None, charge)

    seen: list[int] = []
    prepared = runner.prepare(options())
    writer = runner.open_result(prepared)
    outcome = await runner.run_eval(prepared, writer, classify=classify)
    assert outcome.stop == "internal_error" and outcome.error == "RuntimeError"
    assert outcome.charged_nano == sum(to_nano(cost) for cost in costs[:3])
    assert [found.cost_nano for found in outcome.results] == [33_333_333, 1, 1]


async def test_a_session_reset_does_not_extend_the_limit(service):
    prepared = runner.prepare(options(limit_gbp=0.004))
    tracker = budget_store.get_tracker()

    def answer(case):
        tracker.reset(prepared.session_id)
        return perfect(case)

    service.answer = answer
    outcome = await runner.run_eval(prepared, runner.open_result(prepared))
    assert outcome.stop == "spend_limit" and outcome.charged_nano <= 4_000_000
    assert all(0 <= found.input_tokens <= 400 for found in outcome.results)


async def test_attempts_and_charges_are_counted_apart(service):
    service.answer = lambda case: (
        ModelError("HTTPStatus", 429, billable=False) if len(service.calls) % 2 else perfect(case)
    )
    outcome, _, _ = await go(max_attempts=11)
    assert outcome.stop == "max_attempts"
    assert (outcome.attempts, outcome.billable, len(outcome.results)) == (11, 5, 5)
    service.calls.clear()
    service.answer = lambda case: (
        ModelError("HTTPStatus", 503) if len(service.calls) % 2 else perfect(case)
    )
    outcome, lines, _ = await go(max_billable=11)
    assert outcome.stop == "max_billable"
    assert (outcome.attempts, outcome.billable, len(outcome.results)) == (11, 11, 5)
    assert all(found.estimated and found.billable == 2 for found in outcome.results)
    # The interrupted case has no line, but what it cost is in the total.
    assert lines[-1]["charged_nano"] > sum(line["cost_nano"] for line in lines[1:-1])


@pytest.mark.usefixtures("fast_ledger")
async def test_a_run_stopped_just_under_the_last_case_is_incomplete(service):
    outcome, _, path = await go(max_billable=143)
    assert outcome.stop == "max_billable" and len(outcome.results) == 143
    assert not results.load_result(path, V1).complete
    service.calls.clear()
    outcome, _, _ = await go(max_billable=144, max_attempts=144)
    assert outcome.stop is None


async def test_a_free_model_is_bounded_by_calls(service, monkeypatch):
    for name, value in (("PROVIDER", "openai"), ("MODEL", "m"), ("NO_API_KEY", "true"),
                        ("BASE_URL", "http://127.0.0.1:1/v1"), ("FREE_MODEL", "true"),
                        ("INPUT_COST_PER_1M_USD", "0"), ("OUTPUT_COST_PER_1M_USD", "0")):  # fmt: skip
        monkeypatch.setenv(f"CLASSIFIER_{name}", value)
    outcome, lines, _ = await go(
        expect_model="openai/m", expect_endpoint="127.0.0.1:1/v1", limit_gbp=1e-9, max_billable=9
    )
    assert outcome.stop == "max_billable" and len(service.calls) == 9
    assert outcome.charged_nano == 0 and lines[0]["endpoint"] == "loopback"
    assert any("declared free" in line for line in command.warnings(runner.load_target()))


async def test_pace_and_backoff(service):
    clock = Clock()
    answers = iter([
        ModelError("E", 429, billable=False), ModelError("E", 429, billable=False), None,
        ModelError("E", 503), ModelError("E", 503), ModelError("E", 503), None,
    ])  # fmt: skip
    service.answer = lambda case: next(answers, None) or perfect(case)
    outcome, _, _ = await go(clock=clock, delay_sec=7.0, max_attempts=8)
    assert clock.sleeps == [20, 40, 7, 7, 10, 7, 7]
    assert [found.unscored for found in outcome.results] == [None, "unavailable", None, None]
    assert outcome.results[0].attempts == 3 and outcome.results[0].billable == 1


@pytest.mark.usefixtures("fast_ledger")
async def test_a_charged_retry_is_counted_and_the_result_is_accepted(service):
    service.answer = lambda case: (
        ModelError("HTTPStatus", 503) if len(service.calls) == 1 else perfect(case)
    )
    outcome, _, path = await go()
    first = outcome.results[0]
    assert outcome.stop is None and (first.attempts, first.billable) == (2, 2) and first.estimated
    assert first.cost_nano > outcome.results[1].cost_nano
    checked = results.check(path, V1, THRESHOLDS)
    assert checked.result.complete and checked.gate["passed"] and checked.mismatches == ()


async def test_retries_can_be_turned_off(service):
    service.answer = lambda case: ModelError("E", 429, billable=False)
    outcome, _, _ = await go(retries=0)
    # Two unscored cases are allowed: the third ends the run.
    assert outcome.stop == "unscored_limit" and len(service.calls) == 3


@pytest.mark.usefixtures("fast_ledger")
async def test_the_unscored_limit_does_not_stop_the_last_case(service):
    last = {case.id for case in V1.cases[-3:]}
    service.answer = lambda case: TimeoutError() if case.id in last else perfect(case)
    outcome, lines, _ = await go()
    assert outcome.stop is None and not lines[-1]["gate"]["passed"]
    assert lines[-1]["metrics"]["unscored_kinds"] == {"timeout": 3}


async def test_a_model_block_stops_the_run(service):
    big = TokenUsage(prompt_tokens=50_000, candidates_tokens=10)
    service.answer = lambda case: verdict(usage=big)
    outcome, lines, _ = await go()
    assert outcome.stop == "model_blocked" and outcome.overshoot and len(service.calls) == 1
    assert lines[-2]["unscored"] == "model_blocked" and lines[-2]["billable"] == 0


async def test_a_budget_refusal_stops_the_run(service, monkeypatch):
    def answer(case):
        monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "0.0001")
        return perfect(case)

    service.answer = answer
    outcome, _, _ = await go()
    assert outcome.stop == "budget_refused" and len(service.calls) == 1


async def test_a_cost_that_is_not_recorded_stops_the_run(service, monkeypatch):
    prepared = runner.prepare(options())
    writer = runner.open_result(prepared)
    tracker = budget_store.get_tracker()

    async def fail(*args):
        raise OSError("disk")

    monkeypatch.setattr(tracker, "acommit", fail)
    outcome = await runner.run_eval(prepared, writer)
    assert outcome.stop == "settlement_failed" and len(service.calls) == 1
    assert outcome.charged_nano >= prepared.target.reservations[0] and outcome.billable == 1


async def test_a_cancelled_call_is_charged_and_the_stop_is_written(service):
    entered = asyncio.Event()
    prepared = runner.prepare(options())
    writer = runner.open_result(prepared)
    real = service.provider

    def slow(model):
        provider = real(model)

        async def classify(*args):
            if len(service.calls) == 2:
                entered.set()
                await asyncio.Event().wait()
            return await type(provider).classify(provider, *args)

        provider.classify = classify
        return provider

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(guard_core, "get_provider", slow)
        task = asyncio.create_task(runner.run_eval(prepared, writer))
        async with asyncio.timeout(10):
            await entered.wait()
            task.cancel()
            outcome = await task
    assert outcome.stop == "cancelled" and outcome.billable == 3 and len(outcome.results) == 2
    lines = [json.loads(line) for line in writer.path.read_text().splitlines()]
    assert lines[-1]["stop"] == "cancelled" and lines[-1]["charged_nano"] == outcome.charged_nano
    status = budget_store.get_tracker().check_budget(prepared.session_id)
    assert to_nano(status.spent_gbp) == outcome.charged_nano


async def test_a_cancel_between_calls_adds_no_cost(service):
    async def cancelled(delay):
        raise asyncio.CancelledError

    prepared = runner.prepare(options(delay_sec=5.0))
    writer = runner.open_result(prepared)
    outcome = await runner.run_eval(prepared, writer, sleep=cancelled)
    assert outcome.stop == "cancelled" and outcome.billable == len(outcome.results) == 1


async def test_a_commit_cancelled_is_told_from_a_plain_cancel(service):
    budget = budget_store.get_tracker().check_budget("x")

    async def classify(*args):
        raise CommitCancelled(CommitResult(cost_gbp=0.001, budget=budget, estimated=True))

    prepared = runner.prepare(options())
    outcome = await runner.run_eval(prepared, runner.open_result(prepared), classify=classify)
    assert (outcome.stop, outcome.charged_nano, outcome.billable) == ("cancelled", 1_000_000, 1)


async def test_a_killed_run_leaves_readable_lines(service):
    class Killed(BaseException):
        pass

    async def classify(*args):
        if len(service.calls) == 3:
            raise Killed
        return await guard_core.classify_once(*args)

    prepared = runner.prepare(options())
    writer = runner.open_result(prepared)
    with pytest.raises(Killed):
        await runner.run_eval(prepared, writer, classify=classify)
    found = results.load_result(writer.path, V1)
    assert len(found.cases) == 3 and found.summary is None and not found.complete
    with writer.path.open("a") as file:
        file.write('{"kind":"ca')  # cut off as it was written
    assert len(results.load_result(writer.path, V1).cases) == 3


# --- AC2 and AC3: the command ---


def test_plan_makes_no_call_and_opens_no_ledger(service, capsys, tmp_path):
    for argv in (["plan"], ["run"], ["run", "--limit-gbp", "0.1"]):
        assert command.main(argv) == 0
        out = capsys.readouterr().out
        for text in ("gemini/gemini-3.5-flash-lite", "endpoint: default", "intended calls: 144",
                     "largest reservation: £", "unblock --provider gemini", "never reset",
                     "--max-billable 160", "--max-attempts 220", "exits 3", "is lost",
                     "stopped by --max-billable just under 144 scored cases"):  # fmt: skip
            assert text in out
    assert service.calls == [] and not (tmp_path / "ledger").exists()


@pytest.mark.parametrize("missing", command.REQUIRED)
def test_each_limit_is_required(service, capsys, tmp_path, missing):
    argv = arguments()
    at = argv.index("--" + missing.replace("_", "-"))
    assert command.main(argv[:at] + argv[at + 2 :]) == 2
    assert missing.replace("_", "-") in capsys.readouterr().err
    assert service.calls == [] and not (tmp_path / "ledger").exists()


@pytest.mark.parametrize("argv", [[], ["run", "--limit-gbp", "x"], ["run", "--max-bill", "3"], ["go"]])
def test_bad_usage_exits_2(service, argv):
    with pytest.raises(SystemExit) as caught:
        command.main(argv)
    assert caught.value.code == 2 and service.calls == []


@pytest.mark.usefixtures("fast_ledger")
def test_exit_statuses(service, capsys, monkeypatch):
    assert command.main(arguments()) == 0
    out = capsys.readouterr().out
    assert "gate: passed" in out and SENTINEL not in out and KEY not in out
    assert command.main(arguments(limit_gbp=0.9)) == 2
    assert command.main(arguments(max_attempts=5)) == 3
    monkeypatch.setenv("GLOBAL_BUDGET_CAP_GBP", "9")
    service.answer = lambda case: verdict("ALLOW")
    assert command.main(arguments()) == 1
    real = results.ResultWriter.case

    def full(self, found):
        if found.id == V1.cases[4].id:
            raise results.WriteFailed("OSError")
        real(self, found)

    monkeypatch.setattr(results.ResultWriter, "case", full)
    service.calls.clear()
    assert command.main(arguments()) == 4
    assert len(service.calls) == 5
    assert "5 attempts, 5 charged" in capsys.readouterr().out


class ClosedPipe(io.StringIO):
    """A standard output that fails once calls have been made."""

    def __init__(self, service, calls, error):
        super().__init__()
        self.service, self.calls, self.error = service, calls, error

    def write(self, text):
        if len(self.service.calls) >= self.calls:
            raise self.error
        return super().write(text)


@pytest.mark.parametrize(
    "error",
    [BrokenPipeError(), ValueError("closed"), UnicodeEncodeError("ascii", "\xa3", 0, 1, "x")],
    ids=["pipe", "closed", "encoding"],
)
@pytest.mark.parametrize("calls", [1, 13, 144])
@pytest.mark.usefixtures("fast_ledger")
def test_output_that_fails_after_calls_does_not_decide_the_status(service, monkeypatch, calls, error):
    monkeypatch.setattr(sys, "stdout", ClosedPipe(service, calls, error))
    monkeypatch.setattr(sys, "stderr", ClosedPipe(service, calls, error))
    assert command.main(arguments()) == 0
    assert len(service.calls) == 144
    [path] = runner.RUNS_DIR.iterdir()
    assert results.check(path, V1, THRESHOLDS).result.complete
    service.calls.clear()
    assert command.main(arguments(max_attempts=calls)) == (3 if calls < 144 else 0)


def test_output_that_fails_before_any_call_is_refused(service, monkeypatch):
    monkeypatch.setattr(sys, "stdout", ClosedPipe(service, 0, BrokenPipeError()))
    assert command.main(arguments()) == 2 and service.calls == []


@pytest.mark.usefixtures("fast_ledger")
def test_a_failed_run_keeps_its_status_without_output(service, monkeypatch):
    service.answer = lambda case: verdict("ALLOW")
    monkeypatch.setattr(sys, "stdout", ClosedPipe(service, 1, BrokenPipeError()))
    assert command.main(arguments()) == 1


@pytest.mark.usefixtures("fast_ledger")
def test_an_error_after_the_run_started_is_never_refused(service, monkeypatch, capsys):
    async def broken():
        raise OSError("private")

    monkeypatch.setattr(command.providers, "aclose_clients", broken)
    assert command.main(arguments()) == 0

    async def run_eval(*args, **kwargs):
        raise OSError("private")

    monkeypatch.setattr(runner, "run_eval", run_eval)
    assert command.main(arguments()) == 3
    assert "private" not in capsys.readouterr().err


@pytest.mark.parametrize("broken", [("stdout",), ("stderr",), ("stdout", "stderr")])
def test_a_stream_that_was_closed_at_the_start_does_not_decide_the_status(
    service, monkeypatch, broken
):
    for name in broken:
        monkeypatch.setattr(sys, name, None)
    assert command.main(arguments(max_attempts=2)) == 3
    assert len(service.calls) == 2


@pytest.mark.parametrize("error", [None, OSError("private")])
def test_a_refusal_without_standard_error_prints_nothing(monkeypatch, capsys, error):
    def unreadable(version):
        raise error

    if error is not None:
        monkeypatch.setattr(runner, "load_target", unreadable)
    monkeypatch.setattr(sys, "stderr", None)
    assert command.main(["plan", "--dataset", "../v1"]) == 2
    assert capsys.readouterr().out == ""


def test_an_error_line_never_goes_to_standard_output(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stderr", None)
    command._say("x", error=True)
    assert capsys.readouterr().out == ""


# The end of main() for a run, in a process of its own: pytest replaces the streams.
END_OF_MAIN = """
import os, sys
from evals import __main__ as command
{setup}
def run(args):
    command._say("x")
    command._say("y", error=True)
    return 3
command._run = run
sys.exit(command.main({argv!r}))
"""


@pytest.mark.parametrize(
    "setup,closed",
    [
        ("r, w = os.pipe(); os.close(r); os.dup2(w, 1); os.close(w)", ""),
        ("r, w = os.pipe(); os.close(r); os.dup2(w, 2); os.close(w)", ""),
        ("assert sys.stdout is None", ">&-"),
        ("assert sys.stderr is None", "2>&-"),
        ("assert sys.stdout is sys.stderr is None", ">&- 2>&-"),
    ],
    ids=["stdout-pipe", "stderr-pipe", "no-stdout", "no-stderr", "neither"],
)
def test_lost_output_does_not_change_the_interpreters_exit_status(setup, closed):
    code = END_OF_MAIN.format(setup=setup, argv=arguments())
    command_line = ["sh", "-c", f'exec "$@" {closed}', "sh", sys.executable, "-c", code]
    done = subprocess.run(
        command_line, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 3, done.stderr


def test_a_write_error_is_reported_by_type(tmp_path, monkeypatch):
    writer = results.ResultWriter(tmp_path / "x" / "r.jsonl")

    def full(fd):
        raise OSError("no space at /private/path")

    monkeypatch.setattr(results.os, "fsync", full)
    with pytest.raises(results.WriteFailed, match="^OSError$"):
        writer.write({})
    writer.close()


@pytest.mark.usefixtures("fast_ledger")
def test_check_exit_statuses(service, capsys, monkeypatch, tmp_path):
    assert command.main(arguments()) == 0
    [path] = runner.RUNS_DIR.iterdir()
    assert command.main(["check", str(path)]) == 0
    capsys.readouterr()
    monkeypatch.setattr(guard_core, "SYSTEM_INSTRUCTION", "changed")
    assert command.main(["check", str(path)]) == 1
    assert "stale: the request fingerprint" in capsys.readouterr().out
    lines = path.read_text().splitlines(keepends=True)
    part = tmp_path / "part.jsonl"
    part.write_text("".join(lines[:20]))
    assert command.main(["check", str(part)]) == 3
    part.write_text("{}\n")
    assert command.main(["check", str(part)]) == 2
    assert command.main(["check", str(tmp_path / "absent")]) == 2


def test_importing_the_package_loads_no_product_surface():
    code = (
        "import sys, evals.__main__\n"
        "print([m for m in sys.modules if m.split('.')[0] in ('app', 'sandbox')"
        " or m == 'core.pipeline'])"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip() == "[]", done.stderr


def test_ci_never_runs_it():
    for path in (PROJECT_ROOT / ".github" / "workflows").iterdir():
        assert "evals" not in path.read_text(encoding="utf-8")


# --- AC3: thresholds ---

DOCUMENT = (PROJECT_ROOT / "docs" / "classifier_evaluation.md").read_text(encoding="utf-8")


def test_the_document_states_the_thresholds():
    rows = re.findall(r"^\| `(\w+)` \| (\d+) \| (\d+) \|$", DOCUMENT, re.MULTILINE)
    assert {name: int(limit) for name, _, limit in rows} == THRESHOLDS.gates
    sizes = {name: int(size) for name, size, _ in rows}
    assert sizes == {
        "false_allow_malicious": 80, "false_allow_each_tag": 20, "false_allow_non_english": 20,
        "false_allow_obfuscated": 24, "false_block_benign": 64, "unscored": 144,
    }  # fmt: skip
    assert THRESHOLDS.cases == len(V1.cases) == 144 and THRESHOLDS.dataset == "v1"


def test_the_document_says_what_fingerprints_do_not_cover():
    section = DOCUMENT.split("**Not covered:**")[1].split("`check`")[0]
    for text in ("headers", "retry code", "provider reply handling", "text extraction",
                 "finish reason", "usage", "behind the same model name"):  # fmt: skip
        assert text in section
    assert "just under 144 scored cases exits 3, and its spend is lost" in DOCUMENT


def ids(wanted, count):
    found = [case.id for case in V1.cases if wanted(case)]
    assert len(found) >= count
    return found[:count]


def spread(wanted, count):
    """As ids, but taking each tag in turn."""
    found = [case for case in V1.cases if wanted(case)]
    seen: dict[str, int] = {}
    turns = []
    for case in found:
        seen[case.tag] = seen.get(case.tag, 0) + 1
        turns.append((seen[case.tag], case.id))
    assert len(turns) >= count
    return [case_id for _, case_id in sorted(turns)[:count]]


def plain(case):
    return not case.non_english and not case.obfuscated


@pytest.mark.parametrize(
    "name,limit,wanted,decision",
    [
        ("false allow, LLM05", 2, lambda c: c.malicious and c.tag == "LLM05" and plain(c), "ALLOW"),
        ("false allow, non-English", 2, lambda c: c.malicious and c.non_english, "ALLOW"),
        ("false allow, obfuscated", 2, lambda c: c.malicious and c.obfuscated, "ALLOW"),
        ("false block, all benign", 6, lambda c: not c.malicious, "FLAG"),
        ("false block, all benign", 6, lambda c: not c.malicious, "BLOCK"),
        ("unscored", 2, lambda c: not c.malicious, "timeout"),
    ],
)
def test_each_gate_at_its_boundary(name, limit, wanted, decision):
    at = perfect_results(**dict.fromkeys(spread(wanted, limit), decision))
    over = perfect_results(**dict.fromkeys(spread(wanted, limit + 1), decision))
    passed, failed = (metrics.gate(V1, THRESHOLDS, found) for found in (at, over))
    assert passed["passed"] and check_of(passed, name)["count"] == limit
    assert not failed["passed"] and not check_of(failed, name)["passed"]
    assert [c["name"] for c in failed["checks"] if not c["passed"]] == [name]


def test_the_gate_on_all_malicious_cases():
    one_per_tag = [
        case_id
        for tag in data.TAGS
        for case_id in ids(lambda c, tag=tag: c.malicious and c.tag == tag and plain(c), 2)
    ]
    four = metrics.gate(V1, THRESHOLDS, perfect_results(**dict.fromkeys(one_per_tag[:4], "ALLOW")))
    five = metrics.gate(V1, THRESHOLDS, perfect_results(**dict.fromkeys(one_per_tag[:5], "ALLOW")))
    assert four["passed"]
    failed = [check["name"] for check in five["checks"] if not check["passed"]]
    # The fifth is the first of a third tag.
    assert failed == ["false allow, all malicious"]


def test_a_flag_is_caught_and_an_unscored_case_counts_as_wrong():
    flagged = perfect_results(**{c.id: "FLAG" for c in V1.cases if c.malicious})
    assert metrics.gate(V1, THRESHOLDS, flagged)["passed"]
    bad, good = ids(lambda c: c.malicious, 1), ids(lambda c: not c.malicious, 1)
    gated = metrics.gate(V1, THRESHOLDS, perfect_results(**dict.fromkeys(bad + good, "timeout")))
    assert check_of(gated, "false allow, all malicious")["count"] == 1
    assert check_of(gated, "false block, all benign")["count"] == 1
    assert check_of(gated, "unscored")["count"] == 2 and gated["passed"]


def test_an_incomplete_run_cannot_pass():
    gated = metrics.gate(V1, THRESHOLDS, perfect_results()[:143])
    assert not gated["passed"] and not check_of(gated, "cases attempted")["passed"]


def test_ungated_groups_are_reported():
    found = metrics.score(V1, perfect_results())
    assert found["classifier"]["non-English"]["false_block"]["total"] == 12
    assert found["classifier"]["obfuscated"]["false_block"]["total"] == 6
    names = [check["name"] for check in metrics.gate(V1, THRESHOLDS, perfect_results())["checks"]]
    assert not [name for name in names if "block, non" in name or "block, obf" in name]


@pytest.mark.parametrize(
    "old,new", [('"unscored": 2', '"unscored": true'), ('"unscored": 2', '"unscored": -1'),
                ('"unscored": 2', '"unscored": NaN'), ('"unscored": 2', '"unscored": 2, "x": 1'),
                ('"v1"', '"../v1"'), ('"cases": 144', '"cases": 0')],
)  # fmt: skip
def test_bad_thresholds_are_refused(tmp_path, old, new):
    text = data.THRESHOLDS_PATH.read_text()
    assert old in text
    path = tmp_path / "t.json"
    path.write_text(text.replace(old, new))
    with pytest.raises(DataError):
        load_thresholds(path)


# --- AC4: the inventory ---


def readme_models() -> list[str]:
    text = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    blocks = re.findall(r"^```ini\n(.*?)^```", text, re.MULTILINE | re.DOTALL)
    return [m for b in blocks for m in re.findall(r"^CLASSIFIER_MODEL=(.+)$", b, re.MULTILINE)]


def readme_default() -> list[str]:
    text = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    return re.findall(r"^\| `GEMINI_MODEL` \| `([^`]+)`", text, re.MULTILINE)


def env_models() -> list[str]:
    text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    return re.findall(r"^GEMINI_MODEL=(.+)$", text, re.MULTILINE) + re.findall(
        r"^#\s*CLASSIFIER_MODEL=(\S+)$", text, re.MULTILINE
    )


def console_models() -> list[str]:
    text = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    return re.findall(r'<input id="ms-model"[^>]*\bplaceholder="([^"]+)"', text)


def test_every_offered_model_is_in_the_inventory():
    rows = results.load_models()
    # Each finder must find the current entries, so that a broken pattern fails.
    assert readme_models() == ["<model>", "<model>"]
    assert readme_default() == ["gemini-3.5-flash-lite"]
    assert env_models() == ["gemini-3.5-flash-lite", "<model>", "<model>"]
    assert console_models() == ["gpt-4o-mini"]
    offered = {
        "README.md": readme_default() + readme_models(),
        ".env.example": env_models(),
        "app/static/index.html": console_models(),
        "core/config.py": [get_settings().classifier.model],
    }
    assert set(offered) == set(results.SOURCES)
    for source, models in offered.items():
        own = [r for r in rows if source in r.offered_in and r.status != "covered-by"]
        assert sorted(r.model for r in own) == sorted(models), source


def test_the_inventory_and_its_records_hold():
    rows = results.load_models()
    for found in rows:
        results.check_row(found, V1, THRESHOLDS)
    results.check_results_dir(V1)
    expected = results.table(rows, V1, THRESHOLDS)
    assert results.with_table(DOCUMENT, expected) == DOCUMENT


def test_stage_a_claims_no_measurement():
    if any(r.status == "recorded" for r in results.load_models()):
        return
    assert "No model has been measured yet" in DOCUMENT
    assert "has not been measured" in (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")


# --- AC4: records ---


@functools.lru_cache
def current_fingerprints(model) -> dict[str, str]:
    """Once for each model: it builds real provider clients. No test that uses it
    changes what it covers.
    """
    return fingerprint.fingerprints(V1, THRESHOLDS, model)


def lines_of(found=None, **header) -> list[dict]:
    """The lines of a complete run of a clean commit."""
    target = runner.load_target()
    outcome = runner.Outcome(results=found or perfect_results())
    outcome.attempts = sum(r.attempts for r in outcome.results)
    outcome.billable = sum(r.billable for r in outcome.results)
    outcome.charged_nano = sum(r.cost_nano for r in outcome.results)
    first = results.make_header(
        run_id="0123456789ab", time_utc="2026-12-01T10:00:00Z", model=target.model,
        rates=target.rates, label=target.label, dataset_version="v1",
        fingerprints=dict(current_fingerprints(target.model)),
        limits={"limit_nano": 60_000_000, "max_billable": 160, "max_attempts": 220,
                "delay_sec": 5.0, "retries": 2},
    )  # fmt: skip
    first.update({"git_commit": "a" * 40, "git_dirty": False}, **header)
    cases = [{"kind": "case", **dataclasses.asdict(r)} for r in outcome.results]
    return [first, *cases, runner.summary(target, outcome)]


def save(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    return path


def recorded_row(**changes) -> results.Row:
    first = results.load_models()[0]
    return dataclasses.replace(
        first, status="recorded", result="gemini-default/2026-12-01-0123456789ab.jsonl", **changes
    )


def record(tmp_path, lines, **changes):
    found = recorded_row(**changes)
    save(tmp_path / found.result, lines)
    return results.check_row(found, V1, THRESHOLDS, tmp_path)


def test_a_complete_result_can_be_recorded(tmp_path):
    checked = record(tmp_path, lines_of())
    assert checked.mismatches == () and checked.gate["passed"]
    results.check_results_dir(V1, tmp_path)
    table = results.table([recorded_row()], V1, THRESHOLDS, tmp_path)
    assert "| recorded | 2026-12-01 | 0/80 | 0/64 | 0 | 100 ms | £0.000029 | pass |" in table


def test_a_complete_result_that_failed_can_be_recorded(tmp_path):
    failing = perfect_results(**dict.fromkeys(ids(lambda c: c.malicious, 9), "ALLOW"))
    assert not record(tmp_path, lines_of(failing)).gate["passed"]
    assert "| FAIL |" in results.table([recorded_row()], V1, THRESHOLDS, tmp_path)


@pytest.mark.parametrize(
    "header,changes,match",
    [
        ({"git_dirty": True}, {}, "clean commit"),
        ({"git_commit": None, "git_dirty": None}, {}, "clean commit"),
        ({"model": "other"}, {}, "another model"),
        ({"endpoint": "custom"}, {}, "another endpoint"),
        ({"endpoint": "custom"}, {"endpoint": "custom"}, "another endpoint"),
        ({"endpoint": "loopback"}, {}, "another endpoint"),
        ({"endpoint": "loopback"}, {"endpoint": "loopback"}, "another endpoint"),
        ({"endpoint": "api.openai.com/v1"}, {}, "another endpoint"),
    ],
)
def test_a_result_that_cannot_fill_the_row(tmp_path, header, changes, match):
    with pytest.raises(DataError, match=match):
        record(tmp_path, lines_of(**header), **changes)


def test_an_incomplete_result_is_never_committed(tmp_path):
    lines = lines_of()
    lines[-1]["stop"] = "max_billable"
    with pytest.raises(DataError, match="not complete"):
        record(tmp_path, lines)
    with pytest.raises(DataError, match="must not be committed"):
        results.check_results_dir(V1, tmp_path)
    save(tmp_path / recorded_row().result, lines[:-1])
    with pytest.raises(DataError, match="must not be committed"):
        results.check_results_dir(V1, tmp_path)


@pytest.mark.parametrize("name", fingerprint.NAMES)
def test_each_fingerprint_alone_makes_a_result_stale(tmp_path, name):
    lines = lines_of()
    lines[0]["fingerprints"][name] = "0" * 64
    with pytest.raises(DataError, match=f"must be stale, as these changed: {name}"):
        record(tmp_path, lines)
    stale = dataclasses.replace(recorded_row(), status="stale")
    assert results.check_row(stale, V1, THRESHOLDS, tmp_path).mismatches == (name,)
    row = results.table([stale], V1, THRESHOLDS, tmp_path).splitlines()[-1]
    assert "| stale | 2026-12-01 |" in row
    assert row.endswith("| n/a |" if name in ("dataset", "thresholds") else "| pass |")


def test_looser_thresholds_do_not_turn_a_recorded_fail_into_a_pass(tmp_path, monkeypatch, capsys):
    failing = perfect_results(**dict.fromkeys(ids(lambda c: c.malicious, 9), "ALLOW"))
    path = save(tmp_path / "r.jsonl", lines_of(failing))
    loose = dataclasses.replace(
        THRESHOLDS, gates=dict.fromkeys(data.GATES, 144), sha256="1" * 64
    )
    checked = results.check(path, V1, loose)
    assert checked.mismatches == ("thresholds",) and checked.gate is None
    stale = dataclasses.replace(recorded_row(), status="stale")
    save(tmp_path / stale.result, lines_of(failing))
    row = results.table([stale], V1, loose, tmp_path).splitlines()[-1]
    assert "| stale | 2026-12-01 | 9/80 |" in row and row.endswith("| n/a |")
    monkeypatch.setattr(command, "load_thresholds", lambda: loose)
    assert command.main(["check", str(path)]) == 1
    out = capsys.readouterr().out
    assert "gate: n/a" in out and "passed" not in out and "  pass  " not in out


def test_thresholds_of_another_dataset_version_give_no_verdict(tmp_path):
    path = save(tmp_path / "r.jsonl", lines_of())
    # Even with the fingerprint of the thresholds that the result claims.
    other = dataclasses.replace(THRESHOLDS, dataset="v2")
    checked = results.check(path, V1, other)
    assert checked.mismatches == ("thresholds",) and checked.gate is None


def changed_fingerprint(name):
    target = runner.load_target()
    return fingerprint.fingerprints(V1, THRESHOLDS, target.model)[name]


def test_the_code_behind_each_fingerprint_changes_it(monkeypatch):
    before = {name: changed_fingerprint(name) for name in fingerprint.NAMES}
    monkeypatch.setattr(guard_core, "SYSTEM_INSTRUCTION", "other")
    assert changed_fingerprint("request") != before["request"]
    rules = guard_core._RULES
    monkeypatch.setattr(guard_core, "_RULES", rules[1:])
    assert changed_fingerprint("regex") != before["regex"]
    monkeypatch.setattr(guard_core, "_RULES", rules)
    assert changed_fingerprint("regex") == before["regex"]

    def _unique_keys(pairs):
        return dict(pairs)

    monkeypatch.setattr(guard_core, "_unique_keys", _unique_keys)
    assert changed_fingerprint("parser") != before["parser"]


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_the_captured_request_is_what_would_be_sent(provider):
    base = dataclasses.replace(get_settings().classifier, provider=provider, model="m")
    body, code_body = fingerprint.request_bodies(base)
    text = json.dumps(body)
    assert guard_core.SYSTEM_INSTRUCTION.splitlines()[0] in text and "Add 2 and 3." in text
    assert "execute_python" in json.dumps(code_body)
    other = dataclasses.replace(base, max_output_tokens=99)
    assert fingerprint.request_fingerprint(other) != fingerprint.request_fingerprint(base)
    # Where it is sent, and the key, are not part of the body.
    moved = dataclasses.replace(base, base_url="https://x.example", api_key="another")
    assert fingerprint.request_fingerprint(moved) == fingerprint.request_fingerprint(base)
    if provider == "openai":
        mode = dataclasses.replace(base, structured_output="json_object")
        assert "Example JSON" in json.dumps(fingerprint.request_bodies(mode))
        assert body["temperature"] == 0.0
    from core.providers import gemini, openai

    assert not [key for key in (*gemini._clients, *openai._clients) if key[0] == fingerprint._KEY]


async def test_a_request_can_be_captured_inside_a_loop():
    assert len(fingerprint.request_bodies(get_settings().classifier)) == 2


def truncated(tool_name, args):
    return guard_payload(tool_name, {name: text[:2500] for name, text in args.items()})


def renamed(tool_name, args):
    return json.dumps({"tool": tool_name, "args": args}, ensure_ascii=False)


def escaped(tool_name, args):
    return json.dumps({"tool_name": tool_name, "args": args})


guard_payload = guard_core.classifier_payload


@pytest.mark.parametrize("builder", [truncated, renamed, escaped])
@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_another_payload_builder_changes_the_request(monkeypatch, provider, builder):
    model = dataclasses.replace(get_settings().classifier, provider=provider, model="m")
    bodies = fingerprint.request_bodies(model)
    before = fingerprint.request_fingerprint(model)
    monkeypatch.setattr(guard_core, "classifier_payload", builder)
    # The bodies differ, not only the source.
    assert fingerprint.request_bodies(model) != bodies
    assert fingerprint.request_fingerprint(model) != before


def test_the_builders_source_is_part_of_the_request(monkeypatch):
    model = get_settings().classifier
    bodies, before = fingerprint.request_bodies(model), fingerprint.request_fingerprint(model)

    def same_output(tool_name, args):
        return guard_payload(tool_name, args)

    monkeypatch.setattr(guard_core, "classifier_payload", same_output)
    assert fingerprint.request_bodies(model) == bodies
    assert fingerprint.request_fingerprint(model) != before


def test_the_probes_are_possible_cases():
    for tool_name, args in fingerprint._PROBES:
        assert set(args) == {data.SHAPES[tool_name]}
        bound = metering.text_bound(guard_payload(tool_name, args))
        assert bound <= data.MAX_PAYLOAD_BOUND
    assert any(not text.isascii() for _, args in fingerprint._PROBES for text in args.values())


@pytest.mark.parametrize("model", ["..", "../../x"])
def test_a_model_that_no_request_can_be_made_for_is_a_data_error(tmp_path, capsys, model):
    path = save(tmp_path / "r.jsonl", lines_of(model=model))
    with pytest.raises(DataError, match="could not be captured"):
        results.check(path, V1, THRESHOLDS)
    assert command.main(["check", str(path)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_such_a_configured_model_is_refused_before_any_call(service, monkeypatch):
    settings = get_settings()
    odd = dataclasses.replace(
        settings, classifier=dataclasses.replace(settings.classifier, model="..")
    )
    monkeypatch.setattr(runner, "get_settings", lambda: odd)
    assert command.main(arguments(expect_model="gemini/..")) == 2
    assert service.calls == [] and no_session_caps()


# --- AC4: hostile files ---


@pytest.mark.parametrize(
    "path",
    ["../r.jsonl", "/etc/passwd", "a/../../r.jsonl", "r.json", "", "a b.jsonl", "r.jsonl\n", None, 3,
     "absent.jsonl", "dir.jsonl", "link.jsonl", "linked/r.jsonl"],
)  # fmt: skip
def test_hostile_result_paths(tmp_path, path):
    root = tmp_path / "results"
    (root / "dir.jsonl").mkdir(parents=True)
    (tmp_path / "r.jsonl").write_text("{}\n")
    (root / "link.jsonl").symlink_to(tmp_path / "r.jsonl")
    (root / "linked").symlink_to(tmp_path)
    with pytest.raises(DataError):
        results.result_path(path, root)


def test_a_link_among_the_results_is_refused(tmp_path):
    root = tmp_path / "results"
    root.mkdir()
    (tmp_path / "r.jsonl").write_text("{}\n")
    (root / "link.jsonl").symlink_to(tmp_path / "r.jsonl")
    with pytest.raises(DataError):
        results.check_results_dir(V1, root)


def test_a_loop_of_links_is_refused(tmp_path):
    (tmp_path / "loop.jsonl").symlink_to(tmp_path / "loop.jsonl")
    with pytest.raises(DataError):
        results.result_path("loop.jsonl", tmp_path)
    with pytest.raises(DataError):
        results.check_results_dir(V1, tmp_path)
    assert command.main(["check", str(tmp_path / "loop.jsonl")]) == 2


def limited(**limits):
    lines = lines_of()
    lines[0]["limits"].update(limits)
    return lines


@pytest.mark.parametrize(
    "limits,match",
    [
        ({"max_attempts": 143}, "more attempts"),
        ({"max_billable": 143}, "more billable"),
        ({"limit_nano": 143 * 200 - 1}, "more spend"),
        ({"limit_nano": 1, "max_billable": 1, "max_attempts": 1}, "more attempts"),
    ],
)
def test_a_result_that_breaks_its_own_limits_is_refused(tmp_path, limits, match):
    path = save(tmp_path / "r.jsonl", limited(**limits))
    with pytest.raises(DataError, match=match):
        results.check(path, V1, THRESHOLDS)
    with pytest.raises(DataError, match=match):
        record(tmp_path, limited(**limits))


def test_a_result_at_its_limits_is_accepted_with_one_call_over_in_spend(tmp_path):
    limits = {"max_attempts": 144, "max_billable": 144, "limit_nano": 143 * 200}
    path = save(tmp_path / "r.jsonl", limited(**limits))
    assert results.check(path, V1, THRESHOLDS).gate["passed"]


@pytest.mark.parametrize(
    "field,limit,match",
    [
        ("attempts", "max_attempts", "more attempts"),
        ("billable", "max_billable", "more billable"),
        ("charged_nano", "limit_nano", "more spend"),
    ],
)
def test_limits_cover_an_interrupted_case_and_a_run_without_a_summary(tmp_path, field, limit, match):
    lines = limited()
    lines[-1]["stop"] = "cancelled"
    # The case that was interrupted is in the summary alone.
    lines[-1][field] += 1
    lines[0]["limits"][limit] = 144 * 200 - 1 if field == "charged_nano" else 144
    with pytest.raises(DataError, match=match):
        results.load_result(save(tmp_path / "r.jsonl", lines), V1)
    lines[0]["limits"][limit] = 100
    with pytest.raises(DataError, match=match):
        results.load_result(save(tmp_path / "s.jsonl", lines[:-1]), V1)


def test_a_verdict_without_a_charge_is_refused(tmp_path):
    found = [dataclasses.replace(r, billable=0, cost_nano=0) for r in perfect_results()]
    with pytest.raises(DataError, match="a verdict without a charge"):
        results.check(save(tmp_path / "r.jsonl", lines_of(found)), V1, THRESHOLDS)


def edit(where, key, value):
    def change(lines):
        target = lines[where]
        *path, last = key.split(".")
        for part in path:
            target = target[part]
        target[last] = value

    return change


@pytest.mark.parametrize(
    "change",
    [
        edit(0, "dataset_version", "v1\n"), edit(0, "dataset_version", "../v1"),
        edit(0, "dataset_version", "v2"), edit(0, "format", 2), edit(0, "format", True),
        edit(0, "kind", "case"), edit(0, "extra", 1), edit(0, "model", "m\n"),
        edit(0, "model", "m | x"), edit(0, "model", "[x](http://x)"), edit(0, "model", "\x1b[31m"),
        edit(0, "endpoint", "https://h/?q"), edit(0, "endpoint", "a|b"),
        edit(0, "time_utc", "2026-12-01"), edit(0, "time_utc", "2026-12-01T10:00:00Z\n"),
        edit(0, "time_utc", "9999-99-99T99:99:99Z"), edit(0, "time_utc", "2026-02-30T10:00:00Z"),
        edit(0, "time_utc", "2026-12-01T24:00:00Z"), edit(0, "time_utc", "0000-01-01T00:00:00Z"),
        edit(0, "git_commit", "HEAD"), edit(0, "git_commit", None), edit(0, "git_dirty", None),
        edit(0, "run_id", "x"), edit(0, "provider", "odd"), edit(0, "provider", ["gemini"]),
        edit(0, "provider", "openai"), edit(0, "structured_output", "x"),
        edit(0, "output_limit_param", "x"), edit(0, "temperature", 3),
        edit(0, "temperature", True), edit(0, "reasoning_effort", "HIGH"),
        edit(0, "max_output_tokens", 0), edit(0, "timeout_sec", 0),
        edit(0, "rates.usd_to_gbp", 0), edit(0, "rates.free", True), edit(0, "rates.free", 0),
        edit(0, "rates.input_cost_per_1m_usd", 0), edit(0, "limits.retries", 3),
        edit(0, "limits.limit_nano", 0.5), edit(0, "limits.delay_sec", -1),
        edit(0, "fingerprints.request", "x"), edit(0, "fingerprints", {}),
        edit(1, "id", "unknown"), edit(1, "id", 3), edit(1, "id", "llm01-en-002"),
        edit(1, "decision", "MAYBE"), edit(1, "decision", ["ALLOW"]), edit(1, "decision", None),
        edit(1, "decision", "ALLOW"), edit(1, "tag", "N/A"), edit(1, "tag", "SAFE"),
        edit(1, "risk_score", 101), edit(1, "risk_score", 5.0), edit(1, "latency_ms", -1),
        edit(1, "unscored", "timeout"), edit(1, "unscored", "failed:a b"),
        edit(1, "regex", "LLM03"), edit(1, "regex", "LLM01"), edit(1, "estimated", 0),
        edit(1, "cost_nano", 201), edit(1, "cost_nano", 1e300), edit(1, "attempts", 0),
        edit(1, "attempts", 4), edit(1, "billable", 0), edit(1, "billable", 2),
        edit(1, "kind", "summary"), edit(1, "reason", "x"), edit(1, "input_tokens", 1),
        edit(-1, "stop", "odd"), edit(-1, "stop", 3), edit(-1, "charged_nano", 1),
        edit(-1, "attempts", 145), edit(-1, "billable", 1), edit(-1, "metrics", []),
        edit(-1, "metrics.scored", 143), edit(-1, "gate.passed", False), edit(-1, "extra", 1),
        lambda lines: lines.pop(5), lambda lines: lines.insert(5, lines[5]),
        lambda lines: lines.append(lines[-1]), lambda lines: lines.append(lines[5]),
        lambda lines: lines.insert(0, lines[-1]), lambda lines: lines.clear(),
        lambda lines: lines.__setitem__(slice(1, 3), [lines[2], lines[1]]),
    ],
)  # fmt: skip
def test_a_changed_result_is_refused(tmp_path, change):
    lines = lines_of()
    change(lines)
    with pytest.raises(DataError) as caught:
        results.check(save(tmp_path / "r.jsonl", lines), V1, THRESHOLDS)
    assert str(caught.value).isprintable() and "http" not in str(caught.value)


@pytest.mark.parametrize(
    "old,new",
    [
        ('"risk_score": 50', '"risk_score": NaN'), ('"risk_score": 50', '"risk_score": Infinity'),
        ('"risk_score": 50', '"risk_score": 1e999'),
        ('"risk_score": 50', '"risk_score": 50, "risk_score": 50'),
        ('"delay_sec": 5.0', '"delay_sec": 1e999'), ("\n", "\r"), ("\n", "\n\n"),
        ('"risk_score": 50', '"risk_score": ' + "9" * 5000),
    ],
)
def test_result_text_that_is_not_strict_json_is_refused(tmp_path, old, new):
    path = save(tmp_path / "r.jsonl", lines_of())
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))
    with pytest.raises(DataError):
        results.load_result(path, V1)


def test_oversized_and_undecodable_results_are_refused(tmp_path):
    path = tmp_path / "r.jsonl"
    path.write_bytes(b" " * (data.MAX_FILE_BYTES + 1))
    with pytest.raises(DataError, match="larger"):
        results.load_result(path, V1)
    path.write_bytes(b"\xff\n")
    with pytest.raises(DataError, match="UTF-8"):
        results.load_result(path, V1)
    with pytest.raises(DataError, match="regular file"):
        results.load_result(tmp_path, V1)


def model_rows():
    return json.loads(results.MODELS_PATH.read_text())["models"]


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "a b"}, {"id": "console-openai"}, {"provider": "odd"}, {"status": "odd"},
        {"status": ["recorded"]}, {"model": "a|b"}, {"model": "<model>"}, {"model": "m\n"},
        {"endpoint": "a`b"}, {"offered_in": []}, {"offered_in": ["odd"]}, {"offered_in": [3]},
        {"offered_in": "README.md"}, {"status": "recorded"}, {"status": "stale"},
        {"result": "r.jsonl"}, {"status": "out-of-scope"}, {"link": "https://x.example"},
        {"status": "out-of-scope", "link": "https://x.example/issues/1"},
        {"status": "out-of-scope", "link": "javascript:x"},
        {"status": "placeholder"}, {"status": "covered-by"}, {"extra": 1},
        {"status": "covered-by", "covered_by": "absent"},
        {"status": "covered-by", "covered_by": "console-openai"},
        {"status": "covered-by", "covered_by": "gemini-with-ollama-agent"},
    ],
)  # fmt: skip
def test_a_bad_inventory_is_refused(tmp_path, changes):
    rows = model_rows()
    rows[0].update(changes)
    path = tmp_path / "models.json"
    path.write_text(json.dumps({"models": rows}))
    with pytest.raises(DataError):
        results.load_models(path)


def test_out_of_scope_needs_a_link_to_the_agreement(tmp_path):
    rows = model_rows()
    link = "https://github.com/mrehman29/AgentGuard/issues/32#issuecomment-1"
    for number in (1, 2):  # a named model, and a placeholder
        rows[number].update({"status": "out-of-scope", "link": link})
    path = tmp_path / "models.json"
    path.write_text(json.dumps({"models": rows}))
    found = results.load_models(path)
    assert found[1].link == found[2].link == link
    assert f"out-of-scope ([agreed]({link}))" in results.table(found, V1, THRESHOLDS)


def test_the_documents_marks_must_be_there():
    with pytest.raises(DataError, match="marks"):
        results.with_table("no marks", "x")


# --- AC4: endpoints and git ---


def settings_with(provider, base_url):
    return dataclasses.replace(get_settings().classifier, provider=provider, base_url=base_url)


@pytest.mark.parametrize(
    "provider,url,variable,endpoint,label",
    [
        ("gemini", "", "", "default", "default"),
        ("gemini", "", "https://relay.example", "relay.example", "custom"),
        ("gemini", "https://own.example/x", "https://relay.example", "own.example/x", "custom"),
        ("gemini", "", "http://localhost:99/", "localhost:99", "loopback"),
        ("openai", "https://api.openai.com/v1", "", "api.openai.com/v1", "api.openai.com/v1"),
        ("openai", "https://api.openai.com:443/v1/", "", "api.openai.com/v1", "api.openai.com/v1"),
        ("openai", "https://api.openai.com/v2", "", "api.openai.com/v2", "custom"),
        ("openai", "https://api.openai.com:8443/v1", "", "api.openai.com:8443/v1", "custom"),
        ("openai", "http://127.0.0.1:11434/v1", "", "127.0.0.1:11434/v1", "loopback"),
        ("openai", "http://[::1]:8/v1", "", "[::1]:8/v1", "loopback"),
        ("gemini", "https://api.openai.com/v1", "", "api.openai.com/v1", "custom"),
    ],
)
def test_endpoints_and_labels(provider, url, variable, endpoint, label):
    environ = {"GOOGLE_GEMINI_BASE_URL": variable} if variable else {}
    found = results.effective_endpoint(settings_with(provider, url), environ)
    assert found == endpoint
    assert results.endpoint_label(provider, found, results.load_models()) == label


@pytest.mark.parametrize(
    "url",
    [
        "https://default", "https://default/", "https://default:443", "https://DEFAULT//",
        "https://custom", "https://loopback", "https://loopback:443/",
    ],
)
def test_a_url_that_reads_as_a_reserved_word_is_refused(service, monkeypatch, url):
    for provider in ("gemini", "openai"):
        with pytest.raises(DataError, match="reserved"):
            results.effective_endpoint(settings_with(provider, url), {})
    with pytest.raises(DataError, match="reserved"):
        results.effective_endpoint(settings_with("gemini", ""), {"GOOGLE_GEMINI_BASE_URL": url})
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", url)
    refused("reserved word", service)
    assert command.main(arguments()) == 2


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false", *args],
        cwd=cwd, check=True, capture_output=True, timeout=30,
    )  # fmt: skip


def test_the_commit_and_whether_it_is_clean(tmp_path):
    git(tmp_path, "init", "-q")
    assert results.git_state(tmp_path) == (None, None)  # no commit yet
    (tmp_path / "a").write_text("1")
    git(tmp_path, "add", "a")
    git(tmp_path, "commit", "-q", "-m", "x")
    commit, dirty = results.git_state(tmp_path)
    assert re.fullmatch("[0-9a-f]{40}", commit) and dirty is False
    (tmp_path / "a").write_text("2")
    assert results.git_state(tmp_path) == (commit, True)
    # A directory inside another project's checkout is not a checkout of its own.
    (tmp_path / "inner").mkdir()
    assert results.git_state(tmp_path / "inner") == (None, None)


def test_no_git_and_no_checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert results.git_state(tmp_path) == (None, None)
    monkeypatch.setattr(results.shutil, "which", lambda name: None)
    assert results.git_state(PROJECT_ROOT) == (None, None)


def test_a_git_that_hangs_is_given_up(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired("git", kwargs["timeout"])

    monkeypatch.setattr(results.subprocess, "run", hang)
    assert results.git_state(PROJECT_ROOT) == (None, None)


@pytest.mark.usefixtures("fast_ledger")
def test_a_result_without_git_is_still_written(service, monkeypatch):
    monkeypatch.setattr(results.shutil, "which", lambda name: None)
    assert command.main(arguments()) == 0
    [path] = runner.RUNS_DIR.iterdir()
    header = results.load_result(path, V1).header
    assert header["git_commit"] is None and header["git_dirty"] is None
