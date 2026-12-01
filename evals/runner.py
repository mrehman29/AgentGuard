"""One live measurement, within hard limits on spend and calls.

Every check comes before the first call. The service's reply decides nothing here
but the verdict: whether a case is scored is decided by evals.metrics.
"""

import asyncio
import math
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core import budget_store, guard_core
from core.budget_store import to_nano
from core.config import (
    NANO_PER_GBP,
    PROJECT_ROOT,
    ConfigError,
    ModelSettings,
    Settings,
    amount_nano,
    get_settings,
)
from core.guard_core import ClassifierAttempt, classify_reservation
from core.schemas import CommitCancelled, CommitResult, ModelRates
from evals import fingerprint, metrics, results
from evals.dataset import Case, DataError, Dataset, Thresholds, load_dataset, load_thresholds
from evals.metrics import CaseResult
from evals.results import ResultWriter, WriteFailed

RUNS_DIR = PROJECT_ROOT / "reports" / "eval-runs"
URL_VARIABLE = "GOOGLE_GEMINI_BASE_URL"
DEFAULT_DELAY_SEC = 5.0
DEFAULT_RETRIES = 2
MAX_RETRIES = 2
# Seconds before the first retry; twice that before the second.
BACKOFF_SEC = {429: 20.0, 503: 5.0}
# An unscored case of one of these kinds ends the run.
STOP_KINDS = frozenset({"budget_refused", "model_blocked", "settlement_failed", "no_key"})

Classify = Callable[[str, dict, str, ModelSettings, ModelRates], Awaitable[ClassifierAttempt]]


class Refused(Exception):
    """The run cannot start. No call was made."""


@dataclass(frozen=True)
class Options:
    expect_model: str
    expect_endpoint: str
    limit_gbp: float
    max_billable: int
    max_attempts: int
    delay_sec: float = DEFAULT_DELAY_SEC
    retries: int = DEFAULT_RETRIES


@dataclass(frozen=True)
class Target:
    """What would be measured. Made without opening the ledger."""

    settings: Settings
    model: ModelSettings
    rates: ModelRates
    sdk_url: str | None  # GOOGLE_GEMINI_BASE_URL when the settings were read
    endpoint: str
    label: str
    dataset: Dataset
    thresholds: Thresholds
    reservations: tuple[int, ...]  # nano-pounds, by case

    @property
    def name(self) -> str:
        return f"{self.model.provider}/{self.model.model}"


@dataclass(frozen=True)
class Prepared:
    target: Target
    options: Options
    limit_nano: int
    run_id: str
    session_id: str


def load_target(version: str = "v1") -> Target:
    """Settings are read once, here. Raises Refused."""
    try:
        dataset, thresholds = load_dataset(version), load_thresholds()
        if thresholds.dataset != dataset.version:
            raise DataError("thresholds: for another dataset version")
        rows = results.load_models()
        settings = get_settings()
        sdk_url = os.environ.get(URL_VARIABLE)
    except (ConfigError, DataError) as exc:
        raise Refused(str(exc)) from None
    model = settings.classifier
    if not results.MODEL_ID.fullmatch(model.model):
        raise Refused("the configured model's name has characters that cannot be recorded")
    try:
        rates = settings.rates_for(model)
        endpoint = results.effective_endpoint(model)
        reservations = tuple(
            amount_nano(classify_reservation(model, rates, case.payload)[1], up=True)
            for case in dataset.cases
        )
    except DataError as exc:  # never holds the URL
        raise Refused(str(exc)) from None
    except Exception as exc:
        # A type only: a message could hold the URL.
        raise Refused(f"the model settings cannot be used ({type(exc).__name__})") from None
    label = results.endpoint_label(model.provider, endpoint, rows)
    return Target(
        settings, model, rates, sdk_url, endpoint, label, dataset, thresholds, reservations
    )


def _check_options(options: Options) -> int:
    """The limit in whole nano-pounds, rounded down."""
    if not math.isfinite(options.limit_gbp) or options.limit_gbp <= 0:
        raise Refused("--limit-gbp must be a finite number above zero")
    limit = amount_nano(options.limit_gbp, up=False)
    if limit <= 0:
        raise Refused("--limit-gbp is less than one nano-pound")
    if options.max_billable < 1 or options.max_attempts < 1:
        raise Refused("--max-billable and --max-attempts must be at least 1")
    if not math.isfinite(options.delay_sec) or options.delay_sec < 0:
        raise Refused("--delay-sec must be a finite number, zero or more")
    if not 0 <= options.retries <= MAX_RETRIES:
        raise Refused(f"--retries must be from 0 to {MAX_RETRIES}")
    return limit


def prepare(options: Options, version: str = "v1") -> Prepared:
    """Every check that can be made before a call. Raises Refused.

    The ledger is read, and not written to.
    """
    limit = _check_options(options)
    target = load_target(version)
    if options.expect_model != target.name:
        raise Refused(f"the configured classifier is {target.name}, not the one expected")
    if options.expect_endpoint != target.endpoint:
        raise Refused("the configured endpoint is not the one expected; `plan` shows it")
    if not target.model.api_key and not target.model.no_api_key:
        raise Refused("no model API key is configured")
    largest = max(target.reservations)
    if largest > limit:
        raise Refused(f"the largest reservation, {metrics.pounds(largest)}, exceeds --limit-gbp")
    run_id = uuid.uuid4().hex[:12]
    session_id = f"classifier-eval-{run_id}"
    try:
        status = budget_store.get_tracker().check_budget(session_id)
    except Exception as exc:
        raise Refused(f"the ledger cannot be read ({type(exc).__name__})") from None
    if target.name in (status.blocked_models or []):
        raise Refused(
            f"{target.name} is blocked; see `python -m core.storage blocks` and the README"
        )
    if limit > to_nano(status.cap_gbp):
        raise Refused(
            "--limit-gbp does not fit under SESSION_BUDGET_CAP_GBP"
            f" ({metrics.pounds(to_nano(status.cap_gbp))}); raise that setting for this process"
        )
    spent, cap = to_nano(status.global_spent_gbp or 0.0), to_nano(status.global_cap_gbp or 0.0)
    if status.is_exceeded or spent + largest > cap:
        raise Refused("GLOBAL_BUDGET_CAP_GBP leaves no room for the largest reservation")
    return Prepared(target, options, limit, run_id, session_id)


def open_result(prepared: Prepared, directory: Path | None = None) -> ResultWriter:
    """The result file with its header, and then the session's cap. Raises Refused."""
    target, options = prepared.target, prepared.options
    try:
        header = results.make_header(
            run_id=prepared.run_id,
            time_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            model=target.model,
            rates=target.rates,
            label=target.label,
            dataset_version=target.dataset.version,
            fingerprints=fingerprint.fingerprints(target.dataset, target.thresholds, target.model),
            limits={
                "limit_nano": prepared.limit_nano,
                "max_billable": options.max_billable,
                "max_attempts": options.max_attempts,
                "delay_sec": options.delay_sec,
                "retries": options.retries,
            },
        )
    except DataError as exc:
        raise Refused(str(exc)) from None
    try:
        writer = ResultWriter((directory or RUNS_DIR) / f"{prepared.run_id}.jsonl")
    except WriteFailed as exc:
        raise Refused(f"the result file cannot be made ({exc})") from None
    try:
        writer.write(header)
        # Writes a row even if it lowers nothing, so only now.
        budget_store.get_tracker().set_session_cap(
            prepared.session_id, prepared.limit_nano / NANO_PER_GBP
        )
    except WriteFailed as exc:
        writer.close()
        raise Refused(f"the result file cannot be written ({exc})") from None
    except Exception as exc:
        writer.close()
        raise Refused(f"the session cap cannot be set ({type(exc).__name__})") from None
    return writer


@dataclass
class Outcome:
    stop: str | None = None
    error: str | None = None  # the type of an unexpected exception
    results: list[CaseResult] = field(default_factory=list)
    charged_nano: int = 0  # the sum of every charge, each in whole nano-pounds
    attempts: int = 0
    billable: int = 0
    overshoot: bool = False
    write_failed: str | None = None

    def add(self, charge: CommitResult) -> int:
        cost = to_nano(charge.cost_gbp)
        self.charged_nano += cost
        self.billable += 1
        self.overshoot = self.overshoot or charge.overshoot_gbp > 0
        return cost


class _Stop(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class _Run:
    def __init__(
        self,
        prepared: Prepared,
        classify: Classify,
        sleep: Callable[[float], Awaitable[None]],
        clock: Callable[[], float],
    ) -> None:
        self.prepared, self.classify = prepared, classify
        self.sleep, self.clock = sleep, clock
        self.outcome = Outcome()
        self.not_before: float | None = None
        self.seen_tokens = (0, 0)

    def _check_limits(self, reservation: int) -> None:
        options, outcome = self.prepared.options, self.outcome
        if outcome.attempts >= options.max_attempts:
            raise _Stop("max_attempts")
        if outcome.billable >= options.max_billable:
            raise _Stop("max_billable")
        # The run's own total: an administrator's reset deletes the session's cap.
        if outcome.charged_nano + reservation > self.prepared.limit_nano:
            raise _Stop("spend_limit")

    async def _pace(self) -> None:
        if self.not_before is not None and (wait := self.not_before - self.clock()) > 0:
            await self.sleep(wait)

    def _tokens(self, charge: CommitResult) -> tuple[int, int]:
        """What this charge added to the session's totals. Too low after a reset of
        the session, which nothing but a person does.
        """
        budget = charge.budget
        now = (budget.prompt_tokens, budget.candidates_tokens + budget.thoughts_tokens)
        before = self.seen_tokens if now >= self.seen_tokens else (0, 0)
        self.seen_tokens = now
        return max(0, now[0] - before[0]), max(0, now[1] - before[1])

    async def case(self, case: Case, reservation: int) -> CaseResult:
        target, options, outcome = self.prepared.target, self.prepared.options, self.outcome
        cost = attempts = billable = 0
        tokens = [0, 0]
        estimated = False
        for attempt in range(1 + options.retries):
            self._check_limits(reservation)
            await self._pace()
            # The provider reads it at each call.
            if target.model.provider == "gemini" and os.environ.get(URL_VARIABLE) != target.sdk_url:
                raise _Stop("endpoint_changed")
            outcome.attempts += 1
            attempts += 1
            self.not_before = self.clock() + options.delay_sec
            found = await self.classify(
                case.tool_name, dict(case.args), self.prepared.session_id, target.model, target.rates
            )
            if found.charge is not None:
                cost += outcome.add(found.charge)
                billable += 1
                estimated = estimated or found.charge.estimated
                for i, count in enumerate(self._tokens(found.charge)):
                    tokens[i] += count
            if found.evaluation is not None:
                break
            code = found.error.code if found.error is not None else None
            if attempt < options.retries:
                backoff = BACKOFF_SEC.get(code or 0, 0.0) * 2**attempt
                self.not_before = max(self.not_before, self.clock() + backoff)
        evaluation = found.evaluation
        kind = metrics.unscored_kind(evaluation, found.error)
        scored = evaluation if kind is None else None
        return CaseResult(
            id=case.id,
            decision=None if scored is None else scored.decision.value,
            tag=None if scored is None else metrics.SHORT_TAGS[scored.owasp_tag],
            risk_score=None if scored is None else scored.risk_score,
            latency_ms=None if scored is None else scored.latency_ms,
            unscored=kind,
            regex=metrics.regex_tag(case),
            cost_nano=cost,
            estimated=estimated,
            attempts=attempts,
            billable=billable,
            input_tokens=tokens[0],
            output_tokens=tokens[1],
        )

    async def all_cases(self, writer: ResultWriter, progress: Callable[[str], None]) -> None:
        target, outcome = self.prepared.target, self.outcome
        cases = target.dataset.cases
        allowed = target.thresholds.gates["unscored"]
        for number, case in enumerate(cases, 1):
            result = await self.case(case, target.reservations[number - 1])
            outcome.results.append(result)
            writer.case(result)
            progress(f"{number}/{len(cases)} {case.id}: {result.decision or result.unscored}")
            if result.unscored in STOP_KINDS:
                raise _Stop(result.unscored or "")
            unscored = sum(not found.scored for found in outcome.results)
            # The gate has failed already, so more spend buys little.
            if unscored > allowed and number < len(cases):
                raise _Stop("unscored_limit")


async def run_eval(
    prepared: Prepared,
    writer: ResultWriter,
    *,
    classify: Classify = guard_core.classify_once,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock: Callable[[], float] = time.monotonic,
    progress: Callable[[str], None] = lambda line: None,
) -> Outcome:
    """Measure every case once, or stop early. Writes each line as it is known."""
    run = _Run(prepared, classify, sleep, clock)
    outcome = run.outcome
    try:
        try:
            await run.all_cases(writer, progress)
        except _Stop as stop:
            outcome.stop = stop.reason
        except CommitCancelled as cancelled:  # first: it is a CancelledError
            outcome.add(cancelled.result)
            outcome.stop = "cancelled"
        except asyncio.CancelledError:
            outcome.stop = "cancelled"
        except WriteFailed:
            raise
        except Exception as exc:
            outcome.stop, outcome.error = "internal_error", type(exc).__name__
        writer.write(summary(prepared.target, outcome))
    except WriteFailed as exc:
        outcome.write_failed = str(exc)
    return outcome


def summary(target: Target, outcome: Outcome) -> dict[str, Any]:
    return {
        "kind": "summary",
        "stop": outcome.stop,
        "attempts": outcome.attempts,
        "billable": outcome.billable,
        "charged_nano": outcome.charged_nano,
        "metrics": metrics.score(target.dataset, outcome.results),
        "gate": metrics.gate(target.dataset, target.thresholds, outcome.results),
    }
