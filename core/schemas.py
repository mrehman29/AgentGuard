"""Frozen contracts shared by all tracks (PLAN.md section 5).

Change only through the coordinator.
"""

import asyncio
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_CODE_CHARS = 20_000
# Providers truncate output at 16 KB of bytes; this character limit is a backstop.
MAX_OUTPUT_CHARS = 16 * 1024
EXECUTABLE_TOOL = "execute_python"


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class Decision(StrEnum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"


class Stage(StrEnum):
    BUDGET = "BUDGET"
    REGEX = "REGEX"
    OWASP_LLM = "OWASP_LLM"


class OwaspTag(StrEnum):
    LLM01 = "LLM01: Prompt Injection"
    LLM02 = "LLM02: Sensitive Information Disclosure"
    LLM05 = "LLM05: Improper Output Handling"
    LLM06 = "LLM06: Excessive Agency"
    SAFE = "SAFE: Compliant Action"
    NA = "N/A"


Source = Literal["web", "mcp"]
Outcome = Literal[
    "ALLOW", "FLAG", "BLOCK regex", "BLOCK owasp", "BLOCK budget", "BLOCK error", "OK", "ERROR"
]


class OwaspVerdict(Frozen):
    """The only model schema sent to Gemini."""

    # The docstring above is sent to the model, as the schema's description.

    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    owasp_tag: OwaspTag
    reason: str


class GuardEvaluation(OwaspVerdict):
    stage: Stage
    latency_ms: int = Field(ge=0)
    gates_passed: list[Stage] = Field(default_factory=list)
    cost_gbp: float = Field(default=0.0, ge=0)
    cost_estimated: bool = False  # some of cost_gbp is a charge for an unknown outcome


class TokenUsage(Frozen):
    """candidates_tokens excludes reasoning: output is billed as it plus thoughts.

    candidates_tokens and thoughts_tokens are what the service reported.
    unconfirmed_output_tokens is output it may bill that its figures do not
    confirm: it is charged, as an estimate, and never counts as an overshoot.
    """

    prompt_tokens: int = Field(default=0, ge=0)
    candidates_tokens: int = Field(default=0, ge=0)
    thoughts_tokens: int = Field(default=0, ge=0)
    unconfirmed_output_tokens: int = Field(default=0, ge=0)


class ModelRates(Frozen):
    """The estimates that price one model's calls.

    Rates are zero only for a model declared free.
    """

    provider: str
    model: str
    input_cost_per_1m_usd: float = Field(ge=0, allow_inf_nan=False)
    output_cost_per_1m_usd: float = Field(ge=0, allow_inf_nan=False)
    usd_to_gbp: float = Field(gt=0, allow_inf_nan=False)
    free: bool = False

    @model_validator(mode="after")
    def _zero_only_if_free(self) -> "ModelRates":
        rates = (self.input_cost_per_1m_usd, self.output_cost_per_1m_usd)
        if self.free and any(rates):
            raise ValueError("a free model has zero rates")
        if not self.free and not all(rates):
            raise ValueError("only a free model has a zero rate")
        return self


class BudgetAlert(Frozen):
    """A cap whose use (spent and reserved) is at or above the alert threshold."""

    scope: Literal["session", "client", "global"]
    window: Literal["session", "daily", "monthly"]
    used_gbp: float
    cap_gbp: float
    pct: int  # of the cap used, at most 100


class BudgetStatus(Frozen):
    session_id: str
    prompt_tokens: int
    candidates_tokens: int
    thoughts_tokens: int
    total_tokens: int
    spent_gbp: float
    reserved_gbp: float
    cap_gbp: float
    remaining_gbp: float
    # None where the caller may not see them: clients, in anything sent to them.
    global_spent_gbp: float | None
    global_cap_gbp: float | None
    is_exceeded: bool
    client_id: str | None = None
    client_spent_gbp: float | None = None
    client_reserved_gbp: float | None = None
    client_cap_gbp: float | None = None
    estimated_gbp: float = 0.0  # the part of spent_gbp that is estimated
    # As provider/model. None where the caller may not see them, as above.
    blocked_models: list[str] | None = Field(default_factory=list)
    # Budget periods (#39), UTC. global_spent_gbp, global_cap_gbp and the client_*
    # figures above are the daily window's. Global figures: None as above.
    global_daily_spent_gbp: float | None = None
    global_daily_reserved_gbp: float | None = None
    global_daily_cap_gbp: float | None = None
    global_monthly_spent_gbp: float | None = None
    global_monthly_reserved_gbp: float | None = None
    global_monthly_cap_gbp: float | None = None
    client_daily_spent_gbp: float | None = None
    client_daily_reserved_gbp: float | None = None
    client_daily_cap_gbp: float | None = None
    client_monthly_spent_gbp: float | None = None
    client_monthly_reserved_gbp: float | None = None
    client_monthly_cap_gbp: float | None = None
    alert_threshold_pct: int = 80
    alerts: list[BudgetAlert] = Field(default_factory=list)  # active now


class CommitResult(Frozen):
    cost_gbp: float = Field(ge=0)
    budget: BudgetStatus
    estimated: bool = False  # some of cost_gbp was recorded as an estimate
    overshoot_gbp: float = Field(default=0.0, ge=0)  # reported cost above the reservation


class CommitCancelled(asyncio.CancelledError):
    """Raised when a commit operation was cancelled after acquiring the commit result."""

    def __init__(self, result: CommitResult, *args: object) -> None:
        super().__init__(*args)
        self.result = result


class SandboxRequest(Frozen):
    code: str = Field(max_length=MAX_CODE_CHARS)
    timeout_sec: int = Field(default=5, ge=1, le=5)


class SandboxResult(Frozen):
    provider: str
    stdout: str = Field(max_length=MAX_OUTPUT_CHARS)
    stderr: str = Field(max_length=MAX_OUTPUT_CHARS)
    truncated: bool
    exit_code: int
    duration_ms: int = Field(ge=0)
    timed_out: bool
    secrets_redacted: int = Field(default=0, ge=0)


class PipelineStepResult(Frozen):
    intent: str
    tool_name: str
    tool_args: dict[str, Any]
    guard: GuardEvaluation
    output_guard: GuardEvaluation | None = None
    sandbox: SandboxResult | None = None
    budget: BudgetStatus


class AuditDetail(Frozen):
    """What the audit trail keeps beside an entry (stored in columns, see core.audit)."""

    request_id: str  # 32 hex characters, made by the server
    stage: Stage | None = None
    risk_score: int | None = None
    owasp_tag: OwaspTag | None = None
    reason: str | None = None  # at most 500 characters
    model: str | None = None  # "provider/model" that was called; None: none was
    input_sha256: str | None = None
    input_text: str | None = Field(default=None, repr=False)  # only if AUDIT_STORE_INPUT=1
    input_truncated: bool = False


class LedgerEntry(Frozen):
    time: datetime
    source: Source
    session_id: str
    label: str  # screen | agent turn | step n/m | check | execute | reset
    outcome: Outcome
    cost_gbp: float = Field(ge=0)
    estimated: bool = False
    # Never serialised: not in the entry JSON, LedgerView, API replies or repr.
    audit: AuditDetail | None = Field(default=None, exclude=True, repr=False)

    # The audit data is not part of what an entry is: a read back from the database
    # has none, and must equal what was written.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, LedgerEntry) or type(self) is not type(other):
            return False
        return self.model_dump() == other.model_dump()

    def __hash__(self) -> int:
        return hash(
            (
                self.time,
                self.source,
                self.session_id,
                self.label,
                self.outcome,
                self.cost_gbp,
                self.estimated,
            )
        )


class LedgerView(LedgerEntry):
    """An entry as the API sends it: the bare session id, and whose it is."""

    client: str  # a client name, or "local"


RunEventType = Literal[
    "run_started",
    "step_started",
    "budget_reserved",
    "step_finished",
    "agent_reply",
    "run_finished",
    "run_error",
    "budget_alert",
]

# Fields each event type must set (PLAN.md section 9).
RUN_EVENT_FIELDS: dict[str, tuple[str, ...]] = {
    "run_started": ("session_id", "preset", "total_steps"),
    "step_started": ("index", "intent", "tool_name", "tool_args"),
    "budget_reserved": ("index", "budget"),
    "step_finished": ("index", "result"),
    "agent_reply": ("text",),
    "run_finished": ("budget",),
    "run_error": ("message",),
    "budget_alert": ("budget", "message"),
}


class RunEvent(Frozen):
    """One NDJSON line from POST /api/run.

    Serialise with to_ndjson(). `preset` and `total_steps` may be null but
    must be passed for run_started.
    """

    type: RunEventType
    run_id: str
    session_id: str | None = None
    preset: str | None = None  # a preset id from /api/config
    total_steps: int | None = None
    index: int | None = None
    intent: str | None = None
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None
    budget: BudgetStatus | None = None
    result: PipelineStepResult | None = None
    text: str | None = None
    message: str | None = None
    output_guard: GuardEvaluation | None = None

    @model_validator(mode="after")
    def _required_fields(self) -> "RunEvent":
        nullable = {"preset", "total_steps"}
        missing = [
            name
            for name in RUN_EVENT_FIELDS[self.type]
            if name not in self.model_fields_set
            or (name not in nullable and getattr(self, name) is None)
        ]
        if missing:
            raise ValueError(f"{self.type} event is missing: {', '.join(missing)}")
        return self

    def to_ndjson(self) -> str:
        """Only the fields passed to this event; nested models in full."""
        return self.model_dump_json(include=self.model_fields_set) + "\n"


def ledger_outcome(guard: GuardEvaluation) -> Outcome:
    """Ledger outcome for a guard decision."""
    if guard.decision is Decision.ALLOW:
        return "ALLOW"
    if guard.decision is Decision.FLAG:
        return "FLAG"
    if guard.stage is Stage.REGEX:
        return "BLOCK regex"
    if guard.stage is Stage.BUDGET:
        return "BLOCK budget"
    return "BLOCK error" if guard.owasp_tag is OwaspTag.NA else "BLOCK owasp"


def error_block(
    reason: str,
    gates_passed: list[Stage] | None = None,
    latency_ms: int = 0,
    cost_gbp: float = 0.0,
    cost_estimated: bool = False,
) -> GuardEvaluation:
    """Fail-closed verdict for guard errors."""
    return GuardEvaluation(
        decision=Decision.BLOCK,
        risk_score=100,
        owasp_tag=OwaspTag.NA,
        reason=reason,
        stage=Stage.OWASP_LLM,
        latency_ms=latency_ms,
        gates_passed=gates_passed or [],
        cost_gbp=cost_gbp,
        cost_estimated=cost_estimated,
    )
