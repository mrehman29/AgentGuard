"""The audit trail of guard decisions (#42).

A decision is any ALLOW, FLAG or BLOCK outcome. `decision_entry` is the only way a
guard decision becomes a ledger entry, so none can be written without its request id,
the hash of what was screened, and the verdict's stage, risk, tag and reason.

What is hashed, always SHA-256 of UTF-8 with "surrogatepass" (lone surrogates cannot
be encoded otherwise), in lower-case hex:

* A screened request: exactly the text the classifier is sent,
  `classifier_payload(tool_name, args)`. Regex and budget blocks hash the same form
  although no model saw it.
* A request refused before screening (bad JSON, bad session id, too long): the raw
  received text in this envelope, `json.dumps({"tool_name": <name or null>, "raw":
  <the received text>}, ensure_ascii=False)`. `raw` is `args_json` for a check, `code`
  for an execution and `session_id` for a budget status.
* Anything with no text form (wrong type, nesting too deep): no hash.

The hash is not keyed: a short or guessable input can be confirmed by anyone who can
read the hash. The request id is made by the server; a caller's value is never read.
"""

import hashlib
import json
import logging
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from core.config import ConfigError, Settings, get_settings_without_secrets
from core.redaction import (
    PEM_PRIVATE_KEY,
    PEM_PRIVATE_KEY_BEGIN,
    redact_secrets,
    redact_value,
)
from core.schemas import (
    AuditDetail,
    GuardEvaluation,
    LedgerEntry,
    Outcome,
    Source,
    ledger_outcome,
)

logger = logging.getLogger(__name__)

MAX_REASON_CHARS = 500
MAX_INPUT_CHARS = 131_072
# The most text of a stored input that redaction reads, across all its strings. An
# input over it (a rejected oversized argument) is cut first, so it cannot drive
# unbounded redaction work. At least MAX_INPUT_CHARS: the stored copy is cut there anyway.
REDACT_BOUND_CHARS = 2 * MAX_INPUT_CHARS


@dataclass
class DecisionTrace:
    request_id: str
    input_sha256: str | None
    input_text: str | None = field(repr=False)
    input_truncated: bool
    model: str | None = None  # set when the classifier is entered


def new_request_id() -> str:
    return uuid.uuid4().hex


def classifier_payload(tool_name: str, args: dict) -> str:
    """The user message the classifier is sent."""
    return json.dumps({"tool_name": tool_name, "args": args}, ensure_ascii=False)


def store_input_enabled() -> bool:
    """AUDIT_STORE_INPUT. Lets ConfigError propagate."""
    return get_settings_without_secrets().audit_store_input


def _redact_audit_enabled() -> bool:
    """OUTPUT_REDACT_SECRETS for audit records; fails closed to True on ConfigError."""
    try:
        return get_settings_without_secrets().output_redact_secrets
    except ConfigError:
        return True


def _bounded(value: Any, budget: list[int], cut: list[bool]) -> Any:
    """A copy of the value whose strings, keys included, total at most budget[0]
    characters, in serialization order. A string over the limit keeps only what
    precedes the last whitespace before it, and none of a private key the redactor
    would not recognise whole (by its own grammar: an END line of another kind, such
    as END PUBLIC KEY, does not end it). The unfinished token at the cut is dropped,
    not kept as a fragment, since redaction may not recognise a fragment, and
    redacting the text before it can shorten it and pull a fragment kept past
    MAX_INPUT_CHARS into the stored copy. No recognised secret value but a private
    key holds whitespace, so each one kept is whole, and redacted as it would be uncut.
    """
    if isinstance(value, str):
        if len(value) <= budget[0]:
            budget[0] -= len(value)
            return value
        head = value[: budget[0]]
        kept = head[: max(head.rfind(char) for char in " \t\r\n") + 1]
        last = deque(PEM_PRIVATE_KEY_BEGIN.finditer(kept), maxlen=1)
        if last and PEM_PRIVATE_KEY.match(kept, last[0].start()) is None:
            kept = kept[: last[0].start()]
        budget[0] = 0
        cut[0] = True
        return kept
    if isinstance(value, dict):
        return {_bounded(k, budget, cut): _bounded(v, budget, cut) for k, v in value.items()}
    if isinstance(value, list):
        return [_bounded(item, budget, cut) for item in value]
    if isinstance(value, tuple):
        return tuple(_bounded(item, budget, cut) for item in value)
    return value


def _redacted_text(tool_name: Any, args: Any, raw: str | None) -> tuple[str, bool]:
    """The stored form of the input: its values bounded and redacted before they are
    serialized, as JSON escaping hides quotes and line breaks from the patterns.
    Returns the text and whether the bound cut it.
    """
    budget, cut = [REDACT_BOUND_CHARS], [False]
    name = redact_value(_bounded(tool_name, budget, cut))
    if raw is not None:
        text = json.dumps(
            {
                "tool_name": name if isinstance(name, str) else None,
                "raw": redact_value(_bounded(raw, budget, cut)),
            },
            ensure_ascii=False,
        )
    else:
        text = classifier_payload(name, redact_value(_bounded(args, budget, cut)))
    return text, cut[0]


def trace(
    request_id: str,
    tool_name: Any,
    args: Any,
    *,
    raw: str | None = None,
    store_input: bool | None = None,
) -> DecisionTrace:
    """Hash (and maybe keep) the input. Never raises."""
    try:
        if raw is not None:
            text = json.dumps(
                {"tool_name": tool_name if isinstance(tool_name, str) else None, "raw": raw},
                ensure_ascii=False,
            )
        elif not isinstance(tool_name, str) or not isinstance(args, dict):
            return DecisionTrace(request_id, None, None, False)
        else:
            text = classifier_payload(tool_name, args)
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    except (TypeError, ValueError, RecursionError) as exc:
        logger.warning("the screened input has no text form: %s", type(exc).__name__)
        return DecisionTrace(request_id, None, None, False)
    kept = None
    truncated = False
    if store_input_enabled() if store_input is None else store_input:
        stored: str | None = text
        bound_cut = False
        if _redact_audit_enabled():
            try:
                stored, bound_cut = _redacted_text(tool_name, args, raw)
            except Exception as exc:
                # Fail closed: keep the digest, store no text.
                logger.warning("the screened input could not be redacted: %s", type(exc).__name__)
                stored = None
        if stored is not None:
            truncated = bound_cut or len(stored) > MAX_INPUT_CHARS
            kept = stored[:MAX_INPUT_CHARS].encode("utf-8", "backslashreplace").decode("utf-8")
    return DecisionTrace(request_id, digest, kept, truncated)


def _detail(request_id: str, tr: DecisionTrace | None) -> dict[str, Any]:
    if tr is None:
        return {"request_id": request_id}
    return {
        "request_id": request_id,
        "model": tr.model,
        "input_sha256": tr.input_sha256,
        "input_text": tr.input_text,
        "input_truncated": tr.input_truncated,
    }


def decision_entry(
    tr: DecisionTrace, guard: GuardEvaluation, *, session_id: str, source: Source, label: str
) -> LedgerEntry:
    reason = redact_secrets(guard.reason).text if _redact_audit_enabled() else guard.reason
    return LedgerEntry(
        time=datetime.now(UTC),
        source=source,
        session_id=session_id,
        label=label,
        outcome=ledger_outcome(guard),
        cost_gbp=guard.cost_gbp,
        estimated=guard.cost_estimated,
        audit=AuditDetail(
            **_detail(tr.request_id, tr),
            stage=guard.stage,
            risk_score=guard.risk_score,
            owasp_tag=guard.owasp_tag,
            reason=reason[:MAX_REASON_CHARS],
        ),
    )


def plain_entry(
    request_id: str,
    *,
    session_id: str,
    source: Source,
    label: str,
    outcome: Outcome,
    cost_gbp: float = 0.0,
    estimated: bool = False,
    model: str | None = None,
    reason: str | None = None,
    now: float | None = None,
) -> LedgerEntry:
    """An entry that is not a guard decision (a reset, an agent turn): the request id,
    the model, if one was called, and a reason, if one is given (never a secret);
    the rest of the audit fields stay null.
    """
    clean_reason: str | None = None
    if reason:
        redacted_reason = redact_secrets(reason).text if _redact_audit_enabled() else reason
        clean_reason = redacted_reason[:MAX_REASON_CHARS]
    return LedgerEntry(
        time=datetime.now(UTC) if now is None else datetime.fromtimestamp(now, UTC),
        source=source,
        session_id=session_id,
        label=label,
        outcome=outcome,
        cost_gbp=cost_gbp,
        estimated=estimated,
        audit=AuditDetail(
            request_id=request_id, model=model,
            reason=clean_reason,
        ),
    )


def warn_if_unbounded_input(settings: Settings) -> None:
    if settings.audit_store_input and settings.ledger_retention_days <= 0:
        logger.warning(
            "AUDIT_STORE_INPUT=1 with LEDGER_RETENTION_DAYS=0: screened input will be kept for ever"
        )
