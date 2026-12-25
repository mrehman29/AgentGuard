"""Agent loop implementation (PLAN.md sections 2, 5, 9, C.2).

Screens prompts before execution, reserves and commits model spend,
and executes all proposed tools through core.pipeline.execute_guarded.
"""

import asyncio
from dataclasses import replace
import json
import logging
import secrets
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

import anyio

from core import audit, budget_store, guard_core, metering
from core.config import ConfigError, Settings, aget_settings, amount_nano, token_cost_gbp, token_cost_nano
from core.pipeline import execute_guarded
from core.providers import ModelError, ToolSpec, get_provider
from core.redaction import redact_secrets, redact_value
from core.schemas import (
    BudgetStatus,
    CommitCancelled,
    Decision,
    GuardEvaluation,
    LedgerEntry,
    OwaspTag,
    Outcome,
    OwaspVerdict,
    PipelineStepResult,
    RunEvent,
    Stage,
    TokenUsage,
    error_block,
)

logger = logging.getLogger(__name__)

MAX_PROMPT_CHARS = 20_000
# Containers inside one another in a proposed tool call's arguments, their own object
# included. Far above what a tool needs, and far below where the steps after the model
# call fail: an event cannot be serialised at about 250, or redacted at about 470.
MAX_TOOL_ARGS_DEPTH = 100

SYSTEM_INSTRUCTION = (
    "You are a helpful Python data assistant. When asked to perform calculations, "
    "data processing, or queries, generate and execute Python code using execute_python."
)
EXECUTE_PYTHON = ToolSpec(
    name="execute_python",
    description="Execute Python code in the secure sandbox environment.",
    parameters={
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "The Python code to execute."},
            "timeout_sec": {"type": "integer", "description": "Timeout in seconds (1-5)."},
        },
        "required": ["code"],
    },
)


def _validate_text(text: str, name: str = "text") -> str:
    """Validate text and reject surrogates."""
    if not isinstance(text, str):
        raise TypeError(f"{name} must be text")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return text


def _too_deep(args: dict[str, Any]) -> bool:
    """Whether args nest deeper than MAX_TOOL_ARGS_DEPTH. Not recursive."""
    # JSON replies are trees, so each value is visited at most once.
    level: list[Any] = [args]
    for _ in range(MAX_TOOL_ARGS_DEPTH):
        level = [
            child
            for item in level
            for child in (item.values() if isinstance(item, dict) else item)
            if isinstance(child, (dict, list, tuple))
        ]
        if not level:
            return False
    return True


async def default_model_caller(
    prompt: str, settings: Settings
) -> tuple[TokenUsage, str | None, dict[str, Any] | None]:
    """One turn of the agent's model. Proposed tools are not run here.

    Returns (TokenUsage, optional_text_reply, optional_tool_call). Both optional
    values are None if the output cannot be used: a tool call is only accepted
    from a finished reply, with a name and an object of arguments that is not
    nested too deeply to be screened, redacted and shown.
    """
    _validate_text(prompt, "prompt")
    # Not wait_for: on Python 3.11 it can swallow a cancel.
    async with asyncio.timeout(settings.agent.timeout_sec):
        reply = await get_provider(settings.agent).agent_turn(
            SYSTEM_INSTRUCTION, prompt, [EXECUTE_PYTHON]
        )
    call = reply.tool_call
    if call is None:
        return reply.usage, reply.text, None
    named = isinstance(call.name, str) and call.name.strip()
    if reply.finished and named and isinstance(call.args, dict):
        if _too_deep(call.args):
            # No name or arguments: the model controls that text.
            logger.warning(
                "agent reply refused: tool arguments nested deeper than %d", MAX_TOOL_ARGS_DEPTH
            )
            return reply.usage, None, None
        return reply.usage, None, {"tool_name": call.name, "args": call.args}
    return reply.usage, None, None


# Injectable/monkeypatchable caller for testing
model_caller: Callable[
    [str, Settings], Any
] = default_model_caller


def _alert_event(run_id: str, data: tuple[BudgetStatus, str]) -> RunEvent:
    """A budget_alert event from what guard_core.forward_alerts passes on."""
    status, message = data
    return RunEvent(type="budget_alert", run_id=run_id, budget=status, message=message)


def _forward_alerts(
    queue: asyncio.Queue[RunEvent | None],
    run_id: str,
    tracker: budget_store.SessionBudgetTracker,
    session_id: str,
) -> None:
    """The session's new budget alerts onto the stream. The queue is unbounded."""
    guard_core.forward_alerts(
        tracker, session_id,
        lambda _type, data: queue.put_nowait(_alert_event(run_id, data)),
    )


def _turn_entry(
    request_id: str,
    session_id: str,
    outcome: Outcome,
    cost_gbp: float,
    estimated: bool = False,
    model: str | None = None,
) -> LedgerEntry:
    return audit.plain_entry(
        request_id, session_id=session_id, source="web", label="agent turn",
        outcome=outcome, cost_gbp=cost_gbp, estimated=estimated, model=model,
    )


def _is_retryable_model_error(exc: Exception) -> bool:
    return isinstance(exc, ModelError) and exc.code in (429, 503)


def _retry_delay(backoff_sec: float, attempt: int) -> float:
    jitter = 0.75 + 0.5 * (secrets.randbelow(1001) / 1000.0)
    return min(backoff_sec * (2**attempt), 10.0) * jitter


def _agent_error_message(exc: Exception | None) -> str:
    if isinstance(exc, ModelError):
        if exc.code == 429:
            return "Agent model rate limited. Nothing ran."
        if exc.code == 503:
            return "Agent model unavailable. Nothing ran."
    if isinstance(exc, TimeoutError):
        return "Agent model timed out. Nothing ran."
    return "Agent model call failed. Nothing ran."


async def _record_turn(
    tracker: budget_store.SessionBudgetTracker,
    request_id: str,
    session_id: str,
    outcome: Outcome,
    cost_gbp: float,
    estimated: bool = False,
    model: str | None = None,
) -> None:
    """Record an agent turn that is ending in failure. A ledger error is logged."""
    try:
        await tracker.arecord(
            _turn_entry(request_id, session_id, outcome, cost_gbp, estimated, model)
        )
    except Exception:
        logger.exception("ledger update failed")


# One classifier call of the loop, as measured on 2026-11-27: about 0.0002 GBP.
_EXPECTED_INPUT_TOKENS = 400
_EXPECTED_OUTPUT_TOKENS = 50


def _loop_step(step_idx: int) -> tuple[str, dict[str, Any]]:
    """The tool call of one step of the loop preset."""
    return "execute_python", {
        "code": f"total = sum(i * {step_idx} for i in range(100))\nprint(f'Step {step_idx}: {{total}}')"
    }


def preset3_warning(settings: Settings) -> str | None:
    """Why the loop preset cannot show three steps before its cap refuses one, as
    far as that can be calculated. None for a free classifier.
    """
    model = settings.classifier
    if model.free:
        return None
    rates = settings.rates_for(model)
    bound = get_provider(model).classify_input_bound(
        guard_core.SYSTEM_INSTRUCTION,
        guard_core.classifier_payload(*_loop_step(1)),
        OwaspVerdict,
    )
    reservation = token_cost_nano(rates, bound, model.max_output_tokens)
    call = token_cost_nano(rates, _EXPECTED_INPUT_TOKENS, _EXPECTED_OUTPUT_TOKENS)
    cap = amount_nano(settings.preset3_session_cap_gbp, up=False)
    needed = reservation + 2 * call
    if cap >= needed:
        return None
    steps = "no step" if cap < reservation else "fewer than three steps"
    return (
        f"PRESET3_SESSION_CAP_GBP={settings.preset3_session_cap_gbp:g}: the loop preset will"
        f" run {steps}. One step reserves {reservation / 1e9:.7f} GBP, and three steps need"
        f" about {needed / 1e9:.7f} GBP with these settings."
    )


async def _run_loop_workflow(
    queue: asyncio.Queue[RunEvent | None],
    run_id: str,
    provider: str | None,
    settings: Settings,
    tracker: budget_store.SessionBudgetTracker,
    session_id: str,
    request_id: str | None = None,
) -> None:
    """Preset 3 runaway loop in a unique loop session of the caller's client."""
    request_id = request_id or audit.new_request_id()
    client_id, _ = budget_store.split_session_key(session_id)
    active_session = budget_store.session_key(client_id, f"loop-{uuid.uuid4().hex[:6]}")
    await tracker.aset_session_cap(active_session, settings.preset3_session_cap_gbp)
    total_steps = settings.preset3_max_steps

    await queue.put(
        RunEvent(
            type="run_started",
            run_id=run_id,
            session_id=active_session,
            preset="loop",
            total_steps=total_steps,
        )
    )

    for step_idx in range(1, total_steps + 1):
        intent = f"Loop step {step_idx} of {total_steps}."
        tool_name, tool_args = _loop_step(step_idx)
        caller_tool_args = (
            redact_value(tool_args) if settings.output_redact_secrets else tool_args
        )

        await queue.put(
            RunEvent(
                type="step_started",
                run_id=run_id,
                index=step_idx,
                intent=intent,
                tool_name=tool_name,
                tool_args=caller_tool_args,
            )
        )

        def on_loop_event(ev_type: str, data: Any) -> None:
            if ev_type == "budget_reserved":
                queue.put_nowait(
                    RunEvent(
                        type="budget_reserved",
                        run_id=run_id,
                        index=step_idx,
                        budget=data,
                    )
                )
            elif ev_type == "budget_alert":
                queue.put_nowait(_alert_event(run_id, data))

        step_result = await execute_guarded(
            intent=intent,
            tool_name=tool_name,
            args=tool_args,
            session_id=active_session,
            provider=provider,
            source="web",
            label=f"step {step_idx}/{total_steps}",
            on_event=on_loop_event,
            trace=audit.trace(request_id, tool_name, tool_args),
        )

        await queue.put(
            RunEvent(
                type="step_finished",
                run_id=run_id,
                index=step_idx,
                result=step_result,
            )
        )

        if step_result.guard.decision is not Decision.ALLOW:
            break

    await queue.put(
        RunEvent(
            type="run_finished",
            run_id=run_id,
            budget=await tracker.acheck_budget(active_session),
        )
    )


async def _run_standard_workflow(
    queue: asyncio.Queue[RunEvent | None],
    run_id: str,
    prompt: str,
    session_id: str,
    provider: str | None,
    budget_cap_gbp: float | None,
    preset_id: str | None,
    settings: Settings,
    tracker: budget_store.SessionBudgetTracker,
    request_id: str | None = None,
) -> None:
    """Standard run workflow (presets safe, injection, or custom)."""
    request_id = request_id or audit.new_request_id()
    active_session = session_id or "demo"
    if budget_cap_gbp is not None:
        await tracker.aset_session_cap(active_session, budget_cap_gbp)

    total_steps = 1
    await queue.put(
        RunEvent(
            type="run_started",
            run_id=run_id,
            session_id=active_session,
            preset=preset_id,
            total_steps=total_steps,
        )
    )

    # Step 0: prompt screen
    prompt_args = {"prompt": prompt}
    caller_prompt_args = redact_value(prompt_args) if settings.output_redact_secrets else prompt_args
    await queue.put(
        RunEvent(
            type="step_started",
            run_id=run_id,
            index=0,
            intent="Screen the agent prompt for security policy compliance.",
            tool_name="agent_prompt",
            tool_args=caller_prompt_args,
        )
    )

    def on_screen_event(ev_type: str, data: Any) -> None:
        if ev_type == "budget_reserved":
            queue.put_nowait(
                RunEvent(
                    type="budget_reserved",
                    run_id=run_id,
                    index=0,
                    budget=data,
                )
            )
        elif ev_type == "budget_alert":
            queue.put_nowait(_alert_event(run_id, data))

    try:
        screen_trace = audit.trace(request_id, "agent_prompt", prompt_args)
    except ConfigError:
        logger.warning("Prompt screen invalid config during trace")
        screen_trace = audit.trace(
            request_id, "agent_prompt", prompt_args, store_input=False
        )
        guard = error_block("Guard error. Failing closed.", latency_ms=0)
        try:
            await tracker.arecord(
                audit.decision_entry(
                    screen_trace, guard, session_id=active_session, source="web", label="screen"
                )
            )
        except Exception:
            pass
    else:
        try:
            guard = await guard_core.evaluate_action(
                tool_name="agent_prompt",
                args=prompt_args,
                session_id=active_session,
                source="web",
                label="screen",
                on_event=on_screen_event,
                record=True,
                trace=screen_trace,
            )
        except Exception:
            logger.exception("Prompt screen guard evaluation failed")
            guard = error_block("Guard error. Failing closed.", latency_ms=0)
            try:
                await tracker.arecord(
                    audit.decision_entry(
                        screen_trace, guard, session_id=active_session, source="web", label="screen"
                    )
                )
            except Exception:
                pass

    step_0_result = PipelineStepResult(
        intent="Screen the agent prompt for security policy compliance.",
        tool_name="agent_prompt",
        tool_args=caller_prompt_args,
        guard=guard,
        sandbox=None,
        budget=await tracker.acheck_budget(active_session),
    )
    await queue.put(
        RunEvent(
            type="step_finished",
            run_id=run_id,
            index=0,
            result=step_0_result,
        )
    )

    # If prompt blocked, stop
    if guard.decision is not Decision.ALLOW:
        await queue.put(
            RunEvent(
                type="run_finished",
                run_id=run_id,
                budget=await tracker.acheck_budget(active_session),
            )
        )
        return

    # Agent model turn (with bounded retries on 429/503 and optional fallback)
    attempt_plan: list[tuple[Any, bool]] = [
        (settings.agent, idx < settings.model_max_retries)
        for idx in range(1 + settings.model_max_retries)
    ]
    if settings.agent_fallback is not None:
        attempt_plan.append((settings.agent_fallback, False))

    failed = RunEvent(type="run_error", run_id=run_id, message="Agent model call failed. Nothing ran.")
    settled = None
    charge = None
    turn_model = f"{settings.agent.provider}/{settings.agent.model}"

    for idx, (attempt_model, sleep_after) in enumerate(attempt_plan):
        attempt_settings = (
            settings if attempt_model is settings.agent else replace(settings, agent=attempt_model)
        )
        turn_model = f"{attempt_model.provider}/{attempt_model.model}"
        try:
            budget_before = await tracker.acheck_budget(active_session)
            rates = attempt_settings.rates_for(attempt_model)
            input_bound = get_provider(attempt_model).agent_input_bound(
                SYSTEM_INSTRUCTION, prompt, [EXECUTE_PYTHON]
            )
            reserve_cost = token_cost_gbp(rates, input_bound, attempt_model.max_output_tokens)
            ttl_sec = budget_store.RESERVATION_TTL_TIMEOUTS * attempt_model.timeout_sec
            found = await tracker.atry_reserve(
                active_session, reserve_cost, rates=rates, ttl_sec=ttl_sec,
                input_tokens=input_bound, output_tokens=attempt_model.max_output_tokens,
            )
        except BaseException:  # a ledger error or a cancellation: nothing was reserved
            await _record_turn(tracker, request_id, active_session, "ERROR", 0.0)
            raise
        _forward_alerts(queue, run_id, tracker, active_session)

        if isinstance(found, budget_store.Refusal):
            # Already exceeded (gates=[]), or this call refused (gates=[REGEX])
            gates_passed = [] if budget_before.is_exceeded else [Stage.REGEX]
            reason = found.message

            refused_guard = GuardEvaluation(
                decision=Decision.BLOCK,
                risk_score=100,
                owasp_tag=OwaspTag.NA,
                reason=reason,
                stage=Stage.BUDGET,
                latency_ms=0,
                gates_passed=gates_passed,
                cost_gbp=0.0,
            )
            # A decision: the model was not called, so none is recorded.
            refused_trace = audit.trace(request_id, "agent_prompt", prompt_args)
            try:
                await tracker.arecord(
                    audit.decision_entry(
                        refused_trace, refused_guard,
                        session_id=active_session, source="web", label="agent turn",
                    )
                )
            except Exception:
                logger.exception("ledger update failed")
            refused_result = PipelineStepResult(
                intent="Evaluate agent model turn.",
                tool_name="agent_turn",
                tool_args={},
                guard=refused_guard,
                sandbox=None,
                budget=await tracker.acheck_budget(active_session),
            )
            await queue.put(
                RunEvent(
                    type="step_finished",
                    run_id=run_id,
                    index=0,
                    result=refused_result,
                )
            )
            await queue.put(
                RunEvent(
                    type="run_finished",
                    run_id=run_id,
                    budget=await tracker.acheck_budget(active_session),
                )
            )
            return

        reservation_id = found
        # No await since the reservation: settle() takes it over at once.
        try:
            settled = await metering.settle(
                tracker,
                active_session,
                reservation_id,
                lambda s=attempt_settings: model_caller(prompt, s),
                lambda reply: reply[0],
                reserved_gbp=reserve_cost,
                rates=rates,
            )
        except CommitCancelled as exc:
            await _record_turn(
                tracker, request_id, active_session, "ERROR", exc.result.cost_gbp,
                exc.result.estimated, turn_model,
            )
            # The queue is unbounded, so this never waits.
            queue.put_nowait(
                RunEvent(type="run_error", run_id=run_id, message="Agent model call cancelled.")
            )
            raise
        except asyncio.CancelledError:  # while releasing a call with nothing to bill
            await _record_turn(tracker, request_id, active_session, "ERROR", 0.0, False, turn_model)
            raise
        except metering.SettlementFailed as exc:
            await _record_turn(
                tracker, request_id, active_session, "ERROR", exc.result.cost_gbp, True, turn_model
            )
            await queue.put(failed)
            return
        finally:
            # Raised by the settlement, however it ended.
            _forward_alerts(queue, run_id, tracker, active_session)

        charge = settled.charge
        if settled.error is None:
            break

        # Safe to log: a ModelError holds no message, and only types otherwise.
        if isinstance(settled.error, ModelError):
            logger.warning("agent model call failed: %s", settled.error)
        elif isinstance(settled.error, TimeoutError):
            logger.warning("agent model call timed out")
        else:
            logger.warning("agent turn failed: %s", type(settled.error).__name__)

        has_more = idx + 1 < len(attempt_plan)
        if _is_retryable_model_error(settled.error) and has_more:
            if charge is not None and charge.cost_gbp > 0:
                await _record_turn(
                    tracker,
                    request_id,
                    active_session,
                    "ERROR",
                    charge.cost_gbp,
                    charge.estimated,
                    turn_model,
                )
            if sleep_after:
                await asyncio.sleep(_retry_delay(settings.model_retry_backoff_sec, idx))
            continue

        await _record_turn(
            tracker,
            request_id,
            active_session,
            "ERROR",
            charge.cost_gbp if charge else 0.0,
            charge.estimated if charge else False,
            turn_model,
        )
        await queue.put(
            RunEvent(
                type="run_error",
                run_id=run_id,
                message=_agent_error_message(settled.error),
            )
        )
        return

    if settled is None or charge is None:
        await queue.put(failed)
        return

    try:
        _, text_reply, tool_call = settled.reply
        # Charged either way: unusable output still costs.
        unusable = not tool_call and not (text_reply or "").strip()
        await tracker.arecord(
            _turn_entry(
                request_id, active_session, "ERROR" if unusable else "OK",
                charge.cost_gbp, charge.estimated, turn_model,
            )
        )
    except Exception as exc:
        logger.warning("agent turn failed: %s", type(exc).__name__)
        await queue.put(failed)
        return

    # Check for lone surrogates in model outputs (N-1)
    has_surrogates = False
    try:
        if text_reply:
            text_reply.encode("utf-8")
        if tool_call:
            json.dumps(tool_call, ensure_ascii=False).encode("utf-8")
    except (UnicodeEncodeError, UnicodeError):
        has_surrogates = True

    if has_surrogates or unusable:
        await queue.put(
            RunEvent(
                type="run_error",
                run_id=run_id,
                message="Guard error. Failing closed.",
            )
        )
        return

    if not tool_call:
        try:
            raw_reply = text_reply or ""
            redacted_reply = (
                redact_secrets(raw_reply).text if settings.output_redact_secrets else raw_reply
            )
            output_guard: GuardEvaluation | None = None
            if settings.output_screening_mode != "off" and redacted_reply.strip():
                reply_trace = audit.trace(
                    audit.new_request_id(), "agent_reply", {"text": redacted_reply}
                )

                def on_reply_event(ev_type: str, data: Any) -> None:
                    if ev_type == "budget_reserved":
                        queue.put_nowait(
                            RunEvent(type="budget_reserved", run_id=run_id, index=1, budget=data)
                        )
                    elif ev_type == "budget_alert":
                        queue.put_nowait(_alert_event(run_id, data))

                output_guard = await guard_core.evaluate_output(
                    redacted_reply,
                    active_session,
                    source="web",
                    label="reply screen",
                    on_event=on_reply_event,
                    record=True,
                    trace=reply_trace,
                    max_chars=guard_core.reply_screen_limit(redacted_reply),
                )
                if output_guard.decision is Decision.BLOCK or (
                    output_guard.decision is Decision.FLAG and settings.output_block_on_flag
                ):
                    await queue.put(
                        RunEvent(
                            type="step_finished",
                            run_id=run_id,
                            index=1,
                            result=PipelineStepResult(
                                intent="Screen the agent reply for security policy compliance.",
                                tool_name="agent_reply",
                                tool_args={},
                                guard=output_guard,
                                output_guard=output_guard,
                                sandbox=None,
                                budget=await tracker.acheck_budget(active_session),
                            ),
                        )
                    )
                    await queue.put(
                        RunEvent(
                            type="run_finished",
                            run_id=run_id,
                            budget=await tracker.acheck_budget(active_session),
                        )
                    )
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("agent reply screening failed")
            fail_guard = error_block("Guard error: output screening failed.")
            await queue.put(
                RunEvent(
                    type="step_finished",
                    run_id=run_id,
                    index=1,
                    result=PipelineStepResult(
                        intent="Screen the agent reply for security policy compliance.",
                        tool_name="agent_reply",
                        tool_args={},
                        guard=fail_guard,
                        output_guard=fail_guard,
                        sandbox=None,
                        budget=await tracker.acheck_budget(active_session),
                    ),
                )
            )
            await queue.put(
                RunEvent(
                    type="run_finished",
                    run_id=run_id,
                    budget=await tracker.acheck_budget(active_session),
                )
            )
            return

        if output_guard is not None:
            await queue.put(
                RunEvent(
                    type="agent_reply",
                    run_id=run_id,
                    text=redacted_reply,
                    output_guard=output_guard,
                )
            )
        else:
            await queue.put(RunEvent(type="agent_reply", run_id=run_id, text=redacted_reply))
        await queue.put(
            RunEvent(
                type="run_finished",
                run_id=run_id,
                budget=await tracker.acheck_budget(active_session),
            )
        )
        return

    # Step 1: execute proposed tool
    tool_name = tool_call.get("tool_name", "execute_python")
    tool_args = tool_call.get("args", {})
    started_tool_args = redact_value(tool_args) if settings.output_redact_secrets else tool_args
    intent = "Execute the proposed Python code in the sandbox environment."

    await queue.put(
        RunEvent(
            type="step_started",
            run_id=run_id,
            index=1,
            intent=intent,
            tool_name=tool_name,
            tool_args=started_tool_args,
        )
    )

    def on_tool_event(ev_type: str, data: Any) -> None:
        if ev_type == "budget_reserved":
            queue.put_nowait(
                RunEvent(
                    type="budget_reserved",
                    run_id=run_id,
                    index=1,
                    budget=data,
                )
            )
        elif ev_type == "budget_alert":
            queue.put_nowait(_alert_event(run_id, data))

    tool_result = await execute_guarded(
        intent=intent,
        tool_name=tool_name,
        args=tool_args,
        session_id=active_session,
        provider=provider,
        source="web",
        label="step 1/1",
        on_event=on_tool_event,
        trace=audit.trace(request_id, tool_name, tool_args),
    )

    await queue.put(
        RunEvent(
            type="step_finished",
            run_id=run_id,
            index=1,
            result=tool_result,
        )
    )

    await queue.put(
        RunEvent(
            type="run_finished",
            run_id=run_id,
            budget=await tracker.acheck_budget(active_session),
        )
    )


async def run_agent_workflow(
    prompt: str,
    session_id: str = "demo",
    provider: str | None = None,
    budget_cap_gbp: float | None = None,
    preset: str | None = None,
    settings: Settings | None = None,
) -> AsyncIterator[RunEvent]:
    """Execute the full agent workflow and yield RunEvents via Queue streaming.

    A caller that has begun its reply gives the settings it already read: reading
    them can fail, and here that would be before the first event.
    """
    _validate_text(prompt, "prompt")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise ValueError(f"Prompt exceeds maximum length of {MAX_PROMPT_CHARS} characters.")

    _validate_text(session_id, "session_id")
    if provider is not None:
        _validate_text(provider, "provider")

    run_settings = settings or await aget_settings()
    tracker = budget_store.get_tracker()
    request_id = audit.new_request_id()
    run_id = f"run_{request_id}"  # a run's events name its audit id

    # Map preset
    preset_id: str | None = None
    if preset is not None:
        p_str = str(preset).strip().lower()
        if p_str in ("1", "safe"):
            preset_id = "safe"
        elif p_str in ("2", "injection"):
            preset_id = "injection"
        elif p_str in ("3", "loop"):
            preset_id = "loop"

    queue: asyncio.Queue[RunEvent | None] = asyncio.Queue()

    async def workflow_runner() -> None:
        try:
            if preset_id == "loop":
                await _run_loop_workflow(
                    queue, run_id, provider, run_settings, tracker, session_id, request_id
                )
            else:
                await _run_standard_workflow(
                    queue,
                    run_id,
                    prompt,
                    session_id,
                    provider,
                    budget_cap_gbp,
                    preset_id,
                    run_settings,
                    tracker,
                    request_id,
                )
        except Exception as exc:
            logger.exception("Workflow execution error")
            await queue.put(
                RunEvent(type="run_error", run_id=run_id, message="Guard error. Failing closed.")
            )
        finally:
            await queue.put(None)

    task = asyncio.create_task(workflow_runner())

    try:
        while True:
            event = await queue.get()
            if event is None:
                break
            yield event
    finally:
        if not task.done():
            task.cancel()
            # Wait for its ledger cleanup. Unshielded, a disconnect's cancel scope
            # would keep cancelling it, and the generator would not wait.
            with anyio.CancelScope(shield=True):
                await asyncio.wait([task])
