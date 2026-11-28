"""What a model call may cost before it is made, and what is recorded for it,
however it ends.

Once the provider has been entered, the reservation is never released unless the
provider proves that nothing is billable.
"""

import asyncio
import logging
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from core import budget_store
from core.config import NANO_PER_GBP, amount_nano, token_cost_nano
from core.providers.base import ModelError
from core.schemas import BudgetStatus, CommitCancelled, CommitResult, ModelRates, TokenUsage

logger = logging.getLogger(__name__)

T = TypeVar("T")


def text_bound(text: str) -> int:
    """At most how many input tokens a model counts for text.

    It rests on one premise: a token covers at least one byte of the text the
    tokenizer sees. A normalising tokenizer may first expand a character to many.
    """
    return max(len(text.encode()), len(unicodedata.normalize("NFKD", text).encode()))


@dataclass(frozen=True)
class Settled(Generic[T]):
    reply: T | None
    error: Exception | None  # what the call raised
    charge: CommitResult | None  # None: released


class SettlementFailed(Exception):
    """The cost could not be recorded as it should have been. The reservation
    still counts. result holds the amount the caller must record and block on.
    """

    def __init__(self, result: CommitResult) -> None:
        super().__init__("the cost of a model call could not be recorded")
        self.result = result


def _failed_result(
    session_id: str, reserved_gbp: float, rates: ModelRates, usage: TokenUsage | None
) -> CommitResult:
    """The larger of the reservation and the cost, and a budget that allows nothing."""
    reserved = amount_nano(reserved_gbp, up=True)
    reported = charged = 0
    if usage is not None:
        output = usage.candidates_tokens + usage.thoughts_tokens
        reported = token_cost_nano(rates, usage.prompt_tokens, output)
        charged = token_cost_nano(
            rates, usage.prompt_tokens, output + usage.unconfirmed_output_tokens
        )
    budget = BudgetStatus(
        session_id=session_id, prompt_tokens=0, candidates_tokens=0, thoughts_tokens=0,
        total_tokens=0, spent_gbp=0.0, reserved_gbp=0.0, cap_gbp=0.0, remaining_gbp=0.0,
        global_spent_gbp=0.0, global_cap_gbp=0.0, is_exceeded=True,
    )
    return CommitResult(
        cost_gbp=max(reserved, charged) / NANO_PER_GBP,
        budget=budget,
        estimated=True,
        overshoot_gbp=max(0, reported - reserved) / NANO_PER_GBP,
    )


async def settle(
    tracker: "budget_store.SessionBudgetTracker",
    session_id: str,
    reservation_id: str,
    call: Callable[[], Awaitable[T]],
    usage_of: Callable[[T], TokenUsage],
    *,
    reserved_gbp: float,
    rates: ModelRates,
) -> Settled[T]:
    """Make one reserved model call and settle its reservation.

    call enters the provider, and holds its own time limit. A reply with usage is
    charged its cost. A ModelError that is not billable releases the reservation.
    Anything else is charged the reservation, as an estimate.

    A cancelled call raises CommitCancelled with what was recorded and the first
    cancellation's arguments (an anyio cancel scope recognises its own by them).
    Raises SettlementFailed if the cost could not be recorded. reserved_gbp and
    rates describe the reservation if the ledger can no longer be read.
    """

    def failed(usage: TokenUsage | None = None) -> CommitResult:
        return _failed_result(session_id, reserved_gbp, rates, usage)

    try:
        reply = await call()
        usage = usage_of(reply)
    except asyncio.CancelledError as cancelled:
        await _charge_reservation(tracker, reservation_id, failed, cancelled)
        raise AssertionError("unreachable")  # a cancellation is always raised
    except Exception as error:
        if isinstance(error, ModelError) and not error.billable:
            logger.info("nothing to bill for a failed model call: %s", error)
            try:
                await tracker.arelease(reservation_id)
            except Exception:
                logger.exception(
                    "could not release a reservation; it will count as estimated spend"
                )
            return Settled(None, error, None)
        return Settled(
            None, error, await _charge_reservation(tracker, reservation_id, failed, None)
        )
    return Settled(reply, None, await _charge_usage(tracker, reservation_id, usage, failed))


async def _charge_reservation(
    tracker: "budget_store.SessionBudgetTracker",
    reservation_id: str,
    failed: Callable[[], CommitResult],
    cancelled: asyncio.CancelledError | None,
) -> CommitResult:
    """Charge a call of unknown outcome. cancelled: what ended the call, if anything."""
    try:
        result = await tracker.acharge_estimated(reservation_id)
    except CommitCancelled as during:
        raise CommitCancelled(during.result, *(cancelled or during).args) from during
    except asyncio.CancelledError as during:  # cancelled, and the write failed
        logger.error("an estimated charge was not written; the reservation still counts")
        raise CommitCancelled(failed(), *(cancelled or during).args) from during
    except Exception as error:
        logger.error(
            "an estimated charge was not written (%s); the reservation still counts",
            type(error).__name__,
        )
        if cancelled is not None:
            raise CommitCancelled(failed(), *cancelled.args) from error
        raise SettlementFailed(failed()) from error
    if cancelled is not None:
        raise CommitCancelled(result, *cancelled.args) from cancelled
    return result


async def _charge_usage(
    tracker: "budget_store.SessionBudgetTracker",
    reservation_id: str,
    usage: TokenUsage,
    failed: Callable[[TokenUsage], CommitResult],
) -> CommitResult:
    try:
        return await tracker.acommit(reservation_id, usage)
    except CommitCancelled:
        raise
    except asyncio.CancelledError as during:  # cancelled, and the commit failed
        cancelled, error = during, during.__cause__ or during
    except Exception as exc:
        cancelled, error = None, exc
    result = failed(usage)
    logger.error(
        "a commit failed (%s): %.9f GBP must be counted, %.9f GBP above its reservation",
        type(error).__name__, result.cost_gbp, result.overshoot_gbp,
    )
    try:
        # A second, smaller write: keep the known cost in the reservation.
        await tracker.arecord_unsettled(reservation_id, usage)
    except asyncio.CancelledError as during:
        cancelled = cancelled or during
        if during.__cause__ is not None:
            _lost()
    except Exception:
        _lost()
    if cancelled is not None:
        raise CommitCancelled(result, *cancelled.args) from error
    raise SettlementFailed(result) from error


def _lost() -> None:
    logger.error(
        "the fallback write failed too: the reservation counts at its original amount,"
        " and any excess over it, or block, is lost"
    )
