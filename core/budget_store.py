"""Budget ledger (Track A): SQLite, shared by every process on the same database.

Spend is reserved before a model call, then committed with the actual usage,
charged as an estimate if the outcome is unknown, or released if nothing can be
billed. Signatures, including get_tracker(), are frozen.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import partial
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Iterator, TypeVar
import uuid
import weakref

import anyio

from core.config import (
    MAX_AMOUNT_NANO,
    NANO_PER_GBP,
    amount_nano,
    get_settings_without_secrets,
    token_cost_nano,
)
from core.schemas import (
    BudgetStatus,
    CommitCancelled,
    CommitResult,
    LedgerEntry,
    ModelRates,
    TokenUsage,
)
from core.storage import (
    AUDIT_PAGE_LIMIT,
    AuditPage,
    AuditQuery,
    EstimatedTotals,
    ModelBlock,
    RetentionStats,
    WriteOff,
    apply_retention,
    audit_page as storage_audit_page,
    backup_database,
    estimated_report,
    model_blocks,
    open_current_ledger,
    prepare_database,
    unblock,
    write_off_estimated,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")

BUSY_TIMEOUT_MS = 5000
# Far above any real count, and small enough to be stored and added up.
MAX_STORED_TOKENS = 10**15
# A reservation left by a process that died is counted as estimated spend after this
# many of the longer model timeouts. It can still be committed if its call finishes late.
RESERVATION_TTL_TIMEOUTS = 12


# How the reason of every model-block refusal starts. The console matches it.
BLOCK_PREFIX = "Budget: model blocked after a charge above its reservation"


@dataclass(frozen=True)
class Refusal:
    """Why nothing was reserved."""

    kind: str  # block | session | client | global
    message: str


def _pounds(nano: int) -> str:
    """At least two decimals, and as many as the amount needs."""
    whole, _, fraction = f"{nano / NANO_PER_GBP:.9f}".partition(".")
    return f"£{whole}.{fraction.rstrip('0').ljust(2, '0')}"


def _excess(
    reserved: int,
    charged: int,
    input_bound: int | None,
    input_tokens: int,
    output_bound: int | None,
    output_tokens: int,
) -> str:
    """Which bounds a call exceeded, and by how much."""
    found = [
        f"{side} over the reserved {bound} tokens by {tokens - bound}"
        for side, bound, tokens in (
            ("input", input_bound, input_tokens),
            ("output", output_bound, output_tokens),
        )
        if bound is not None and tokens > bound
    ]
    if charged > reserved:
        found.append(f"cost over by {_pounds(charged - reserved)}")
    return "; ".join(found)


def _block_refusal(db: sqlite3.Connection, rates: ModelRates) -> Refusal | None:
    """Of the model's open blocks, the latest is described."""
    row = db.execute(
        "SELECT reserved_nano, charged_nano, input_bound_tokens, input_tokens,"
        " output_bound_tokens, output_tokens FROM model_blocks"
        " WHERE provider = ? AND model = ? AND cleared_at IS NULL ORDER BY id DESC LIMIT 1",
        (rates.provider, rates.model),
    ).fetchone()
    if row is None:
        return None
    return Refusal(
        "block", f"{BLOCK_PREFIX} ({_excess(*row)}). An operator must unblock it."
    )


def _cap_refusal(position: "_Position", estimate: int | None) -> Refusal | None:
    """The first cap already reached, or else the first that estimate would pass."""
    reached = [limit for limit in position.limits() if limit[1].spent >= limit[2]]
    passed = [
        limit for limit in position.limits()
        if estimate is not None and limit[1].spent + limit[1].reserved + estimate > limit[2]
    ]
    if not reached and not passed:
        return None
    kind, totals, cap = (reached or passed)[0]
    if reached:
        message = f"Budget cap: the {kind} cap is reached."
    else:
        message = f"Budget cap: this call could exceed the {kind} cap, so it was not made."
    if totals.estimated:
        verb = " reached" if reached else ""
        message += (
            f" {kind.capitalize()} cap{verb}: {_pounds(totals.estimated)} of {_pounds(cap)}"
            " is estimated spend."
        )
    return Refusal(kind, message)


# The refusals that hold nothing but the caller's own figures.
_OWN_REFUSAL = re.compile(
    r"Budget cap: (?:the call's largest cost is above any cap, so it was not made\."
    r"|(?:the (?:session|client) cap is reached\."
    r"|this call could exceed the (?:session|client) cap, so it was not made\.)"
    r"(?: (?:Session|Client) cap(?: reached)?: £[0-9.]+ of £[0-9.]+ is estimated spend\.)?)"
)


def client_refusal(message: str) -> str:
    """A budget refusal as a client may read it. Any message not known to hold only
    the client's own figures is withheld: the global cap and what a block reports
    come from other callers' spend.
    """
    if message.startswith(BLOCK_PREFIX):
        return f"{BLOCK_PREFIX}. An operator must unblock it."
    if _OWN_REFUSAL.fullmatch(message):
        return message
    return "Budget cap: the call was not made."


def _block_if_over(
    db: sqlite3.Connection, held: "_Reservation", usage: TokenUsage, reported: int
) -> None:
    """Block the model if what the service reported costs more than was reserved.

    A bound on tokens exceeded within the reservation is only logged. Reservations
    made before schema 3 name no model, so they cannot block.
    """
    if held.rates is None or not held.rates.provider:
        return
    output = usage.candidates_tokens + usage.thoughts_tokens
    excess = _excess(
        held.amount, reported, held.input_bound, usage.prompt_tokens, held.output_bound, output
    )
    if reported <= held.amount:
        if excess:
            logger.warning(
                "model %s/%s exceeded a token bound within its reservation: %s",
                held.rates.provider, held.rates.model, excess,
            )
        return
    db.execute(
        "INSERT INTO model_blocks (provider, model, reservation_id, reserved_nano,"
        " charged_nano, input_bound_tokens, input_tokens, output_bound_tokens,"
        " output_tokens, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (held.rates.provider, held.rates.model, held.id, held.amount, reported,
         held.input_bound, min(usage.prompt_tokens, MAX_STORED_TOKENS), held.output_bound,
         min(output, MAX_STORED_TOKENS), time.time()),
    )
    logger.error(
        "model %s/%s blocked after a charge above its reservation: %s",
        held.rates.provider, held.rates.model, excess,
    )


def only_dots(name: str) -> bool:
    """"." and "..", which URL normalisation removes from a path, and longer runs."""
    return not name.strip(".")


def session_key(client_id: str | None, session_id: str) -> str:
    """Compose a session key. Bare key when client_id is None."""
    if client_id is None:
        return session_id
    return f"{client_id}:{session_id}"


def split_session_key(key: str) -> tuple[str | None, str]:
    """Split session key into (client_id, session_id). Returns (None, key) for bare keys."""
    if ":" in key:
        client, sess = key.split(":", 1)
        return client, sess
    return None, key


def to_nano(val: float) -> int:
    """The nano-pounds of a GBP float that was made from nano-pounds."""
    return round(val * NANO_PER_GBP)


def _check_amount(value: float) -> None:
    if not math.isfinite(value) or value < 0:
        raise ValueError("amount must be a finite number, zero or more")


@dataclass(frozen=True)
class _Reservation:
    """One reservation row."""

    id: str
    session_id: str
    client_id: str | None
    amount: int
    rates: ModelRates | None  # None: made before schema v2
    cleared: int
    written_off_at: float | None
    measured: int | None
    input_bound: int | None
    output_bound: int | None


def _find(db: sqlite3.Connection, reservation_id: str) -> _Reservation | None:
    row = db.execute(
        "SELECT session_id, client_id, amount_nano, input_cost_per_1m_usd,"
        " output_cost_per_1m_usd, usd_to_gbp, provider, model, cleared, written_off_at,"
        " measured_nano, input_bound_tokens, output_bound_tokens"
        " FROM reservations WHERE id = ?",
        (reservation_id,),
    ).fetchone()
    if row is None:
        return None
    session_id, client_id, amount, in_usd, out_usd, usd_gbp, provider, model, *rest = row
    rates = None
    if (in_usd, out_usd, usd_gbp) != (None, None, None):
        rates = ModelRates(
            provider=provider or "",
            model=model or "",
            input_cost_per_1m_usd=in_usd,
            output_cost_per_1m_usd=out_usd,
            usd_to_gbp=usd_gbp,
            # Not stored: reserve only takes zero rates from a free model.
            free=in_usd == 0 and out_usd == 0,
        )
    return _Reservation(reservation_id, session_id, client_id, amount, rates, *rest)


def _insert_usage(
    db: sqlite3.Connection,
    held: _Reservation,
    cost: int,
    *,
    estimated: bool = False,
    usage: TokenUsage | None = None,
    written_off_at: float | None = None,
) -> None:
    """One usage row for a settled reservation. It stays cleared if that was, and
    an estimate stays written off. Estimated rows hold no tokens.
    """
    counts = (0, 0, 0)
    if usage is not None:
        counts = tuple(
            min(count, MAX_STORED_TOKENS)
            for count in (usage.prompt_tokens, usage.candidates_tokens, usage.thoughts_tokens)
        )
    if estimated and written_off_at is None:
        written_off_at = held.written_off_at
    db.execute(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, cleared, created_at, estimated, written_off_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (held.session_id, held.client_id, *counts, cost, held.cleared, time.time(),
         int(estimated), written_off_at),
    )


def _keep_written_off(db: sqlite3.Connection, held: _Reservation) -> None:
    """The record of a written-off amount outlives its reservation."""
    amount = held.amount - (held.measured or 0)
    if held.written_off_at is not None and amount > 0:
        _insert_usage(db, held, amount, estimated=True)


@dataclass(frozen=True)
class _Totals:
    """What counts against one cap, in nano-pounds."""

    spent: int  # measured and estimated, including expired reservations
    estimated: int  # the estimated part of spent
    reserved: int  # live reservations
    tokens: tuple[int, int, int]


def _totals(db: sqlite3.Connection, now: float, column: str | None, value: str = "") -> _Totals:
    """The totals of a session or a client; without a column, of the whole ledger.

    Cleared spend counts only in the whole ledger. A reservation is live or, once
    expired, spend: never neither, as now is the same throughout.
    """
    where, uncleared, args = "", "", ()
    prompt = candidates = thoughts = 0  # not totalled for the whole ledger
    if column is None:
        # Both from their indexes: this reads every row, in every call.
        (spent,) = db.execute(
            "SELECT COALESCE(SUM(cost_nano), 0) FROM usage INDEXED BY usage_counted"
            " WHERE written_off_at IS NULL"
        ).fetchone()
        (estimated,) = db.execute(
            "SELECT COALESCE(SUM(cost_nano), 0) FROM usage INDEXED BY usage_estimated"
            " WHERE estimated = 1 AND written_off_at IS NULL"
        ).fetchone()
    else:
        where, uncleared, args = f" WHERE {column} = ?", " AND cleared = 0", (value,)
        prompt, candidates, thoughts, spent, estimated = db.execute(
            "SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(candidates_tokens), 0),"
            " COALESCE(SUM(thoughts_tokens), 0),"
            " COALESCE(SUM(cost_nano) FILTER (WHERE written_off_at IS NULL), 0),"
            " COALESCE(SUM(cost_nano)"
            " FILTER (WHERE estimated = 1 AND written_off_at IS NULL), 0)"
            f" FROM usage{where}{uncleared}",
            args,
        ).fetchone()
    expired = f"expires_at <= ?{uncleared}"
    reserved, measured, unsettled = db.execute(
        "SELECT COALESCE(SUM(amount_nano) FILTER (WHERE expires_at > ?), 0),"
        f" COALESCE(SUM(measured_nano) FILTER (WHERE {expired}), 0),"
        " COALESCE(SUM(amount_nano - COALESCE(measured_nano, 0))"
        f" FILTER (WHERE {expired} AND written_off_at IS NULL), 0)"
        f" FROM reservations{where}",
        (now, now, now, *args),
    ).fetchone()
    return _Totals(
        spent + measured + unsettled, estimated + unsettled, reserved,
        (prompt, candidates, thoughts),
    )


@dataclass(frozen=True)
class _Position:
    """A session's totals and caps, and those it shares."""

    session: _Totals
    session_cap: int
    ledger: _Totals
    global_cap: int
    client: _Totals | None
    client_cap: int | None

    def limits(self) -> list[tuple[str, _Totals, int]]:
        found = [("session", self.session, self.session_cap)]
        if self.client is not None:
            found.append(("client", self.client, self.client_cap))
        return [*found, ("global", self.ledger, self.global_cap)]


async def _wait_out(
    future: asyncio.Future, on_cancel: Callable[[], None] | None = None
) -> asyncio.CancelledError | None:
    """Wait until future is done, however often the caller is cancelled meanwhile.

    Returns the first cancellation, which the caller must raise. The shield stops
    an anyio cancel scope re-delivering it on every turn of the loop; a plain
    Task.cancel() still arrives, and the wait resumes.
    """
    try:
        await asyncio.wait([future])  # never cancels the future
    except asyncio.CancelledError as cancelled:
        if on_cancel is not None:
            on_cancel()
        with anyio.CancelScope(shield=True):
            while not future.done():
                try:
                    await asyncio.wait([future])
                except asyncio.CancelledError:
                    pass  # the first one is raised
        return cancelled
    return None


class SessionBudgetTracker:
    def __init__(self) -> None:
        self._path = get_settings_without_secrets().sqlite_db_path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Held shared while this tracker exists, so restore and upgrades can refuse.
        lock_fd = open_current_ledger(self._path, timeout=BUSY_TIMEOUT_MS / 1000)
        weakref.finalize(self, os.close, lock_fd)
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="agentguard-db")
        # Reads take no write lock, so they must not queue behind blocked writes.
        self._read_executor = ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="agentguard-db-read"
        )
        self._create_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self._path, timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None
        )
        connection.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        return connection

    def _create_schema(self) -> None:
        prepare_database(self._path)  # adds anything missing from a current ledger

    @contextmanager
    def _transaction(self, mode: str = "IMMEDIATE") -> Iterator[sqlite3.Connection]:
        """IMMEDIATE takes the write lock at once; DEFERRED gives a read snapshot."""
        connection = self._connect()
        try:
            connection.execute(f"BEGIN {mode}")
            yield connection
            connection.execute("COMMIT")
        finally:
            connection.close()  # rolls back anything not committed

    def _position(
        self, db: sqlite3.Connection, session_key_str: str, now: float
    ) -> _Position:
        """now is this transaction's one reading of the clock."""
        settings = get_settings_without_secrets()
        client_id, _ = split_session_key(session_key_str)
        row = db.execute(
            "SELECT cap_nano FROM session_caps WHERE session_id = ?", (session_key_str,)
        ).fetchone()
        cap = amount_nano(settings.session_budget_cap_gbp, up=False)
        if row is not None:
            cap = min(cap, row[0])
        client = client_cap = None
        if client_id is not None:
            client = _totals(db, now, "client_id", client_id)
            client_cap = amount_nano(settings.client_budget_cap_gbp, up=False)
        return _Position(
            session=_totals(db, now, "session_id", session_key_str),
            session_cap=cap,
            ledger=_totals(db, now, None),
            global_cap=amount_nano(settings.global_budget_cap_gbp, up=False),
            client=client,
            client_cap=client_cap,
        )

    def _status(self, db: sqlite3.Connection, session_key_str: str, now: float) -> BudgetStatus:
        position = self._position(db, session_key_str, now)
        session, client = position.session, position.client
        prompt, candidates, thoughts = session.tokens
        remaining = position.session_cap - session.spent - session.reserved
        # Client-level accounting if client_id is present
        shared: dict[str, Any] = {}
        if client is not None:
            remaining = min(remaining, position.client_cap - client.spent - client.reserved)
            shared = {
                "client_spent_gbp": client.spent / NANO_PER_GBP,
                "client_reserved_gbp": client.reserved / NANO_PER_GBP,
                "client_cap_gbp": position.client_cap / NANO_PER_GBP,
            }
        # Integers up to here: each float is made once, from an exact sum.
        return BudgetStatus(
            session_id=session_key_str,
            prompt_tokens=prompt,
            candidates_tokens=candidates,
            thoughts_tokens=thoughts,
            total_tokens=prompt + candidates + thoughts,
            spent_gbp=session.spent / NANO_PER_GBP,
            reserved_gbp=session.reserved / NANO_PER_GBP,
            cap_gbp=position.session_cap / NANO_PER_GBP,
            remaining_gbp=max(0, remaining) / NANO_PER_GBP,
            global_spent_gbp=position.ledger.spent / NANO_PER_GBP,
            global_cap_gbp=position.global_cap / NANO_PER_GBP,
            is_exceeded=any(totals.spent >= cap for _, totals, cap in position.limits()),
            client_id=split_session_key(session_key_str)[0],
            estimated_gbp=session.estimated / NANO_PER_GBP,
            blocked_models=[
                f"{provider}/{model}"
                for provider, model in db.execute(
                    "SELECT DISTINCT provider, model FROM model_blocks"
                    " WHERE cleared_at IS NULL ORDER BY provider, model"
                )
            ],
            **shared,
        )

    def check_budget(self, session_id: str) -> BudgetStatus:
        with self._transaction("DEFERRED") as db:
            return self._status(db, session_id, time.time())

    def reserve(
        self,
        session_id: str,
        estimate_gbp: float,
        *,
        rates: ModelRates,
        ttl_sec: float,
    ) -> str | None:
        """Return a reservation id, or None if a cap would be exceeded or the
        model is blocked.

        rates price the later commit. After ttl_sec the reservation counts as
        estimated spend, until it is committed or written off.
        """
        found = self.try_reserve(session_id, estimate_gbp, rates=rates, ttl_sec=ttl_sec)
        return None if isinstance(found, Refusal) else found

    def try_reserve(
        self,
        session_id: str,
        estimate_gbp: float,
        *,
        rates: ModelRates,
        ttl_sec: float,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
    ) -> str | Refusal:
        """As reserve, but say why not. The cause is decided in the same
        transaction. input_tokens and output_tokens are the bounds the estimate
        was made from.
        """
        _check_amount(estimate_gbp)
        _check_amount(ttl_sec)

        client_id, _ = split_session_key(session_id)

        with self._transaction() as db:
            now = time.time()
            if blocked := _block_refusal(db, rates):
                return blocked
            position = self._position(db, session_id, now)
            estimate = amount_nano(estimate_gbp, up=True)
            if estimate_gbp > MAX_AMOUNT_NANO / NANO_PER_GBP:
                return Refusal(
                    "session",
                    "Budget cap: the call's largest cost is above any cap, so it was not made.",
                )
            if refused := _cap_refusal(position, estimate):
                return refused

            reservation_id = uuid.uuid4().hex
            db.execute(
                "INSERT INTO reservations (id, session_id, amount_nano, expires_at, client_id, "
                "input_cost_per_1m_usd, output_cost_per_1m_usd, usd_to_gbp, provider, model, "
                "input_bound_tokens, output_bound_tokens) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    reservation_id,
                    session_id,
                    estimate,
                    now + ttl_sec,
                    client_id,
                    rates.input_cost_per_1m_usd,
                    rates.output_cost_per_1m_usd,
                    rates.usd_to_gbp,
                    rates.provider,
                    rates.model,
                    input_tokens,
                    output_tokens,
                ),
            )
            return reservation_id

    def budget_refusal(self, session_id: str, rates: ModelRates | None = None) -> str | None:
        """Why no call can be made in this session now: a block of rates' model,
        which comes first, or a cap already reached. None if neither.
        """
        with self._transaction("DEFERRED") as db:
            refused = _block_refusal(db, rates) if rates is not None else None
            refused = refused or _cap_refusal(
                self._position(db, session_id, time.time()), None
            )
        return refused.message if refused else None

    def model_blocks(self, *, include_cleared: bool = False) -> list[ModelBlock]:
        with closing(self._connect()) as connection:
            return model_blocks(connection, include_cleared=include_cleared)

    def unblock(self, provider: str, model: str) -> int:
        """The operator's act, never a request's: see core.storage."""
        with closing(self._connect()) as connection:
            return unblock(connection, provider, model)

    def commit(self, reservation_id: str, usage: TokenUsage) -> CommitResult:
        """Replace a reservation with the actual cost at its stored rates.

        Unconfirmed output is charged too, as an estimate. Unknown id: KeyError.
        A database error is retried once, so a billed call is not lost to it.
        """
        try:
            return self._commit(reservation_id, usage)
        except sqlite3.Error:
            logger.warning("commit failed; retrying once")
            return self._commit(reservation_id, usage)

    def _commit(self, reservation_id: str, usage: TokenUsage) -> CommitResult:
        with self._transaction() as db:
            held = _find(db, reservation_id)
            if held is None:
                raise KeyError("unknown or already settled reservation")
            reported = 0
            if held.rates is not None:
                output = usage.candidates_tokens + usage.thoughts_tokens
                reported = token_cost_nano(held.rates, usage.prompt_tokens, output)
                charged = token_cost_nano(
                    held.rates, usage.prompt_tokens, output + usage.unconfirmed_output_tokens
                )
                _block_if_over(db, held, usage, reported)
                _insert_usage(db, held, reported, usage=usage)
                if charged > reported:
                    _insert_usage(db, held, charged - reported, estimated=True)
                    if charged > held.amount >= reported:
                        logger.warning(
                            "unconfirmed output takes a charge %.9f GBP above its reservation",
                            (charged - held.amount) / NANO_PER_GBP,
                        )
                _keep_written_off(db, held)
                estimated = charged > reported
            else:
                # NULL rates: made before schema v2. Charge what was reserved.
                charged, estimated = held.amount, True
                _insert_usage(db, held, 0, usage=usage)
                _insert_usage(db, held, held.amount, estimated=True)
            overshoot = max(0, reported - held.amount)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))
            budget = self._status(db, held.session_id, time.time())
        return CommitResult(
            cost_gbp=charged / NANO_PER_GBP,
            budget=budget,
            estimated=estimated,
            overshoot_gbp=overshoot / NANO_PER_GBP,
        )

    def charge_estimated(self, reservation_id: str) -> CommitResult:
        """Charge a call whose outcome is unknown at its reservation, as an estimate.

        Unknown id: KeyError. A database error is retried once.
        """
        try:
            return self._charge_estimated(reservation_id)
        except sqlite3.Error:
            logger.warning("estimated charge failed; retrying once")
            return self._charge_estimated(reservation_id)

    def _charge_estimated(self, reservation_id: str) -> CommitResult:
        with self._transaction() as db:
            held = _find(db, reservation_id)
            if held is None:
                raise KeyError("unknown or already settled reservation")
            if held.measured:
                _insert_usage(db, held, held.measured)
            _insert_usage(db, held, held.amount - (held.measured or 0), estimated=True)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))
            budget = self._status(db, held.session_id, time.time())
        return CommitResult(cost_gbp=held.amount / NANO_PER_GBP, budget=budget, estimated=True)

    def record_unsettled(self, reservation_id: str, usage: TokenUsage) -> None:
        """For a commit that failed: keep the known cost in the reservation.

        Raises its amount to the cost if that is larger, and notes what the
        service reported. Does nothing if the reservation is gone.
        """
        with self._transaction() as db:
            held = _find(db, reservation_id)
            if held is None:
                return
            reported = charged = 0
            if held.rates is not None:
                output = usage.candidates_tokens + usage.thoughts_tokens
                reported = token_cost_nano(held.rates, usage.prompt_tokens, output)
                charged = token_cost_nano(
                    held.rates, usage.prompt_tokens, output + usage.unconfirmed_output_tokens
                )
            if held.rates is not None:
                _block_if_over(db, held, usage, reported)
            amount = max(held.amount, charged)
            measured = max(held.measured or 0, reported)
            db.execute(
                "UPDATE reservations SET amount_nano = ?, measured_nano = ? WHERE id = ?",
                (amount, measured or None, reservation_id),
            )
        logger.error(
            "kept an uncommitted cost in its reservation: reserved %.9f GBP, reported"
            " %.9f GBP, now counted %.9f GBP",
            held.amount / NANO_PER_GBP, reported / NANO_PER_GBP, amount / NANO_PER_GBP,
        )

    def release(self, reservation_id: str) -> None:
        """Only for a call that cannot be billed."""
        with self._transaction() as db:
            held = _find(db, reservation_id)
            if held is None:
                return
            if held.measured:
                _insert_usage(db, held, held.measured)
            _keep_written_off(db, held)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))

    def set_session_cap(self, session_id: str, cap_gbp: float) -> BudgetStatus:
        """Can only lower the cap."""
        _check_amount(cap_gbp)
        with self._transaction() as db:
            if cap_gbp > MAX_AMOUNT_NANO / NANO_PER_GBP:
                logger.warning("a session cap above the largest amount was lowered to it")
            current = self._position(db, session_id, time.time()).session_cap
            cap = min(amount_nano(cap_gbp, up=False), current)
            db.execute(
                "INSERT OR REPLACE INTO session_caps (session_id, cap_nano) VALUES (?, ?)",
                (session_id, cap),
            )
            return self._status(db, session_id, time.time())

    def reset(self, session_id: str) -> BudgetStatus:
        """Clear session spend and restore the default cap. Never resets global.

        For a client's session this also lowers the client's spend, so only an
        administrator may call it for another party (enforced by the routes, #33).
        Calls still in flight keep their reservations and are charged when they end.
        Expired reservations are cleared with the rest of the spend.
        """
        with self._transaction() as db:
            now = time.time()
            db.execute("UPDATE usage SET cleared = 1 WHERE session_id = ?", (session_id,))
            db.execute(
                "UPDATE reservations SET cleared = 1 WHERE session_id = ? AND expires_at <= ?",
                (session_id, now),
            )
            db.execute("DELETE FROM session_caps WHERE session_id = ?", (session_id,))
            return self._status(db, session_id, now)

    def reset_client(self, client_id: str) -> None:
        """Clear client's spend, summary rows and session caps; keep live reservations.

        Never alters global spend.
        """
        with self._transaction() as db:
            db.execute("UPDATE usage SET cleared = 1 WHERE client_id = ?", (client_id,))
            db.execute(
                "UPDATE reservations SET cleared = 1 WHERE client_id = ? AND expires_at <= ?",
                (client_id, time.time()),
            )
            # An exact prefix: LIKE would treat _ and % as wildcards and ignore case.
            prefix = f"{client_id}:"
            db.execute(
                "DELETE FROM session_caps WHERE substr(session_id, 1, ?) = ?",
                (len(prefix), prefix),
            )

    def record(self, entry: LedgerEntry) -> None:
        client_id, _ = split_session_key(entry.session_id)
        created_at = entry.time.timestamp()
        detail = entry.audit
        values: tuple = (None,) * 8 + (0,)
        if detail is not None:
            values = (
                detail.request_id,
                detail.stage.value if detail.stage else None,
                detail.risk_score,
                detail.owasp_tag.value if detail.owasp_tag else None,
                detail.reason,
                detail.model,
                detail.input_sha256,
                detail.input_text,
                int(detail.input_truncated),
            )
        with self._transaction() as db:
            db.execute(
                "INSERT INTO entries (entry, created_at, client_id, request_id, stage,"
                " risk_score, owasp_tag, reason, model, input_sha256, screened_input,"
                " input_truncated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (entry.model_dump_json(), created_at, client_id, *values),
            )

    def recent_entries(self, limit: int = 50, client_id: str | None = None) -> list[LedgerEntry]:
        """Oldest first. If client_id is given, returns only that client's entries."""
        if limit <= 0:
            return []
        with self._transaction("DEFERRED") as db:
            if client_id is None:
                rows = db.execute(
                    "SELECT entry FROM entries ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT entry FROM entries WHERE client_id = ? ORDER BY id DESC LIMIT ?",
                    (client_id, limit),
                ).fetchall()
        return [LedgerEntry.model_validate_json(row[0]) for row in reversed(rows)]

    def recent_local_entries(self, limit: int = 50) -> list[LedgerEntry]:
        """Oldest first: only entries that belong to no client."""
        if limit <= 0:
            return []
        with self._transaction("DEFERRED") as db:
            rows = db.execute(
                "SELECT entry FROM entries WHERE client_id IS NULL ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [LedgerEntry.model_validate_json(row[0]) for row in reversed(rows)]

    def audit_page(
        self,
        query: AuditQuery,
        after: int = 0,
        limit: int = AUDIT_PAGE_LIMIT,
        *,
        include_input: bool = False,
    ) -> AuditPage:
        with self._transaction("DEFERRED") as db:
            return storage_audit_page(
                db, query, after=after, limit=limit, include_input=include_input
            )

    def client_ids(self) -> list[str]:
        """Every client with usage, a reservation or an audit entry, sorted."""
        with self._transaction("DEFERRED") as db:
            rows = db.execute(
                "SELECT client_id FROM usage WHERE client_id IS NOT NULL"
                " UNION SELECT client_id FROM reservations WHERE client_id IS NOT NULL"
                " UNION SELECT client_id FROM entries WHERE client_id IS NOT NULL"
                " ORDER BY client_id"
            ).fetchall()
        return [row[0] for row in rows]

    def apply_retention(
        self, retention_days: int, *, stop: threading.Event | None = None
    ) -> RetentionStats:
        """Prune in short transactions. Setting stop ends it before the next one."""
        connection = self._connect()
        try:
            return apply_retention(connection, retention_days, stop=stop)
        finally:
            connection.close()

    def estimated_report(self) -> list[EstimatedTotals]:
        with closing(self._connect()) as connection:
            return estimated_report(connection)

    def write_off_estimated(self, *, before: float | None = None, apply: bool = False) -> WriteOff:
        """The operator's act, never a request's: see core.storage."""
        with closing(self._connect()) as connection:
            return write_off_estimated(connection, before=before, apply=apply)

    def backup(self, dest_backup_path: Path | str) -> Path:
        return backup_database(self._path, dest_backup_path)

    # Async forms. SQLite never runs on the event loop. A write that has started
    # is always waited for, and a cancellation is raised only after it ends.

    async def _write_out(
        self,
        func: Callable[..., T],
        *args: Any,
        on_cancel: Callable[[], None] | None = None,
        **kwargs: Any,
    ) -> tuple[T, asyncio.CancelledError | None]:
        """Run a write to its end. Returns its result and any cancellation received.

        A failed write raises its error, or the cancellation if there was one.
        """
        loop = asyncio.get_running_loop()
        future = loop.run_in_executor(self._executor, partial(func, *args, **kwargs))
        cancelled = await _wait_out(future, on_cancel)
        if cancelled is not None and (error := future.exception()) is not None:
            logger.error("ledger write failed in a cancelled call: %s", type(error).__name__)
            raise cancelled from error
        return future.result(), cancelled

    async def _write(self, func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        result, cancelled = await self._write_out(func, *args, **kwargs)
        if cancelled is not None:
            raise cancelled
        return result

    async def _read(self, func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._read_executor, partial(func, *args, **kwargs))

    async def areserve(
        self,
        session_id: str,
        estimate_gbp: float,
        *,
        rates: ModelRates,
        ttl_sec: float,
    ) -> str | None:
        """Reserve. A cancelled call releases what it reserved before raising."""
        reservation_id, cancelled = await self._write_out(
            self.reserve, session_id, estimate_gbp, rates=rates, ttl_sec=ttl_sec
        )
        if cancelled is None:
            return reservation_id
        if reservation_id is not None:
            await self._release_cancelled(reservation_id)
        raise cancelled

    async def atry_reserve(
        self,
        session_id: str,
        estimate_gbp: float,
        *,
        rates: ModelRates,
        ttl_sec: float,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
    ) -> str | Refusal:
        """try_reserve. A cancelled call releases what it reserved before raising."""
        found, cancelled = await self._write_out(
            self.try_reserve, session_id, estimate_gbp, rates=rates, ttl_sec=ttl_sec,
            input_tokens=input_tokens, output_tokens=output_tokens,
        )
        if cancelled is None:
            return found
        if not isinstance(found, Refusal):
            await self._release_cancelled(found)
        raise cancelled

    async def _release_cancelled(self, reservation_id: str) -> None:
        try:
            await self.arelease(reservation_id)
        except asyncio.CancelledError:
            pass  # released or logged; the first cancellation is raised
        except Exception:
            logger.exception("could not release a reservation; it will count as estimated spend")

    async def abudget_refusal(self, session_id: str, rates: ModelRates | None = None) -> str | None:
        return await self._read(self.budget_refusal, session_id, rates)

    async def acommit(self, reservation_id: str, usage: TokenUsage) -> CommitResult:
        """Commit. If cancelled meanwhile, raises CommitCancelled carrying the result."""
        result, cancelled = await self._write_out(self.commit, reservation_id, usage)
        if cancelled is not None:
            # The same message: an anyio cancel scope recognises its own by it.
            raise CommitCancelled(result, *cancelled.args) from cancelled
        return result

    async def acharge_estimated(self, reservation_id: str) -> CommitResult:
        """As acommit, for charge_estimated."""
        result, cancelled = await self._write_out(self.charge_estimated, reservation_id)
        if cancelled is not None:
            raise CommitCancelled(result, *cancelled.args) from cancelled
        return result

    async def arecord_unsettled(self, reservation_id: str, usage: TokenUsage) -> None:
        await self._write(self.record_unsettled, reservation_id, usage)

    async def arelease(self, reservation_id: str) -> None:
        await self._write(self.release, reservation_id)

    async def acheck_budget(self, session_id: str) -> BudgetStatus:
        return await self._read(self.check_budget, session_id)

    async def aset_session_cap(self, session_id: str, cap_gbp: float) -> BudgetStatus:
        return await self._write(self.set_session_cap, session_id, cap_gbp)

    async def areset(self, session_id: str) -> BudgetStatus:
        return await self._write(self.reset, session_id)

    async def areset_client(self, client_id: str) -> None:
        await self._write(self.reset_client, client_id)

    async def arecord(self, entry: LedgerEntry) -> None:
        await self._write(self.record, entry)

    async def arecent_entries(
        self, limit: int = 50, client_id: str | None = None
    ) -> list[LedgerEntry]:
        return await self._read(self.recent_entries, limit, client_id)

    async def arecent_local_entries(self, limit: int = 50) -> list[LedgerEntry]:
        return await self._read(self.recent_local_entries, limit)

    async def aaudit_page(
        self,
        query: AuditQuery,
        after: int = 0,
        limit: int = AUDIT_PAGE_LIMIT,
        *,
        include_input: bool = False,
    ) -> AuditPage:
        return await self._read(
            self.audit_page, query, after, limit, include_input=include_input
        )

    async def aclient_ids(self) -> list[str]:
        return await self._read(self.client_ids)

    async def aapply_retention(self, retention_days: int) -> RetentionStats:
        """Prune. A cancelled call stops it after the transaction in progress."""
        stop = threading.Event()
        result, cancelled = await self._write_out(
            self.apply_retention, retention_days, on_cancel=stop.set, stop=stop
        )
        if cancelled is not None:
            raise cancelled
        return result

    async def abackup(self, dest_backup_path: Path | str) -> Path:
        return await self._write(self.backup, dest_backup_path)


_tracker: SessionBudgetTracker | None = None
_tracker_lock = threading.Lock()


def get_tracker() -> SessionBudgetTracker:
    """Process-wide tracker. The first call opens and migrates the database."""
    global _tracker
    if _tracker is None:
        with _tracker_lock:
            if _tracker is None:
                _tracker = SessionBudgetTracker()
    return _tracker
