"""Budget ledger (Track A): SQLite, shared by every process on the same database.

Spend is reserved before a model call, then committed with the actual usage,
charged as an estimate if the outcome is unknown, or released if nothing can be
billed. Signatures, including get_tracker(), are frozen.
"""

import asyncio
from collections import OrderedDict
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Iterator, Literal, TypeVar
import uuid
import weakref

import anyio

from core import audit, storage
from core.config import (
    MAX_AMOUNT_NANO,
    NANO_PER_GBP,
    Settings,
    amount_nano,
    get_settings_without_secrets,
    token_cost_nano,
)
from core.schemas import (
    BudgetAlert,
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
    _day_of,
    apply_retention,
    audit_page as storage_audit_page,
    backup_database,
    begin_immediate,
    estimated_report,
    model_blocks,
    month_start,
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


# Where budget alerts of clients and of the whole ledger are recorded: a session
# id of no real session. A global alert belongs to no client, so no client reads it.
ALERT_SESSION = "budget"

# New alerts kept for callers to collect (take_new_alerts): at most this many
# sessions, and this many alerts for each. Older ones are dropped, never blocking.
_PENDING_SESSIONS = 1024
_PENDING_PER_SESSION = 16

# Admin-adjustable limits (budget_limits rows) by name: (scope, target, period).
# The client caps here are every client's default; set_client_limits sets one's.
LIMIT_NAMES: dict[str, tuple[str, str, str]] = {
    "global_daily_cap_gbp": ("global", "*", "daily"),
    "global_monthly_cap_gbp": ("global", "*", "monthly"),
    "client_daily_cap_gbp": ("client", "*", "daily"),
    "client_monthly_cap_gbp": ("client", "*", "monthly"),
    "session_cap_gbp": ("session", "*", "session"),
    "alert_threshold_pct": ("alert", "*", "threshold_pct"),
}
CLIENT_LIMIT_NAMES: dict[str, str] = {"daily_cap_gbp": "daily", "monthly_cap_gbp": "monthly"}


@dataclass(frozen=True)
class Refusal:
    """Why nothing was reserved."""

    kind: str  # block | session | client daily | client monthly | global daily | global monthly
    message: str


class PartialReset(RuntimeError):
    """A reset failed after some of its transactions: rows usage rows stay cleared, and
    another reset clears the rest. The cause is the error that stopped it.
    """

    def __init__(self, rows: int) -> None:
        super().__init__(f"the reset stopped after {rows} usage rows were cleared; run it again")
        self.rows = rows


def day_start(now: float) -> float:
    """The start of now's UTC day."""
    moment = datetime.fromtimestamp(now, UTC)
    return datetime(moment.year, moment.month, moment.day, tzinfo=UTC).timestamp()


def period_keys(now: float) -> tuple[str, str]:
    """now's UTC day and month: ("YYYY-MM-DD", "YYYY-MM")."""
    moment = datetime.fromtimestamp(now, UTC)
    return moment.strftime("%Y-%m-%d"), moment.strftime("%Y-%m")


def alert_message(alert: BudgetAlert) -> str:
    """What an alert says. A global alert's message starts with "Global"."""
    # Named by its scope first, so that only a global alert starts with "Global".
    label = "Session" if alert.scope == "session" else f"{alert.scope.capitalize()} {alert.window}"
    return (
        f"{label} budget at {alert.pct}%:"
        f" {_pounds(to_nano(alert.used_gbp))} of {_pounds(to_nano(alert.cap_gbp))} used."
    )


def is_global_alert(message: str) -> bool:
    return message.startswith("Global ")


def check_cap_gbp(value: object, name: str) -> float:
    """A cap an admin sets: a number above zero and no larger than any amount."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if (
        not math.isfinite(value)
        or value <= 0
        or value > MAX_AMOUNT_NANO / NANO_PER_GBP
        or amount_nano(float(value), up=False) <= 0
    ):
        raise ValueError(f"{name} must be a finite number above zero")
    return float(value)


def check_threshold_pct(value: object, name: str = "alert_threshold_pct") -> int:
    """A whole percentage from 0 (no alerts) to 99."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 99:
        raise ValueError(f"{name} must be a whole number from 0 to 99")
    return value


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
    reached = [limit for limit in position.limits if limit.totals.spent >= limit.cap]
    passed = [
        limit for limit in position.limits
        if estimate is not None
        and limit.totals.spent + limit.totals.reserved + estimate > limit.cap
    ]
    if not reached and not passed:
        return None
    first = (reached or passed)[0]
    kind, totals, cap = first.kind, first.totals, first.cap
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
    r"|(?:the (?:session|client (?:daily|monthly)) cap is reached\."
    r"|this call could exceed the (?:session|client (?:daily|monthly)) cap, so it was not made\.)"
    r"(?: (?:Session|Client (?:daily|monthly)) cap(?: reached)?:"
    r" £[0-9.]+ of £[0-9.]+ is estimated spend\.)?)"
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
    db: sqlite3.Connection, held: "_Reservation", usage: TokenUsage, reported: int, now: float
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
         min(output, MAX_STORED_TOKENS), now),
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
    now: float,
    estimated: bool = False,
    usage: TokenUsage | None = None,
    written_off_at: float | None = None,
) -> None:
    """One usage row for a settled reservation. It stays cleared if that was, and
    an estimate stays written off. Estimated rows hold no tokens. now: the
    transaction's one reading of the clock, so that every row of one settlement
    falls in the same UTC day and month.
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
        (held.session_id, held.client_id, *counts, cost, held.cleared, now,
         int(estimated), written_off_at),
    )


def _keep_written_off(db: sqlite3.Connection, held: _Reservation, now: float) -> None:
    """The record of a written-off amount outlives its reservation."""
    amount = held.amount - (held.measured or 0)
    if held.written_off_at is not None and amount > 0:
        _insert_usage(db, held, amount, now=now, estimated=True)


@dataclass(frozen=True)
class _Totals:
    """What counts against one cap, in nano-pounds."""

    spent: int  # measured and estimated, including expired reservations
    estimated: int  # the estimated part of spent
    reserved: int  # live reservations
    tokens: tuple[int, int, int]


def _usage_totals(
    db: sqlite3.Connection, column: str | None, value: str = "", since: float | None = None
) -> tuple[int, int, int, int, int]:
    """(spent, estimated, prompt, candidates, thoughts tokens) of the usage rows of a
    session or a client, or of the whole ledger without a column: read from
    usage_totals (#59), so the cost does not grow with the ledger. since must be the
    start of a UTC day. Tokens are kept for sessions only.
    """
    if since is not None and (not math.isfinite(since) or since % 86400):
        raise ValueError("since must be the start of a UTC day")
    if column == "session_id":
        if since is not None:
            raise ValueError("a session's totals have no period")
        row = db.execute(
            "SELECT cost_nano, estimated_nano, prompt_tokens, candidates_tokens,"
            " thoughts_tokens FROM usage_totals"
            " WHERE scope = 'session' AND target = ? AND day = -1",
            (value,),
        ).fetchone()
        return row or (0, 0, 0, 0, 0)
    if column is None:
        scope, target = "global", "*"
    elif column == "client_id":
        scope, target = "client", value
    else:
        raise ValueError(f"no totals by {column}")
    # A period is the days from its first on: the row's day decides, as its time did.
    period, args = ("", ()) if since is None else (" AND day >= ?", (_day_of(since),))
    spent, estimated = db.execute(
        "SELECT COALESCE(SUM(cost_nano), 0), COALESCE(SUM(estimated_nano), 0)"
        f" FROM usage_totals WHERE scope = ? AND target = ?{period}",
        (scope, target, *args),
    ).fetchone()
    return spent, estimated, 0, 0, 0


def _reservation_totals(
    db: sqlite3.Connection,
    now: float,
    column: str | None,
    value: str = "",
    since: float | None = None,
) -> tuple[int, int, int]:
    """(live, measured of expired, unsettled of expired) reservations of a session, a
    client or the whole ledger. Read each time: expiry comes with time, not a write.
    """
    uncleared = column is not None
    expired = "expires_at <= ?" + (" AND cleared = 0" if uncleared else "")
    expired_args: tuple = (now,)
    if since is not None:
        expired += " AND created_at >= ?"
        expired_args = (now, since)
    where, where_args = (f" WHERE {column} = ?", (value,)) if column is not None else ("", ())
    reserved, measured, unsettled = db.execute(
        "SELECT COALESCE(SUM(amount_nano) FILTER (WHERE expires_at > ?), 0),"
        f" COALESCE(SUM(measured_nano) FILTER (WHERE {expired}), 0),"
        " COALESCE(SUM(amount_nano - COALESCE(measured_nano, 0))"
        f" FILTER (WHERE {expired} AND written_off_at IS NULL), 0)"
        f" FROM reservations{where}",
        (now, *expired_args, *expired_args, *where_args),
    ).fetchone()
    return reserved, measured, unsettled


def _totals(
    db: sqlite3.Connection,
    now: float,
    column: str | None,
    value: str = "",
    since: float | None = None,
) -> _Totals:
    """The totals of a session or a client; without a column, of the whole ledger.
    since: only what was spent from then on (a UTC day or month).

    Cleared spend counts only in the whole ledger. A reservation is live or, once
    expired, spend: never neither, as now is the same throughout. A live one counts
    in every period, being in flight now; an expired one in the period it was made
    in, and a settled one in the period it was settled in.
    """
    spent, estimated, prompt, candidates, thoughts = _usage_totals(db, column, value, since)
    reserved, measured, unsettled = _reservation_totals(db, now, column, value, since)
    return _Totals(
        spent + measured + unsettled, estimated + unsettled, reserved,
        (prompt, candidates, thoughts),
    )


@dataclass(frozen=True)
class _Limit:
    """One cap and what counts against it."""

    scope: Literal["session", "client", "global"]
    window: Literal["session", "daily", "monthly"]
    target: str  # the session key, the client, or "*"
    period_key: str  # the session key, "YYYY-MM-DD" or "YYYY-MM"
    totals: _Totals
    cap: int

    @property
    def kind(self) -> str:
        return "session" if self.scope == "session" else f"{self.scope} {self.window}"

    @property
    def used(self) -> int:
        return self.totals.spent + self.totals.reserved

    def alert(self, threshold_pct: int) -> BudgetAlert | None:
        """Active when what is used is at least threshold_pct of the cap."""
        if threshold_pct <= 0 or self.cap <= 0 or self.used * 100 < self.cap * threshold_pct:
            return None
        return BudgetAlert(
            scope=self.scope,
            window=self.window,
            used_gbp=self.used / NANO_PER_GBP,
            cap_gbp=self.cap / NANO_PER_GBP,
            pct=min(100, self.used * 100 // self.cap),
        )


@dataclass(frozen=True)
class _Position:
    """A session's caps, in the order they are checked: session, client daily and
    monthly (only for a client's session), global daily and monthly.
    """

    limits: list[_Limit]
    threshold_pct: int

    def find(self, scope: str, window: str) -> _Limit | None:
        return next(
            (limit for limit in self.limits if (limit.scope, limit.window) == (scope, window)),
            None,
        )

    def alerts(self) -> list[tuple[_Limit, BudgetAlert]]:
        return [
            (limit, alert) for limit in self.limits
            if (alert := limit.alert(self.threshold_pct)) is not None
        ]


@dataclass(frozen=True)
class Limits:
    """The caps in force, in nano-pounds, and which of them an admin set."""

    session: int
    client_daily: int
    client_monthly: int
    global_daily: int
    global_monthly: int
    threshold_pct: int
    overridden: frozenset[str]  # LIMIT_NAMES keys, and "<client>:daily" or ":monthly"


def _limits(db: sqlite3.Connection, settings: Settings, client_id: str | None) -> Limits:
    """The overrides in budget_limits, else the environment's values. A client's
    own override comes before the default override of every client.
    """
    rows = {
        (scope, target, period): cap
        for scope, target, period, cap in db.execute(
            "SELECT scope, target, period, cap_nano FROM budget_limits"
            " WHERE target = '*' OR (scope = 'client' AND target = ?)",
            (client_id or "",),
        )
    }
    overridden = {name for name, key in LIMIT_NAMES.items() if key in rows}

    def cap(name: str, default_gbp: float) -> int:
        found = rows.get(LIMIT_NAMES[name])
        return amount_nano(default_gbp, up=False) if found is None else found

    client_caps = {}
    for window, name, default in (
        ("daily", "client_daily_cap_gbp", settings.client_budget_cap_gbp),
        ("monthly", "client_monthly_cap_gbp", settings.client_monthly_budget_cap_gbp),
    ):
        own = rows.get(("client", client_id or "", window)) if client_id else None
        if own is not None:
            overridden.add(f"{client_id}:{window}")
        client_caps[window] = own if own is not None else cap(name, default)
    threshold = rows.get(LIMIT_NAMES["alert_threshold_pct"])
    return Limits(
        session=cap("session_cap_gbp", settings.session_budget_cap_gbp),
        client_daily=client_caps["daily"],
        client_monthly=client_caps["monthly"],
        global_daily=cap("global_daily_cap_gbp", settings.global_budget_cap_gbp),
        global_monthly=cap("global_monthly_cap_gbp", settings.global_monthly_budget_cap_gbp),
        threshold_pct=settings.budget_alert_threshold_pct if threshold is None else threshold,
        overridden=frozenset(overridden),
    )


def _limit_gbp(nano: int) -> str:
    return f"{nano / NANO_PER_GBP:.2f}" if nano % (NANO_PER_GBP // 100) == 0 else _pounds(nano)[1:]


def _insert_entry(db: sqlite3.Connection, entry: LedgerEntry) -> None:
    client_id, _ = split_session_key(entry.session_id)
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
    db.execute(
        "INSERT INTO entries (entry, created_at, client_id, request_id, stage,"
        " risk_score, owasp_tag, reason, model, input_sha256, screened_input,"
        " input_truncated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (entry.model_dump_json(), entry.time.timestamp(), client_id, *values),
    )


def _alert_entry(limit: _Limit, alert: BudgetAlert, now: float | None = None) -> LedgerEntry:
    """The audit entry of a new alert. Its reason holds the figures of that cap only."""
    if limit.scope == "session":
        session_id = limit.target
    elif limit.scope == "client":
        session_id = session_key(limit.target, ALERT_SESSION)
    else:
        session_id = ALERT_SESSION
    return audit.plain_entry(
        audit.new_request_id(), session_id=session_id, source="web", label="budget alert",
        outcome="OK", reason=alert_message(alert), now=now,
    )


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
        # New alerts for callers to collect: session key -> [(status, alert)].
        self._new_alerts: OrderedDict[str, list[tuple[BudgetStatus, BudgetAlert]]] = OrderedDict()
        self._new_alerts_lock = threading.Lock()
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
        """IMMEDIATE takes the write lock at once; DEFERRED gives a read snapshot.

        The write lock is asked for every millisecond, up to the busy timeout:
        SQLite's own back-off would keep missing the gaps writers leave (#59).
        """
        connection = self._connect()
        try:
            if mode == "IMMEDIATE":
                begin_immediate(connection, BUSY_TIMEOUT_MS / 1000)
            else:
                connection.execute(f"BEGIN {mode}")
            yield connection
            connection.execute("COMMIT")
        finally:
            connection.close()  # rolls back anything not committed

    def _position(
        self, db: sqlite3.Connection, session_key_str: str, now: float
    ) -> _Position:
        """now is this transaction's one reading of the clock."""
        client_id, _ = split_session_key(session_key_str)
        limits = _limits(db, get_settings_without_secrets(), client_id)
        row = db.execute(
            "SELECT cap_nano FROM session_caps WHERE session_id = ?", (session_key_str,)
        ).fetchone()
        cap = limits.session if row is None else min(limits.session, row[0])
        today, month = day_start(now), month_start(now)
        day_key, month_key = period_keys(now)
        found = [
            _Limit("session", "session", session_key_str, session_key_str,
                   _totals(db, now, "session_id", session_key_str), cap),
        ]
        if client_id is not None:
            found += [
                _Limit("client", "daily", client_id, day_key,
                       _totals(db, now, "client_id", client_id, today), limits.client_daily),
                _Limit("client", "monthly", client_id, month_key,
                       _totals(db, now, "client_id", client_id, month), limits.client_monthly),
            ]
        found += [
            _Limit("global", "daily", "*", day_key, _totals(db, now, None, since=today),
                   limits.global_daily),
            _Limit("global", "monthly", "*", month_key, _totals(db, now, None, since=month),
                   limits.global_monthly),
        ]
        return _Position(found, limits.threshold_pct)

    def _status(
        self,
        db: sqlite3.Connection,
        session_key_str: str,
        now: float,
        position: _Position | None = None,
    ) -> BudgetStatus:
        position = position or self._position(db, session_key_str, now)
        session = position.limits[0]
        prompt, candidates, thoughts = session.totals.tokens
        remaining = min(limit.cap - limit.used for limit in position.limits)
        shared: dict[str, Any] = {}
        for scope, window in (("client", "daily"), ("client", "monthly"),
                              ("global", "daily"), ("global", "monthly")):
            limit = position.find(scope, window)
            if limit is not None:
                shared |= {
                    f"{scope}_{window}_spent_gbp": limit.totals.spent / NANO_PER_GBP,
                    f"{scope}_{window}_reserved_gbp": limit.totals.reserved / NANO_PER_GBP,
                    f"{scope}_{window}_cap_gbp": limit.cap / NANO_PER_GBP,
                }
        if (client := position.find("client", "daily")) is not None:
            shared |= {
                "client_spent_gbp": client.totals.spent / NANO_PER_GBP,
                "client_reserved_gbp": client.totals.reserved / NANO_PER_GBP,
                "client_cap_gbp": client.cap / NANO_PER_GBP,
            }
        ledger = position.limits[-2]  # global daily: always checked, next to last
        # Integers up to here: each float is made once, from an exact sum.
        return BudgetStatus(
            session_id=session_key_str,
            prompt_tokens=prompt,
            candidates_tokens=candidates,
            thoughts_tokens=thoughts,
            total_tokens=prompt + candidates + thoughts,
            spent_gbp=session.totals.spent / NANO_PER_GBP,
            reserved_gbp=session.totals.reserved / NANO_PER_GBP,
            cap_gbp=session.cap / NANO_PER_GBP,
            remaining_gbp=max(0, remaining) / NANO_PER_GBP,
            global_spent_gbp=ledger.totals.spent / NANO_PER_GBP,
            global_cap_gbp=ledger.cap / NANO_PER_GBP,
            is_exceeded=any(limit.totals.spent >= limit.cap for limit in position.limits),
            client_id=split_session_key(session_key_str)[0],
            estimated_gbp=session.totals.estimated / NANO_PER_GBP,
            blocked_models=[
                f"{provider}/{model}"
                for provider, model in db.execute(
                    "SELECT DISTINCT provider, model FROM model_blocks"
                    " WHERE cleared_at IS NULL ORDER BY provider, model"
                )
            ],
            alert_threshold_pct=position.threshold_pct,
            alerts=[alert for _, alert in position.alerts()],
            **shared,
        )

    def _raise_alerts(
        self,
        db: sqlite3.Connection,
        session_key_str: str,
        now: float,
        position: _Position | None = None,
    ) -> list[tuple[BudgetStatus, BudgetAlert]]:
        """Record each alert now active that this period has not had at this
        threshold: a budget_alerts row and an audit entry, in the caller's
        transaction, so that neither is kept without the other. position: the
        session's, read after the write.
        """
        position = position or self._position(db, session_key_str, now)
        new: list[BudgetAlert] = []
        for limit, alert in position.alerts():
            inserted = db.execute(
                "INSERT OR IGNORE INTO budget_alerts (scope, target, window, period_key,"
                " threshold_pct, triggered_at) VALUES (?, ?, ?, ?, ?, ?)",
                (limit.scope, limit.target, limit.window, limit.period_key,
                 position.threshold_pct, now),
            ).rowcount
            if inserted == 1:
                _insert_entry(db, _alert_entry(limit, alert, now=now))
                new.append(alert)
        if not new:
            return []
        status = self._status(db, session_key_str, now, position)
        return [(status, alert) for alert in new]

    def _announce(self, session_key_str: str, raised: list[tuple[BudgetStatus, BudgetAlert]]) -> None:
        """After commit: log new alerts and keep them for take_new_alerts."""
        if not raised:
            return
        for _, alert in raised:
            try:
                logger.warning("budget alert: %s", alert_message(alert))
            except Exception:  # best effort: the ledger already holds it
                pass
        with self._new_alerts_lock:
            pending = self._new_alerts.pop(session_key_str, [])
            pending = (pending + raised)[-_PENDING_PER_SESSION:]
            self._new_alerts[session_key_str] = pending
            while len(self._new_alerts) > _PENDING_SESSIONS:
                self._new_alerts.popitem(last=False)

    def take_new_alerts(self, session_id: str) -> list[tuple[BudgetStatus, BudgetAlert]]:
        """The alerts this process newly raised for the session since the last
        call, each with the session's budget when it was raised. Never blocks.
        """
        with self._new_alerts_lock:
            return self._new_alerts.pop(session_id, [])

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
                "input_bound_tokens, output_bound_tokens, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    now,
                ),
            )
            raised = self._raise_alerts(db, session_id, now)
        self._announce(session_id, raised)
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
            now = time.time()  # once: every row and figure of this settlement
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
                _block_if_over(db, held, usage, reported, now)
                _insert_usage(db, held, reported, usage=usage, now=now)
                if charged > reported:
                    _insert_usage(db, held, charged - reported, estimated=True, now=now)
                    if charged > held.amount >= reported:
                        logger.warning(
                            "unconfirmed output takes a charge %.9f GBP above its reservation",
                            (charged - held.amount) / NANO_PER_GBP,
                        )
                _keep_written_off(db, held, now)
                estimated = charged > reported
            else:
                # NULL rates: made before schema v2. Charge what was reserved.
                charged, estimated = held.amount, True
                _insert_usage(db, held, 0, usage=usage, now=now)
                _insert_usage(db, held, held.amount, estimated=True, now=now)
            overshoot = max(0, reported - held.amount)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))
            position = self._position(db, held.session_id, now)
            raised = self._raise_alerts(db, held.session_id, now, position)
            budget = self._status(db, held.session_id, now, position)
        self._announce(held.session_id, raised)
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
            now = time.time()  # once: every row and figure of this settlement
            held = _find(db, reservation_id)
            if held is None:
                raise KeyError("unknown or already settled reservation")
            if held.measured:
                _insert_usage(db, held, held.measured, now=now)
            _insert_usage(db, held, held.amount - (held.measured or 0), estimated=True, now=now)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))
            position = self._position(db, held.session_id, now)
            raised = self._raise_alerts(db, held.session_id, now, position)
            budget = self._status(db, held.session_id, now, position)
        self._announce(held.session_id, raised)
        return CommitResult(cost_gbp=held.amount / NANO_PER_GBP, budget=budget, estimated=True)

    def record_unsettled(self, reservation_id: str, usage: TokenUsage) -> None:
        """For a commit that failed: keep the known cost in the reservation.

        Raises its amount to the cost if that is larger, and notes what the
        service reported. Does nothing if the reservation is gone.
        """
        with self._transaction() as db:
            now = time.time()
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
                _block_if_over(db, held, usage, reported, now)
            amount = max(held.amount, charged)
            measured = max(held.measured or 0, reported)
            db.execute(
                "UPDATE reservations SET amount_nano = ?, measured_nano = ? WHERE id = ?",
                (amount, measured or None, reservation_id),
            )
            raised = self._raise_alerts(db, held.session_id, now)
        self._announce(held.session_id, raised)
        logger.error(
            "kept an uncommitted cost in its reservation: reserved %.9f GBP, reported"
            " %.9f GBP, now counted %.9f GBP",
            held.amount / NANO_PER_GBP, reported / NANO_PER_GBP, amount / NANO_PER_GBP,
        )

    def release(self, reservation_id: str) -> None:
        """Only for a call that cannot be billed."""
        with self._transaction() as db:
            now = time.time()
            held = _find(db, reservation_id)
            if held is None:
                return
            if held.measured:
                _insert_usage(db, held, held.measured, now=now)
            _keep_written_off(db, held, now)
            db.execute("DELETE FROM reservations WHERE id = ?", (reservation_id,))

    def set_session_cap(self, session_id: str, cap_gbp: float) -> BudgetStatus:
        """Can only lower the cap."""
        _check_amount(cap_gbp)
        with self._transaction() as db:
            if cap_gbp > MAX_AMOUNT_NANO / NANO_PER_GBP:
                logger.warning("a session cap above the largest amount was lowered to it")
            now = time.time()
            current = self._position(db, session_id, now).limits[0].cap
            cap = min(amount_nano(cap_gbp, up=False), current)
            db.execute(
                "INSERT OR REPLACE INTO session_caps (session_id, cap_nano) VALUES (?, ?)",
                (session_id, cap),
            )
            return self._status(db, session_id, now)

    def reset(self, session_id: str) -> BudgetStatus:
        """Clear session spend and restore the default cap. Never resets global.

        For a client's session this also lowers the client's spend, so only an
        administrator may call it for another party (enforced by the routes, #33).
        Calls still in flight keep their reservations and are charged when they end.
        Expired reservations are cleared with the rest of the spend.

        Many rows are cleared in several transactions: see _clear.
        """
        def uncap(db: sqlite3.Connection) -> None:
            db.execute("DELETE FROM session_caps WHERE session_id = ?", (session_id,))

        return self._clear(
            "session_id", session_id, uncap,
            # A new generation of the session: its alerts may be raised again.
            alerts=("scope = 'session' AND target = ?", (session_id,)),
            result=lambda db: self._status(db, session_id, time.time()),
        )

    def reset_client(self, client_id: str) -> None:
        """Clear client's spend, summary rows and session caps; keep live reservations.

        Never alters global spend. Many rows are cleared in several transactions: see
        _clear.
        """
        # An exact prefix: LIKE would treat _ and % as wildcards and ignore case.
        prefix = f"{client_id}:"

        def uncap(db: sqlite3.Connection) -> None:
            db.execute(
                "DELETE FROM session_caps WHERE substr(session_id, 1, ?) = ?",
                (len(prefix), prefix),
            )

        self._clear(
            "client_id", client_id, uncap,
            # Its client and session alerts may be raised again; global ones not.
            alerts=(
                "(scope = 'client' AND target = ?"
                " OR scope = 'session' AND substr(target, 1, ?) = ?)",
                (client_id, len(prefix), prefix),
            ),
            result=lambda db: None,
        )

    def _clear(
        self,
        column: Literal["session_id", "client_id"],
        value: str,
        uncap: Callable[[sqlite3.Connection], None],
        *,
        alerts: tuple[str, tuple],
        result: Callable[[sqlite3.Connection], T],
    ) -> T:
        """Clear the spend of a session or a client. The last transaction also runs
        uncap(db) and forgets the budget_alerts rows that alerts selects (a condition
        and its parameters). Returns result(db), read at its end.

        Each transaction clears at most storage.BULK_BATCH_ROWS usage rows and waits up
        to the busy timeout for the write lock; calls get in between. Fewer rows than
        that are one transaction. Spend settled after the first one stays counted.
        Raises PartialReset if it fails with some rows cleared.
        """
        rows = high = last_alert = 0
        first = True
        raised: dict[str, list[tuple[BudgetStatus, BudgetAlert]]] = {}
        try:
            while True:
                with self._transaction() as db:
                    if first:
                        high = storage.newest_usage_id(db)
                        (last_alert,) = db.execute(
                            "SELECT COALESCE(MAX(rowid), 0) FROM budget_alerts"
                        ).fetchone()
                        # Before any row: one settled between two transactions keeps this.
                        db.execute(
                            f"UPDATE reservations SET cleared = 1 WHERE {column} = ?"
                            " AND expires_at <= ?",
                            (value, time.time()),
                        )
                    limit = storage.BULK_BATCH_ROWS
                    cleared = db.execute(
                        "UPDATE usage SET cleared = 1 WHERE id IN (SELECT id FROM usage"
                        f" WHERE {column} = ? AND cleared = 0 AND {storage.IN_THIS_RUN} LIMIT ?)",
                        (value, high, limit),
                    ).rowcount
                    if done := cleared < limit:
                        uncap(db)
                        where, values = alerts
                        found = db.execute(
                            "SELECT rowid, scope, target, window, period_key, threshold_pct,"
                            f" triggered_at FROM budget_alerts WHERE {where}", values,
                        ).fetchall()
                        db.execute(f"DELETE FROM budget_alerts WHERE {where}", values)
                        if not first:
                            during = {row[1:6]: row[6] for row in found if row[0] > last_alert}
                            raised = self._raise_kept_alerts(db, column, value, high, during)
                        returned = result(db)
                if done:
                    break
                first = False
                rows += cleared
                storage._bulk_pause()
        except Exception as exc:
            if first:
                raise  # nothing was committed
            logger.error(
                "a reset stopped after %d usage rows were cleared (%s): run it again to"
                " clear the rest", rows, type(exc).__name__,
            )
            raise PartialReset(rows) from exc
        for session, new in raised.items():
            self._announce(session, new)
        return returned

    def _raise_kept_alerts(
        self,
        db: sqlite3.Connection,
        column: Literal["session_id", "client_id"],
        value: str,
        high: int,
        during: dict[tuple, float],
    ) -> dict[str, list[tuple[BudgetStatus, BudgetAlert]]]:
        """At the end of a reset in several transactions: raise the alerts of the spend
        it kept, which came after usage row high. A call in between raised none if the
        alert was already recorded before the reset. during: the alerts recorded since
        the reset began (key: triggered_at); one still active is kept, not raised again.
        Returns what to announce for each session.
        """
        now = time.time()
        raised = {}
        # NOT INDEXED: by id. An index would lead through every row just cleared.
        sessions = db.execute(
            f"SELECT session_id FROM usage NOT INDEXED WHERE id > ? AND {column} = ?"
            " AND cleared = 0 UNION ALL"
            f" SELECT session_id FROM reservations WHERE {column} = ? AND cleared = 0",
            (high, value, value),
        ).fetchall()
        for (session,) in dict.fromkeys(sessions):
            position = self._position(db, session, now)
            for limit, _ in position.alerts():
                key = (limit.scope, limit.target, limit.window, limit.period_key,
                       position.threshold_pct)
                if key in during:
                    db.execute(
                        "INSERT OR IGNORE INTO budget_alerts (scope, target, window, period_key,"
                        " threshold_pct, triggered_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (*key, during[key]),
                    )
            raised[session] = self._raise_alerts(db, session, now, position)
        return raised

    def _write_limits(
        self,
        db: sqlite3.Connection,
        changes: list[tuple[str, tuple[str, str, str], int | None]],
        before: Limits,
        after_of: Callable[[], Limits],
        attribute: Callable[[str], str],
        updated_by: str | None,
        audit_session_id: str | None,
        reason_prefix: str = "",
    ) -> list[str]:
        """Set (or clear, on None) each budget_limits row. Returns what changed in
        force, as "name: old->new". With audit_session_id, the "budget limits"
        audit entry is written in the same transaction: if it fails, nothing changes.
        """
        now = time.time()
        for _, key, value in changes:
            if value is None:
                db.execute(
                    "DELETE FROM budget_limits WHERE scope = ? AND target = ? AND period = ?", key
                )
            else:
                db.execute(
                    "INSERT OR REPLACE INTO budget_limits (scope, target, period, cap_nano,"
                    " updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
                    (*key, value, now, updated_by),
                )
        after = after_of()
        summary = []
        for name, key, value in changes:
            old, new = getattr(before, attribute(name)), getattr(after, attribute(name))
            label = name.removesuffix("_cap_gbp")
            if key[0] == "alert":
                text = f"{label}: {old}->{new}"
            else:
                text = f"{label}: {_limit_gbp(old)}->{_limit_gbp(new)}"
            summary.append(text + (" (default)" if value is None else ""))
        if audit_session_id is not None:
            reason = "; ".join(reason_prefix + change for change in summary) or "no change"
            _insert_entry(db, audit.plain_entry(
                audit.new_request_id(), session_id=audit_session_id, source="web",
                label="budget limits", outcome="OK", reason=reason, now=now,
            ))
        return summary

    def set_budget_limits(
        self,
        changes: Mapping[str, float | int | None],
        *,
        updated_by: str | None = None,
        audit_session_id: str | None = None,
    ) -> list[str]:
        """Override the limits named in LIMIT_NAMES, or clear an override (None) to
        go back to the environment's value. Spend and history are untouched.
        Raises ValueError for an unknown name or a value out of range.
        audit_session_id: where to record the change, in the same transaction.
        """
        rows = []
        for name, value in changes.items():
            if name not in LIMIT_NAMES:
                raise ValueError(f"unknown limit: {name}")
            stored: int | None = None
            if value is not None and name == "alert_threshold_pct":
                stored = check_threshold_pct(value)
            elif value is not None:
                stored = amount_nano(check_cap_gbp(value, name), up=False)
            rows.append((name, LIMIT_NAMES[name], stored))
        attributes = {
            "global_daily_cap_gbp": "global_daily", "global_monthly_cap_gbp": "global_monthly",
            "client_daily_cap_gbp": "client_daily", "client_monthly_cap_gbp": "client_monthly",
            "session_cap_gbp": "session", "alert_threshold_pct": "threshold_pct",
        }
        settings = get_settings_without_secrets()
        with self._transaction() as db:
            before = _limits(db, settings, None)
            return self._write_limits(
                db, rows, before, lambda: _limits(db, settings, None),
                attributes.__getitem__, updated_by, audit_session_id,
            )

    def set_client_limits(
        self,
        client_id: str,
        changes: Mapping[str, float | None],
        *,
        updated_by: str | None = None,
        audit_session_id: str | None = None,
    ) -> list[str]:
        """One client's own daily_cap_gbp and monthly_cap_gbp, or None to clear it
        back to every client's default. audit_session_id: as for set_budget_limits.
        """
        if not client_id or ":" in client_id or client_id == "*":
            raise ValueError("invalid client")
        rows = []
        for name, value in changes.items():
            if name not in CLIENT_LIMIT_NAMES:
                raise ValueError(f"unknown limit: {name}")
            stored = None if value is None else amount_nano(check_cap_gbp(value, name), up=False)
            rows.append((name, ("client", client_id, CLIENT_LIMIT_NAMES[name]), stored))
        settings = get_settings_without_secrets()
        with self._transaction() as db:
            before = _limits(db, settings, client_id)
            return self._write_limits(
                db, rows, before, lambda: _limits(db, settings, client_id),
                lambda name: f"client_{CLIENT_LIMIT_NAMES[name]}", updated_by,
                audit_session_id, f"{client_id} ",
            )

    def get_budget_limits(self, client_ids: list[str] | None = None) -> dict[str, Any]:
        """The limits in force and whether an admin set them, with this period's
        global use, and for each named client its limits and use. For admins only.
        """
        settings = get_settings_without_secrets()
        with self._transaction("DEFERRED") as db:
            now = time.time()
            today, month = day_start(now), month_start(now)
            limits = _limits(db, settings, None)

            def source(name: str, of: Limits = limits) -> str:
                return "override" if name in of.overridden else "default"

            def window(
                cap: int, totals: _Totals | None, name: str, of: Limits = limits
            ) -> dict[str, Any]:
                found: dict[str, Any] = {
                    "cap_gbp": cap / NANO_PER_GBP, "source": source(name, of)
                }
                if totals is not None:
                    found |= {
                        "spent_gbp": totals.spent / NANO_PER_GBP,
                        "reserved_gbp": totals.reserved / NANO_PER_GBP,
                    }
                return found

            clients = []
            for client_id in client_ids or []:
                own = _limits(db, settings, client_id)
                clients.append({
                    "client": client_id,
                    **{
                        period: window(
                            cap, _totals(db, now, "client_id", client_id, since),
                            f"{client_id}:{period}", own,
                        )
                        for period, cap, since in (
                            ("daily", own.client_daily, today),
                            ("monthly", own.client_monthly, month),
                        )
                    },
                })
            return {
                "global": {
                    "daily": window(limits.global_daily, _totals(db, now, None, since=today),
                                    "global_daily_cap_gbp"),
                    "monthly": window(limits.global_monthly,
                                      _totals(db, now, None, since=month),
                                      "global_monthly_cap_gbp"),
                },
                "client_default": {
                    "daily": window(limits.client_daily, None, "client_daily_cap_gbp"),
                    "monthly": window(limits.client_monthly, None, "client_monthly_cap_gbp"),
                },
                "session": window(limits.session, None, "session_cap_gbp"),
                "alert_threshold_pct": limits.threshold_pct,
                "alert_threshold_source": source("alert_threshold_pct"),
                "clients": clients,
            }

    def record(self, entry: LedgerEntry) -> None:
        with self._transaction() as db:
            _insert_entry(db, entry)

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
        """Every client with usage, a reservation, an audit entry or a limit override, sorted."""
        with self._transaction("DEFERRED") as db:
            rows = db.execute(
                "SELECT client_id FROM usage WHERE client_id IS NOT NULL"
                " UNION SELECT client_id FROM reservations WHERE client_id IS NOT NULL"
                " UNION SELECT client_id FROM entries WHERE client_id IS NOT NULL"
                " UNION SELECT target AS client_id FROM budget_limits WHERE scope = 'client'"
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

    async def aset_budget_limits(
        self,
        changes: Mapping[str, float | int | None],
        *,
        updated_by: str | None = None,
        audit_session_id: str | None = None,
    ) -> list[str]:
        return await self._write(
            self.set_budget_limits, changes, updated_by=updated_by,
            audit_session_id=audit_session_id,
        )

    async def aset_client_limits(
        self,
        client_id: str,
        changes: Mapping[str, float | None],
        *,
        updated_by: str | None = None,
        audit_session_id: str | None = None,
    ) -> list[str]:
        return await self._write(
            self.set_client_limits, client_id, changes, updated_by=updated_by,
            audit_session_id=audit_session_id,
        )

    async def aget_budget_limits(self, client_ids: list[str] | None = None) -> dict[str, Any]:
        return await self._read(self.get_budget_limits, client_ids)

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
