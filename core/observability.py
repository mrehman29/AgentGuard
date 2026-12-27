"""Lightweight observability helpers: request IDs and in-memory metrics (#43)."""

from __future__ import annotations

from collections import Counter
from contextvars import ContextVar
import re
import threading
from typing import Any
from uuid import uuid4

request_id_var: ContextVar[str] = ContextVar("agentguard_request_id", default="-")

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def sanitize_request_id(value: str | None) -> str:
    """Return a safe inbound request ID or generate a fresh one."""
    if value and _SAFE_REQUEST_ID.match(value):
        return value
    return uuid4().hex


class MetricsRegistry:
    """Thread-safe in-memory counters for decisions, latency, errors, spend, and sandbox."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._decisions: Counter[str] = Counter()
        self._model_errors: int = 0
        self._sandbox_outcomes: Counter[str] = Counter()
        self._latency_ms_sum: float = 0.0
        self._latency_ms_count: int = 0
        self._spend_nano: int = 0

    def record_decision(self, decision: str, latency_ms: float = 0.0) -> None:
        with self._lock:
            self._decisions[decision.upper()] += 1
            if latency_ms >= 0:
                self._latency_ms_sum += latency_ms
                self._latency_ms_count += 1

    def record_model_error(self) -> None:
        with self._lock:
            self._model_errors += 1

    def record_sandbox_outcome(self, outcome: str) -> None:
        with self._lock:
            self._sandbox_outcomes[outcome.lower()] += 1

    def record_spend_nano(self, amount_nano: int) -> None:
        if amount_nano <= 0:
            return
        with self._lock:
            self._spend_nano += amount_nano

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "decisions": dict(self._decisions),
                "model_errors": self._model_errors,
                "sandbox_outcomes": dict(self._sandbox_outcomes),
                "latency_ms_sum": round(self._latency_ms_sum, 3),
                "latency_ms_count": self._latency_ms_count,
                "spend_nano": self._spend_nano,
            }

    def render_prometheus(self) -> str:
        snap = self.snapshot()
        lines = [
            "# HELP agentguard_decisions_total Guard verdicts by decision.",
            "# TYPE agentguard_decisions_total counter",
        ]
        for key, value in sorted(snap["decisions"].items()):
            lines.append(f'agentguard_decisions_total{{decision="{key}"}} {value}')
        lines += [
            "# HELP agentguard_model_errors_total Classifier/model errors.",
            "# TYPE agentguard_model_errors_total counter",
            f'agentguard_model_errors_total {snap["model_errors"]}',
            "# HELP agentguard_sandbox_outcomes_total Sandbox execution outcomes.",
            "# TYPE agentguard_sandbox_outcomes_total counter",
        ]
        for key, value in sorted(snap["sandbox_outcomes"].items()):
            lines.append(f'agentguard_sandbox_outcomes_total{{outcome="{key}"}} {value}')
        lines += [
            "# HELP agentguard_guard_latency_ms_sum Cumulative guard latency in ms.",
            "# TYPE agentguard_guard_latency_ms_sum counter",
            f'agentguard_guard_latency_ms_sum {snap["latency_ms_sum"]}',
            "# HELP agentguard_guard_latency_ms_count Count of recorded guard latencies.",
            "# TYPE agentguard_guard_latency_ms_count counter",
            f'agentguard_guard_latency_ms_count {snap["latency_ms_count"]}',
            "# HELP agentguard_spend_nano_total Cumulative recorded spend in nano-GBP.",
            "# TYPE agentguard_spend_nano_total counter",
            f'agentguard_spend_nano_total {snap["spend_nano"]}',
        ]
        return "\n".join(lines) + "\n"

    def reset(self) -> None:
        with self._lock:
            self._decisions.clear()
            self._model_errors = 0
            self._sandbox_outcomes.clear()
            self._latency_ms_sum = 0.0
            self._latency_ms_count = 0
            self._spend_nano = 0


metrics = MetricsRegistry()
