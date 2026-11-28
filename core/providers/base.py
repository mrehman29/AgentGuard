"""The interface every model provider implements.

A provider makes one request per call, with no retries and no redirects, and runs
no tool. The caller sets the time limit, judges the output and settles the budget
reservation. Every text and schema a provider puts in a request must be counted by
its input bound.
"""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from core.config import ModelSettings
from core.schemas import TokenUsage


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema of an object


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class ModelReply:
    """A billed reply. Output that cannot be used has no text and no tool call.

    usage.candidates_tokens excludes reasoning tokens, which go in
    usage.thoughts_tokens: output is charged as the sum of the two.
    """

    usage: TokenUsage
    text: str | None = None
    tool_call: ToolCall | None = None
    finished: bool = False  # the model stopped normally


# Above any real token count, and far below what would break the cost or the ledger.
MAX_TOKEN_COUNT = 10**9


class ModelError(Exception):
    """A call that gave no usable reply.

    billable is False only where the service cannot have billed anything: the
    caller then releases the reservation, and otherwise charges it.

    Holds only an error type, a numeric code and a status name, so it is safe to
    log: never a message, which could echo the request or the key.
    """

    def __init__(
        self, kind: str, code: object = None, status: object = None, *, billable: bool = True
    ) -> None:
        self.billable = billable
        self.kind = kind if re.fullmatch(r"\w{1,64}", kind) else "Error"
        self.code = code if isinstance(code, int) else None
        safe = isinstance(status, str) and re.fullmatch(r"[A-Za-z_ ]{1,64}", status)
        self.status = status if safe else None
        parts = [self.kind]
        if code is not None or status is not None:
            parts += [
                f"code={'unknown' if self.code is None else self.code}",
                f"status={self.status or 'unknown'}",
            ]
        super().__init__(" ".join(parts))


class ModelProvider(ABC):
    """Both operations raise ModelError, or TimeoutError, and let cancellation through.

    A reply without token usage is ModelError("MissingUsage"), and one with
    impossible numbers ModelError("InvalidUsage"); both are billable. A failure
    before the request is sent is not. Once usage is known, return a
    ModelReply even if the output is unusable, so that the call is charged, with
    nothing awaited between reading the response and returning.
    """

    def __init__(self, model: ModelSettings) -> None:
        self.model = model

    def _input_bound(self, *texts: str) -> int:
        """The bound on all the text of a request, plus the configured allowance
        for what the service adds around it.
        """
        from core import metering  # which imports this module

        return self.model.reserve_input_tokens + sum(map(metering.text_bound, texts))

    @abstractmethod
    def classify_input_bound(self, system: str, payload: str, schema: type[BaseModel]) -> int:
        """At most how many input tokens this classify call is billed."""

    @abstractmethod
    def agent_input_bound(self, system: str, prompt: str, tools: list[ToolSpec]) -> int:
        """At most how many input tokens this agent turn is billed."""

    @abstractmethod
    async def classify(self, system: str, payload: str, schema: type[BaseModel]) -> ModelReply:
        """Ask for JSON matching schema, in text. The caller validates it.

        A provider without a JSON Schema mode may use a JSON object mode and
        describe the schema in its instructions.
        """

    @abstractmethod
    async def agent_turn(self, system: str, prompt: str, tools: list[ToolSpec]) -> ModelReply:
        """One turn: a tool call (the first, if several), or else text. Nothing is run."""
