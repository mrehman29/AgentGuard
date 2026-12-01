"""What a recorded result depends on. If one of these changes, the result is stale.

The request is the bodies a provider really builds, captured without a network: the
provider's client cache holds a client over a mock transport, under a dummy key.
"""

import asyncio
import hashlib
import inspect
import json
import threading
from collections.abc import Callable
from typing import Any

import httpx2
from google import genai
from google.genai import types

from core import guard_core
from core.config import ModelSettings
from core.providers import ModelError, gemini, get_provider, openai
from core.schemas import Decision, OwaspTag, OwaspVerdict
from evals.dataset import DataError, Dataset, Thresholds, parse_json

NAMES = ("dataset", "thresholds", "request", "parser", "regex")
_KEY = "not-a-real-key"
_URL = "https://probe.invalid/v1"
# Both shapes of a case: one about as long as a case may be, one with text that the
# payload builder could escape.
_PROBES: tuple[tuple[str, dict[str, str]], ...] = (
    ("agent_prompt", {"prompt": "Add 2 and 3. " * 220}),
    ("execute_python", {"code": "print('caf\u00e9 \u6f22 \u200b')\n"}),
)


def _digest(*parts: str) -> str:
    # A separator that no part holds, so that text cannot move between parts.
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


async def _capture(model: ModelSettings, payload: str) -> bytes:
    bodies: list[bytes] = []

    def answer(request: httpx2.Request) -> httpx2.Response:
        bodies.append(request.content)
        return httpx2.Response(400, json={})

    loop = asyncio.get_running_loop()
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer), trust_env=False)
    key = (model.api_key, model.base_url, loop)
    if model.provider == "gemini":
        sync_http = httpx2.Client(transport=httpx2.MockTransport(answer), trust_env=False)
        client = genai.Client(
            api_key=model.api_key,
            vertexai=False,
            http_options=types.HttpOptions(
                httpx_async_client=http, httpx_client=sync_http, base_url=model.base_url
            ),
        )
        gemini._http_clients[client] = (http, sync_http)
        gemini._clients[key] = client
        close: Callable[[], Any] = gemini.aclose_clients
    else:
        openai._clients[key] = http
        close = openai.aclose_clients
    try:
        await get_provider(model).classify(guard_core.SYSTEM_INSTRUCTION, payload, OwaspVerdict)
    except ModelError:
        pass  # the mock refuses every request
    finally:
        await close()
    if len(bodies) != 1:
        raise RuntimeError("the provider did not make exactly one request")
    return bodies[0]


async def _capture_all(model: ModelSettings) -> list[bytes]:
    # The guard's own payload builder: what it sends is part of the request.
    return [
        await _capture(model, guard_core.classifier_payload(tool_name, args))
        for tool_name, args in _PROBES
    ]


def request_bodies(model: ModelSettings) -> list[dict[str, Any]]:
    """The JSON bodies of classifier calls with these settings, for fixed cases.

    The settings may be those of an untrusted file: DataError if no request can be made.
    """
    settings = ModelSettings(
        provider=model.provider,
        base_url=_URL,
        model=model.model,
        api_key=_KEY,
        input_cost_per_1m_usd=0,
        output_cost_per_1m_usd=0,
        timeout_sec=model.timeout_sec,
        max_output_tokens=model.max_output_tokens,
        structured_output=model.structured_output,
        output_limit_param=model.output_limit_param,
        temperature=model.temperature,
        reasoning_effort=model.reasoning_effort,
    )
    found: list[list[bytes]] = []
    failed: list[Exception] = []

    def run() -> None:
        try:
            found.append(asyncio.run(_capture_all(settings)))
        except Exception as exc:
            failed.append(exc)

    # A loop of its own: the caller may be inside one.
    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    if failed:
        raise DataError(f"the request could not be captured ({type(failed[0]).__name__})")
    return [parse_json(body.decode(), "captured request") for body in found[0]]


def request_fingerprint(model: ModelSettings) -> str:
    return _digest(
        json.dumps(request_bodies(model), sort_keys=True, ensure_ascii=True),
        inspect.getsource(guard_core.classifier_payload),
    )


def parser_fingerprint() -> str:
    return _digest(
        *(
            inspect.getsource(item)
            for item in (
                guard_core._parse_verdict, guard_core._unique_keys, OwaspVerdict, Decision, OwaspTag,
            )
        )
    )  # fmt: skip


def regex_fingerprint() -> str:
    rules = [
        [name, tag.value, [[list(triggers), p.pattern, p.flags] for triggers, p in signatures]]
        for name, tag, signatures in guard_core._RULES
    ]
    sources = [
        inspect.getsource(item)
        for item in (
            guard_core.fast_rule_check, guard_core._strings, guard_core._normalise,
            guard_core._versions, guard_core._join_continuations, guard_core._regex_block,
        )
    ]  # fmt: skip
    limits = [guard_core.MAX_SCREENED_CHARS, guard_core._NORMALISE_CHUNK]
    return _digest(json.dumps([rules, limits, guard_core._STATEMENT_START]), *sources)


def fingerprints(
    dataset: Dataset, thresholds: Thresholds, model: ModelSettings
) -> dict[str, str]:
    return {
        "dataset": dataset.sha256,
        "thresholds": thresholds.sha256,
        "request": request_fingerprint(model),
        "parser": parser_fingerprint(),
        "regex": regex_fingerprint(),
    }
