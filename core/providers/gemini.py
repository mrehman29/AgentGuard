"""Gemini through google-genai. No other product module imports the SDK."""

import asyncio
import json
import os
from typing import Any
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

import httpx2
from google import genai
from google.genai import errors, types
from pydantic import BaseModel

from core import secrets
from core.providers import transport
from core.providers.base import (
    MAX_TOKEN_COUNT,
    ModelError,
    ModelProvider,
    ModelReply,
    ToolCall,
    ToolSpec,
)
from core.providers.transport import MAX_CLIENTS  # noqa: F401 (the cache bound)
from core.schemas import TokenUsage

_SCHEMA_KEYWORDS = {"type", "description", "properties", "required"}

_clients: dict[tuple[str, str, asyncio.AbstractEventLoop], genai.Client] = {}
# The SDK does not close HTTP clients it was given, so they are kept to be closed here.
_http_clients: WeakKeyDictionary[genai.Client, tuple[httpx2.AsyncClient, httpx2.Client]] = (
    WeakKeyDictionary()
)


def _new_client(api_key: str, base_url: str) -> genai.Client:
    # Our own clients, of the SDK's default library: the SDK's would follow
    # redirects. Plain http is only allowed to this machine, so no proxy variable
    # may affect it.
    local = urlsplit(base_url).scheme == "http"
    async_http = transport.new_client(base_url, use_env_proxy=not local)
    # Not used for model calls. Passed so that the SDK builds none of its own.
    sync_http = httpx2.Client(follow_redirects=False, timeout=None, trust_env=False)
    options: dict[str, Any] = {"httpx_async_client": async_http, "httpx_client": sync_http}
    if base_url:
        options["base_url"] = base_url
    # vertexai=False: the environment must not send the key to another service.
    client = genai.Client(
        api_key=api_key, vertexai=False, http_options=types.HttpOptions(**options)
    )
    _http_clients[client] = (async_http, sync_http)
    return client


def _client(api_key: str, base_url: str) -> genai.Client:
    """A reused client. No retries."""
    # The variable the SDK would read itself; config has checked it.
    url = base_url or os.environ.get("GOOGLE_GEMINI_BASE_URL", "")
    return transport.cached(_clients, api_key, url, lambda: _new_client(api_key, url))


async def _close_gemini_client(client: genai.Client) -> None:
    async_http, sync_http = _http_clients.pop(client)
    try:
        await async_http.aclose()
    finally:
        sync_http.close()
        try:
            await client.aio.aclose()
        finally:
            client.close()


async def aclose_clients() -> None:
    await transport.aclose_cache(_clients, _close_gemini_client)


def _count(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MAX_TOKEN_COUNT:
        raise ModelError("InvalidUsage")
    return value


def _has_output(response: Any) -> bool:
    """Whether any text or function call came back. True if that cannot be told."""
    try:
        return any(
            part.text or part.function_call
            for candidate in response.candidates or []
            if candidate.content is not None
            for part in candidate.content.parts or []
        )
    except Exception:
        return True


def _usage(response: Any) -> TokenUsage:
    """Token counts. Output is the larger of its own counts and total less prompt."""
    usage = getattr(response, "usage_metadata", None)
    if usage is None or usage.prompt_token_count is None:
        raise ModelError("MissingUsage")
    prompt = _count(usage.prompt_token_count)
    # Gemini's candidate count already excludes thought tokens.
    candidates = _count(usage.candidates_token_count or 0)
    thoughts = _count(usage.thoughts_token_count or 0)
    if usage.total_token_count is not None:
        candidates += max(0, _count(usage.total_token_count) - prompt - candidates - thoughts)
    if prompt == 0 or (candidates + thoughts == 0 and _has_output(response)):
        raise ModelError("InvalidUsage")
    return TokenUsage(
        prompt_tokens=prompt, candidates_tokens=candidates, thoughts_tokens=thoughts
    )


def _finished(response: Any) -> bool:
    candidates = response.candidates
    return bool(candidates) and candidates[0].finish_reason == types.FinishReason.STOP


def _schema(schema: dict[str, Any]) -> types.Schema:
    """The subset of JSON Schema that tool parameters use. Anything else is refused."""
    if set(schema) - _SCHEMA_KEYWORDS:
        raise ValueError("unsupported keyword in a tool schema")
    properties = schema.get("properties")
    return types.Schema(
        type=types.Type(schema["type"].upper()),
        description=schema.get("description"),
        properties=None
        if properties is None
        else {name: _schema(value) for name, value in properties.items()},
        required=schema.get("required"),
    )


def _error(exc: Exception) -> ModelError:
    """What a failed request means for the caller, including whether it is billed."""
    if isinstance(exc, errors.APIError):
        # The status of the response itself: the body's code is the server's text.
        status = getattr(exc.response, "status_code", None)
        raw_code = exc.code
        code = raw_code if isinstance(raw_code, int) else (status if isinstance(status, int) else None)
        return ModelError(
            type(exc).__name__, code, exc.status,
            billable=transport.status_may_be_billed(status),
        )
    return ModelError(type(exc).__name__, billable=transport.may_be_billed(exc))


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class GeminiProvider(ModelProvider):
    def classify_input_bound(self, system: str, payload: str, schema: type[BaseModel]) -> int:
        # The SDK sends the schema in its own form, which is no longer than this.
        return self._input_bound(system, payload, _compact(schema.model_json_schema()))

    def agent_input_bound(self, system: str, prompt: str, tools: list[ToolSpec]) -> int:
        declarations = [
            _compact(
                {"name": t.name, "description": t.description, "parameters": t.parameters}
            )
            for t in tools
        ]
        return self._input_bound(system, prompt, *declarations)

    async def classify(self, system: str, payload: str, schema: type[BaseModel]) -> ModelReply:
        response, usage = await self._generate(
            payload,
            lambda: types.GenerateContentConfig(
                system_instruction=system,
                response_mime_type="application/json",
                response_schema=schema,
                thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.MINIMAL),
                # Includes thought tokens, so output cannot cost more than reserved.
                max_output_tokens=self.model.max_output_tokens,
            ),
        )
        try:
            return ModelReply(usage, text=response.text or "", finished=_finished(response))
        except Exception:
            return ModelReply(usage)

    async def agent_turn(self, system: str, prompt: str, tools: list[ToolSpec]) -> ModelReply:
        def config() -> types.GenerateContentConfig:
            declarations = [
                types.FunctionDeclaration(
                    name=tool.name,
                    description=tool.description,
                    parameters=_schema(tool.parameters),
                )
                for tool in tools
            ]
            return types.GenerateContentConfig(
                tools=[types.Tool(function_declarations=declarations)],
                automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
                temperature=0.0,
                max_output_tokens=self.model.max_output_tokens,
                system_instruction=system,
            )

        response, usage = await self._generate(prompt, config)
        try:
            finished = _finished(response)
            if response.function_calls:
                call = response.function_calls[0]
                tool_call = ToolCall(call.name, dict(call.args or {}))
                return ModelReply(usage, tool_call=tool_call, finished=finished)
            return ModelReply(usage, text=response.text or "", finished=finished)
        except Exception:
            return ModelReply(usage)

    async def _generate(self, contents: str, config: Any) -> tuple[Any, TokenUsage]:
        """One request. Nothing is awaited after the response arrives."""
        # Without this the SDK would look for a key of its own in the environment.
        if not self.model.api_key:
            raise ModelError("MissingApiKey", billable=False)
        try:
            client = _client(self.model.api_key, self.model.base_url)
            settings = config()
        except Exception as exc:  # nothing was sent
            raise ModelError(type(exc).__name__, billable=False) from None
        try:
            response = await client.aio.models.generate_content(
                model=self.model.model, contents=contents, config=settings
            )
            return response, _usage(response)
        except (TimeoutError, ModelError):
            raise
        except Exception as exc:
            if isinstance(exc, errors.APIError) and exc.code in (401, 403):
                # The key may have been rotated. The next request's settings fetch it again.
                secrets.invalidate_by_value(self.model.api_key)
            raise _error(exc) from None
