"""Any service that speaks the OpenAI Chat Completions API. No SDK."""

import json
import logging
from typing import Any
from urllib.parse import urlsplit

import httpx2
from pydantic import BaseModel

from core import secrets
from core.config import is_loopback
from core.providers import transport
from core.providers.base import (
    MAX_TOKEN_COUNT,
    ModelError,
    ModelProvider,
    ModelReply,
    ToolCall,
    ToolSpec,
)
from core.schemas import TokenUsage

logger = logging.getLogger(__name__)

# A shorter key is a placeholder, which ordinary text could contain.
MIN_ECHO_KEY_CHARS = 8
_SCHEMA_INSTRUCTION = "Reply with only a JSON object matching this JSON Schema:"
# FLAG, so that a model which copies the example does not allow the action.
_EXAMPLE = (
    '{"decision":"FLAG","risk_score":50,"owasp_tag":"LLM06: Excessive Agency",'
    '"reason":"One short sentence."}'
)

_clients: dict = {}


def _client(api_key: str, base_url: str) -> httpx2.AsyncClient:
    # Nothing for this machine goes through a proxy, over http or https.
    local = is_loopback(urlsplit(base_url).hostname or "")
    return transport.cached(
        _clients,
        api_key,
        base_url,
        lambda: transport.new_client(base_url, use_env_proxy=not local),
    )


async def aclose_clients() -> None:
    await transport.aclose_cache(_clients, lambda c: c.aclose())


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _closed(schema: dict[str, Any]) -> dict[str, Any]:
    """The schema with no other properties allowed in any object."""
    result = dict(schema)
    if result.get("type") == "object":
        result["additionalProperties"] = False
    for keyword in ("properties", "$defs"):
        if keyword in result:
            result[keyword] = {name: _closed(value) for name, value in result[keyword].items()}
    if "items" in result:
        result["items"] = _closed(result["items"])
    if "anyOf" in result:
        result["anyOf"] = [_closed(value) for value in result["anyOf"]]
    return result


def _verdict_schema(schema: type[BaseModel]) -> dict[str, Any]:
    result = _closed(schema.model_json_schema())
    # A note for developers about another provider.
    result.pop("description", None)
    return result


def _instruction(schema: type[BaseModel]) -> str:
    """What JSON object mode adds to the system message."""
    return (
        f"\n\n{_SCHEMA_INSTRUCTION}\n{_dumps(_verdict_schema(schema))}"
        f"\nExample JSON:\n{_EXAMPLE}"
    )


def _message(data: dict[str, Any]) -> dict[str, Any] | None:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return None
    message = choices[0].get("message")
    return message if isinstance(message, dict) else None


def _has_output(message: dict[str, Any] | None) -> bool:
    if message is None:
        return False
    content, calls = message.get("content"), message.get("tool_calls")
    return (isinstance(content, str) and content != "") or (
        isinstance(calls, list) and calls != []
    )


def _count(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MAX_TOKEN_COUNT:
        raise ModelError("InvalidUsage")
    return value


def _usage(usage: Any, has_output: bool) -> TokenUsage:
    """Token counts, with reasoning counted once whether or not the service
    includes it in completion_tokens.
    """
    if usage is None:
        raise ModelError("MissingUsage")
    if not isinstance(usage, dict):
        raise ModelError("InvalidUsage")
    if usage.get("prompt_tokens") is None or usage.get("completion_tokens") is None:
        raise ModelError("MissingUsage")
    prompt = _count(usage["prompt_tokens"])
    completion = _count(usage["completion_tokens"])
    total = usage.get("total_tokens")
    if total is not None:
        total = _count(total)
    details = usage.get("completion_tokens_details")
    if details is None:
        details = {}
    if not isinstance(details, dict):
        raise ModelError("InvalidUsage")
    reasoning = details.get("reasoning_tokens")
    reasoning = 0 if reasoning is None else _count(reasoning)

    output = completion if total is None else max(completion, total - prompt)
    if reasoning > output:
        output = completion + reasoning
    if prompt == 0 or (has_output and output == 0):
        raise ModelError("InvalidUsage")
    # With no total, reasoning within the completion count may also be on top of it.
    unconfirmed = reasoning if total is None and 0 < reasoning <= completion else 0
    if unconfirmed:
        logger.warning(
            "usage has no total_tokens: %d reasoning tokens are also charged as an estimate",
            unconfirmed,
        )
    return TokenUsage(
        prompt_tokens=prompt,
        candidates_tokens=output - reasoning,
        thoughts_tokens=reasoning,
        unconfirmed_output_tokens=unconfirmed,
    )


def _holds(value: Any, key: str) -> bool:
    """Whether any string in decoded JSON, keys included, contains the key."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if key in item:
                return True
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item)
            stack.extend(item.values())
    return False


def _decoded_holds(text: str, key: str) -> bool:
    try:
        # Pairs, not dicts, so that a repeated key hides no value.
        value = json.loads(text, object_pairs_hook=list)
    except ValueError:
        return False  # not JSON: the caller checks the raw text
    return _holds(value, key)


def _reply(
    data: dict[str, Any], usage: TokenUsage, key: str, classifying: bool
) -> ModelReply:
    """The output of a billed reply. Anything doubtful gives no text and no call."""
    unusable = ModelReply(usage)
    message = _message(data)
    if message is None:
        return unusable
    if message.get("refusal") not in (None, ""):
        return unusable
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        return unusable
    echo_checked = len(key) >= MIN_ECHO_KEY_CHARS
    if echo_checked and content is not None and key in content:
        return unusable
    finish = data["choices"][0].get("finish_reason")

    # Tool calls are decided before text, and a bad one is never read as text.
    calls = message.get("tool_calls")
    if calls is not None and calls != []:
        if classifying or not isinstance(calls, list) or not isinstance(calls[0], dict):
            return unusable
        function = calls[0].get("function")
        if not isinstance(function, dict):
            return unusable
        name, arguments = function.get("name"), function.get("arguments")
        if not isinstance(name, str) or not name.strip() or not isinstance(arguments, str):
            return unusable
        args = json.loads(arguments)
        if not isinstance(args, dict):
            return unusable
        if echo_checked and (key in name or _decoded_holds(arguments, key)):
            return unusable
        return ModelReply(
            usage, tool_call=ToolCall(name, args), finished=finish in ("tool_calls", "stop")
        )

    if content is None:
        return unusable
    # A verdict is JSON inside a string, where escapes could spell the key.
    if echo_checked and classifying and _decoded_holds(content, key):
        return unusable
    return ModelReply(usage, text=content, finished=finish == "stop")


def _wanted_schema(schema: type[BaseModel]) -> dict[str, Any]:
    """What JSON schema mode sends."""
    return {"name": schema.__name__, "strict": True, "schema": _verdict_schema(schema)}


def _declared(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.parameters,
            },
        }
        for tool in tools
    ]


class OpenAIProvider(ModelProvider):
    def classify_input_bound(self, system: str, payload: str, schema: type[BaseModel]) -> int:
        if self.model.structured_output == "json_object":
            added = _instruction(schema)
        else:
            added = _dumps(_wanted_schema(schema))
        return self._input_bound(system, payload, added)

    def agent_input_bound(self, system: str, prompt: str, tools: list[ToolSpec]) -> int:
        return self._input_bound(system, prompt, _dumps(_declared(tools)))

    async def classify(self, system: str, payload: str, schema: type[BaseModel]) -> ModelReply:
        def request() -> tuple[str, dict[str, Any]]:
            if self.model.structured_output == "json_object":
                return system + _instruction(schema), {"response_format": {"type": "json_object"}}
            wanted = _wanted_schema(schema)
            return system, {"response_format": {"type": "json_schema", "json_schema": wanted}}

        return await self._complete(payload, request, classifying=True)

    async def agent_turn(self, system: str, prompt: str, tools: list[ToolSpec]) -> ModelReply:
        def request() -> tuple[str, dict[str, Any]]:
            return system, {"tools": _declared(tools)}

        return await self._complete(prompt, request, classifying=False)

    async def _complete(self, user: str, request: Any, classifying: bool) -> ModelReply:
        """One request. Nothing is awaited after the response arrives."""
        model = self.model
        if not model.api_key and not model.no_api_key:
            raise ModelError("MissingApiKey", billable=False)
        try:
            system, extra = request()
            body: dict[str, Any] = {
                "model": model.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                model.output_limit_param: model.max_output_tokens,
                **extra,
            }
            if model.temperature is not None:
                body["temperature"] = model.temperature
            if model.reasoning_effort is not None:
                body["reasoning_effort"] = model.reasoning_effort
            headers = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
            key = "" if model.no_api_key else model.api_key
            if key:
                headers["Authorization"] = f"Bearer {key}"
            client = _client(key, model.base_url)
            url = f"{model.base_url.rstrip('/')}/chat/completions"
            content = _dumps(body).encode()
        except Exception as exc:  # nothing was sent
            # The type only: a message could echo the request or the key.
            raise ModelError(type(exc).__name__, billable=False) from None
        try:
            response = await client.post(url, content=content, headers=headers)
        except TimeoutError:
            raise
        except Exception as exc:
            raise ModelError(type(exc).__name__, billable=transport.may_be_billed(exc)) from None
        # The body of a failed reply is not read: the server controls that text.
        if response.status_code != 200:
            if response.status_code in (401, 403):
                # The key may have been rotated. The next request's settings fetch it again.
                secrets.invalidate_by_value(model.api_key)
            raise ModelError(
                "HTTPStatus",
                response.status_code,
                billable=transport.status_may_be_billed(response.status_code),
            )
        try:
            data = json.loads(response.content)
            if not isinstance(data, dict):
                raise ModelError("BadResponse")
            usage = _usage(data.get("usage"), _has_output(_message(data)))
        except ModelError:
            raise
        except Exception:
            raise ModelError("BadResponse") from None

        # From here the call is charged.
        output = usage.candidates_tokens + usage.thoughts_tokens
        if output > model.max_output_tokens:
            logger.warning(
                "reply refused: %d output tokens exceed the limit of %d; check this role's"
                " MAX_OUTPUT_TOKENS and OUTPUT_LIMIT_PARAM",
                output,
                model.max_output_tokens,
            )
            return ModelReply(usage)
        try:
            return _reply(data, usage, key, classifying)
        except Exception:
            return ModelReply(usage)
