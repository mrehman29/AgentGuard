"""Model providers, chosen by the provider setting of a role."""

from core.config import ModelSettings
from core.providers.base import ModelError, ModelProvider, ModelReply, ToolCall, ToolSpec
from core.providers.gemini import GeminiProvider, aclose_clients as _aclose_gemini
from core.providers.openai import OpenAIProvider, aclose_clients as _aclose_openai

# Keys must match core.config.PROVIDER_NAMES.
PROVIDERS: dict[str, type[ModelProvider]] = {
    "gemini": GeminiProvider,
    "openai": OpenAIProvider,
}

__all__ = [
    "PROVIDERS",
    "ModelError",
    "ModelProvider",
    "ModelReply",
    "ToolCall",
    "ToolSpec",
    "aclose_clients",
    "get_provider",
]


def get_provider(model: ModelSettings) -> ModelProvider:
    return PROVIDERS[model.provider](model)


async def aclose_clients() -> None:
    """Close all cached HTTP clients for the current event loop."""
    await _aclose_gemini()
    await _aclose_openai()
