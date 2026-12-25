"""Settings read from the environment and the project .env file (or the file ENV_FILE_PATH names).

Every estimate (rates, caps, timeouts, reserve sizes) comes from here.
"""

import asyncio
import io
import ipaddress
import logging
import math
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from fractions import Fraction
from functools import partial
from pathlib import Path
from typing import Literal, cast
from urllib.parse import urlsplit

from dotenv import dotenv_values

from core import secrets
from core.model_settings import ModelProfile, ModelSettingsStoreError, load_store
from core.schemas import ModelRates
from core.secrets import ConfigError

logger = logging.getLogger(__name__)

# Money is held in whole nano-pounds. No amount may exceed this (1,000,000 GBP),
# so that adding thousands of them still fits SQLite's integers.
NANO_PER_GBP = 10**9
MAX_AMOUNT_NANO = 10**15
_clamped: set[str] = set()

# How long a console session may last: from 6 minutes to 30 days.
MIN_SESSION_HOURS = 0.1
MAX_SESSION_HOURS = 720
# What SQLite and the ledger keep beside a database, added to its name.
SIDE_FILES = ("-wal", "-shm", "-journal", ".lock", ".prune.lock")

DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "testserver", "*.localhost")
DEFAULT_MCP_ALLOWED_HOSTS: tuple[str, ...] = (
    "127.0.0.1",
    "127.0.0.1:*",
    "localhost",
    "localhost:*",
    "testserver",
    "testserver:*",
)
DEFAULT_ALLOWED_ORIGINS: tuple[str, ...] = (
    "http://127.0.0.1",
    "http://127.0.0.1:*",
    "http://localhost",
    "http://localhost:*",
    "http://testserver",
    "http://testserver:*",
    "https://127.0.0.1",
    "https://127.0.0.1:*",
    "https://localhost",
    "https://localhost:*",
    "https://testserver",
    "https://testserver:*",
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# Names another settings file, read in place of the project .env. Only from the process
# environment: a line in the file itself cannot redirect it.
ENV_FILE_VARIABLE = "ENV_FILE_PATH"
PROVIDER_NAMES = ("gemini", "openai")
# Per role, for the openai provider only.
OPENAI_SETTINGS = (
    "STRUCTURED_OUTPUT",
    "OUTPUT_LIMIT_PARAM",
    "TEMPERATURE",
    "REASONING_EFFORT",
    "NO_API_KEY",
    "FREE_MODEL",
)
STRUCTURED_OUTPUTS = ("json_schema", "json_object")
OUTPUT_LIMIT_PARAMS = ("max_completion_tokens", "max_tokens")


@dataclass(frozen=True)
class ModelSettings:
    """The model of one role. Rates are estimates in US dollars."""

    provider: str
    base_url: str  # empty: the provider's default
    model: str
    api_key: str = field(repr=False)
    input_cost_per_1m_usd: float
    output_cost_per_1m_usd: float
    timeout_sec: float
    max_output_tokens: int  # also the output size reserved before a call
    structured_output: str = "json_schema"
    output_limit_param: str = "max_completion_tokens"
    temperature: float | None = 0.0  # None: not sent
    reasoning_effort: str | None = None  # None: not sent
    no_api_key: bool = False  # a loopback service that takes no key
    free: bool = False  # declared to cost nothing: both rates are zero
    # Input reserved on top of the bound on all text sent: the service's framing.
    reserve_input_tokens: int = 610


@dataclass(frozen=True)
class Settings:
    classifier: ModelSettings
    agent: ModelSettings
    usd_to_gbp: float
    session_budget_cap_gbp: float
    global_budget_cap_gbp: float
    sandbox_provider: str
    sandbox_docker_image: str
    cloudrun_sandbox_url: str
    sandbox_docker_host: str  # empty: the docker client's own default
    sandbox_docker_runtime: str  # empty: the daemon's default
    sandbox_require_rootless: bool
    sandbox_runtime_limits_verified: bool
    sqlite_db_path: Path
    budget_reserve_input_tokens: int
    preset3_session_cap_gbp: float
    preset3_max_steps: int
    ledger_retention_days: int = 0
    audit_store_input: bool = False
    client_budget_cap_gbp: float = 0.10
    # Budget periods (#39): UTC days and months. The daily values are also the
    # global_budget_cap_gbp and client_budget_cap_gbp above.
    global_monthly_budget_cap_gbp: float = 5.00
    client_monthly_budget_cap_gbp: float = 1.00
    budget_alert_threshold_pct: int = 80  # 0: no alerts
    auth_mode: str = "required"
    auth_db_path: Path = PROJECT_ROOT / "data" / "auth.db"
    console_session_hours: float = 12.0
    limits_db_path: Path = PROJECT_ROOT / "data" / "limits.db"
    rate_limit_rpm: int = 60
    rate_limit_burst: int = 10
    max_concurrent_runs_per_client: int = 2
    run_lease_ttl_sec: float = 300.0
    sandbox_max_containers: int = 4
    sandbox_slot_wait_sec: float = 30.0
    max_request_body_bytes: int = 262_144
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS
    mcp_allowed_hosts: tuple[str, ...] = DEFAULT_MCP_ALLOWED_HOSTS
    mcp_allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS
    hosts_explicit: bool = False
    origins_explicit: bool = False
    model_settings_path: Path = field(default_factory=lambda: _default_model_settings_path())
    model_max_retries: int = 2
    model_retry_backoff_sec: float = 0.5
    classifier_fallback: ModelSettings | None = None
    agent_fallback: ModelSettings | None = None
    secret_cache_ttl_sec: float = secrets.DEFAULT_CACHE_TTL_SEC
    secret_permissions_mode: str = secrets.PERMISSIONS_MODES[0]
    output_screening_mode: Literal["off", "regex", "full"] = "regex"
    output_redact_secrets: bool = True
    output_block_on_flag: bool = False

    def rates_for(self, model: ModelSettings) -> ModelRates:
        """What prices a call to model. Capture it once, before reserving."""
        return ModelRates(
            provider=model.provider,
            model=model.model,
            input_cost_per_1m_usd=model.input_cost_per_1m_usd,
            output_cost_per_1m_usd=model.output_cost_per_1m_usd,
            usd_to_gbp=self.usd_to_gbp,
            free=model.free,
        )


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_loopback_host_entry(host: str) -> bool:
    """True only for localhost, *.localhost, or a loopback IP (127.0.0.0/8, ::1)."""
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _format_host(hostname: str) -> str:
    return f"[{hostname}]" if ":" in hostname else hostname


def _parse_allowed_hosts(raw: str) -> tuple[tuple[str, ...], tuple[str, ...], list[tuple[str, int | None]]]:
    """Parse explicit ALLOWED_HOSTS into web hosts, MCP hosts, and (hostname, port) pairs."""
    tokens = [tok.strip() for tok in raw.split(",")]
    if any(not tok for tok in tokens):
        raise ConfigError("ALLOWED_HOSTS must not contain empty entries")

    web_hosts: list[str] = []
    mcp_hosts: list[str] = []
    parsed: list[tuple[str, int | None]] = []
    for tok in tokens:
        if (
            "://" in tok
            or "/" in tok
            or "?" in tok
            or "#" in tok
            or "@" in tok
            or "\\" in tok
            or "*" in tok
            or any(c.isspace() for c in tok)
            or not all("!" <= c <= "~" for c in tok)
        ):
            raise ConfigError(
                "ALLOWED_HOSTS entries must be explicit hostnames or IPs (no wildcards, schemes, or paths)"
            )
        try:
            parts = urlsplit(f"//{tok}")
            port = parts.port
        except ValueError:
            raise ConfigError("ALLOWED_HOSTS contains an invalid host or port") from None
        if (
            not parts.hostname
            or parts.path
            or parts.query
            or parts.fragment
            or parts.username is not None
            or parts.password is not None
            or tok.endswith(":")
            or (":" in tok and not tok.endswith("]") and port is None)
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ConfigError("ALLOWED_HOSTS contains an invalid host or port")

        hostname = parts.hostname.lower()
        host_fmt = _format_host(hostname)
        parsed.append((hostname, port))
        if host_fmt not in web_hosts:
            web_hosts.append(host_fmt)
        if port is None:
            for candidate in (host_fmt, f"{host_fmt}:*"):
                if candidate not in mcp_hosts:
                    mcp_hosts.append(candidate)
        else:
            candidate = f"{host_fmt}:{port}"
            if candidate not in mcp_hosts:
                mcp_hosts.append(candidate)

    return tuple(web_hosts), tuple(mcp_hosts), parsed


def _derive_origins_from_hosts(parsed_hosts: list[tuple[str, int | None]]) -> tuple[str, ...]:
    """Auto-derive origins when ALLOWED_HOSTS is explicit and ALLOWED_ORIGINS is unset."""
    derived: list[str] = []
    for hostname, port in parsed_hosts:
        host_fmt = _format_host(hostname)
        schemes = ("https", "http") if _is_loopback_host_entry(hostname) else ("https",)
        for scheme in schemes:
            default_port = 80 if scheme == "http" else 443
            candidates: tuple[str, ...]
            if port is None:
                candidates = (f"{scheme}://{host_fmt}", f"{scheme}://{host_fmt}:*")
            elif port == default_port:
                candidates = (f"{scheme}://{host_fmt}",)
            else:
                candidates = (f"{scheme}://{host_fmt}:{port}",)
            for candidate in candidates:
                if candidate not in derived:
                    derived.append(candidate)
    return tuple(derived)


def _parse_allowed_origins(raw: str) -> tuple[tuple[str, ...], list[str]]:
    """Parse explicit ALLOWED_ORIGINS into normalized origin strings and hostnames."""
    tokens = [tok.strip() for tok in raw.split(",")]
    if any(not tok for tok in tokens):
        raise ConfigError("ALLOWED_ORIGINS must not contain empty entries")

    origins: list[str] = []
    hostnames: list[str] = []
    for tok in tokens:
        if (
            "*" in tok
            or "@" in tok
            or "\\" in tok
            or any(c.isspace() for c in tok)
            or not all("!" <= c <= "~" for c in tok)
        ):
            raise ConfigError(
                "ALLOWED_ORIGINS entries must be explicit http(s)://host[:port] origins without wildcards"
            )
        try:
            parts = urlsplit(tok)
            port = parts.port
        except ValueError:
            raise ConfigError("ALLOWED_ORIGINS contains an invalid origin URL") from None
        scheme = parts.scheme.lower()
        if (
            scheme not in ("http", "https")
            or not parts.hostname
            or parts.path
            or parts.query
            or parts.fragment
            or parts.username is not None
            or parts.password is not None
            or tok.endswith(":")
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ConfigError(
                "ALLOWED_ORIGINS entries must be http(s)://host[:port] without paths, queries, or credentials"
            )

        hostname = parts.hostname.lower()
        host_fmt = _format_host(hostname)
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        normalized = f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"
        if normalized not in origins:
            origins.append(normalized)
        hostnames.append(hostname)

    return tuple(origins), hostnames


def _check_url(name: str, url: str) -> None:
    """A model API address: a key is sent to it."""
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError if it is not a port number
        valid = (
            bool(parts.hostname)
            and (parts.scheme == "https" or (parts.scheme == "http" and is_loopback(parts.hostname)))
            and not any(char in parts.netloc for char in "@\\")
            # Even an empty one would swallow the API path appended to the URL.
            and "?" not in url
            and "#" not in url
            and all("!" <= char <= "~" for char in url)
        )
    except ValueError:
        valid = False
    # The message must not include the value: it could hold a credential.
    if not valid:
        raise ConfigError(
            f"{name} must be an https URL (http only for a loopback host)"
            " without credentials, query or fragment"
        )


def _default_model_settings_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "agentguard" / "model_settings.json"


def _resolve_model_settings_path(raw: str) -> Path:
    candidate = Path(raw) if raw else _default_model_settings_path()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    resolved = candidate.resolve(strict=False)
    repo_root = PROJECT_ROOT.resolve()
    if resolved == repo_root or resolved.is_relative_to(repo_root):
        raise ConfigError("MODEL_SETTINGS_PATH must be outside the repository tree")
    return candidate


def profile_to_model_settings(profile: ModelProfile, fallback: ModelSettings) -> ModelSettings:
    same_endpoint = (profile.provider, profile.base_url.rstrip("/")) == (
        fallback.provider,
        fallback.base_url.rstrip("/"),
    )
    return ModelSettings(
        provider=profile.provider,
        base_url=profile.base_url,
        model=profile.model,
        api_key=profile.api_key,
        input_cost_per_1m_usd=profile.input_cost_per_1m_usd,
        output_cost_per_1m_usd=profile.output_cost_per_1m_usd,
        timeout_sec=profile.timeout_sec,
        max_output_tokens=profile.max_output_tokens,
        structured_output=fallback.structured_output if same_endpoint else "json_schema",
        output_limit_param=fallback.output_limit_param if same_endpoint else "max_completion_tokens",
        temperature=fallback.temperature if same_endpoint else 0.0,
        reasoning_effort=fallback.reasoning_effort if same_endpoint else None,
        no_api_key=profile.no_api_key,
        free=profile.free,
        reserve_input_tokens=fallback.reserve_input_tokens,
    )


def _same_file(one: str, other: str) -> bool:
    """By name, or by identity if both exist: a hard link, or a name that differs only
    in a way the file system ignores. Side files are never compared with each other:
    SQLite deletes and makes them, so two can have had the same inode in turn.
    """
    if one == other:
        return True
    try:
        return os.path.samefile(one, other)
    except OSError:  # at least one does not exist
        return False


def env_file_path() -> Path:
    """The settings file: ENV_FILE_PATH from the process environment, else the project .env.

    A file named there that does not exist means no settings file: there is no fallback.
    """
    value = os.environ.get(ENV_FILE_VARIABLE, "").strip()
    if not value:
        return PROJECT_ROOT / ".env"
    if not os.path.isabs(value):
        raise ConfigError(f"{ENV_FILE_VARIABLE} must be an absolute path")
    return Path(value)


def read_env() -> tuple[dict[str, str], bool, bool]:
    """Settings as text, whether there is a settings file, and whether others may access it."""
    text, too_open = secrets.read_env_file(str(env_file_path()))
    parsed = dotenv_values(stream=io.StringIO(text or ""))
    values = {k: v for k, v in parsed.items() if v is not None}
    values.update(os.environ)
    return values, text is not None, too_open


def _read_env_values() -> dict[str, str]:
    return read_env()[0]


def get_env_model_defaults() -> tuple[ModelSettings, ModelSettings]:
    """Return the (classifier, agent) ModelSettings configured via .env and os.environ only.

    May wait for a secret manager: not for the event loop.
    """
    return _build_env_models(_read_env_values())[0:2]


async def aget_env_model_defaults() -> tuple[ModelSettings, ModelSettings]:
    """get_env_model_defaults, off the event loop."""
    return await asyncio.to_thread(get_env_model_defaults)


def _build_env_models(
    values: dict[str, str], *, read_keys: bool = True
) -> tuple[ModelSettings, ModelSettings, ModelSettings | None, ModelSettings | None, int]:
    """Parse env/.env model settings and return (classifier, agent, reserve_input_tokens)."""

    def _text(name: str, default: str) -> str:
        return values.get(name, "").strip() or default

    def _number(name: str, default: float, cast: type = float, allow_zero: bool = False):
        raw = _text(name, str(default))
        try:
            value = cast(raw)
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
        # A zero rate or reserve would silently disable the cost breaker.
        if not math.isfinite(value) or value < 0 or (value == 0 and not allow_zero):
            raise ConfigError(f"{name} must be a finite number above zero")
        return value

    def _switch(name: str, default: str = "0") -> bool:
        raw = _text(name, default)
        if raw not in ("0", "1"):
            raise ConfigError(f"{name} must be 0 or 1")
        return raw == "1"

    def _docker_host() -> str:
        host = _text("SANDBOX_DOCKER_HOST", "")
        # A network address would expose the daemon. The message omits the value.
        if host and not (host.startswith("unix:///") and all("!" <= c <= "~" for c in host)):
            raise ConfigError("SANDBOX_DOCKER_HOST must be a unix:///path address")
        return host

    def _docker_runtime() -> str:
        runtime = _text("SANDBOX_DOCKER_RUNTIME", "")
        if runtime and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", runtime):
            raise ConfigError("SANDBOX_DOCKER_RUNTIME must be a runtime name")
        return runtime

    _api_key: Callable[[str], str] = partial(
        secrets.resolve_api_key, values=values, read=read_keys
    )

    def _flag(name: str) -> bool | None:
        """None if unset."""
        raw = _text(name, "")
        if raw not in ("", "true", "false"):
            raise ConfigError(f"{name} must be true or false")
        return None if not raw else raw == "true"

    def _choice(name: str, default: str, choices: tuple[str, ...]) -> str:
        value = _text(name, default)
        if value not in choices:
            raise ConfigError(f"{name} must be one of: {', '.join(choices)}")
        return value

    def _temperature(name: str, default: float | None) -> float | None:
        raw = _text(name, "")
        if not raw:
            return default
        if raw == "omit":
            return None
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if not 0 <= value <= 2:
            raise ConfigError(f"{name} must be a number from 0 to 2, or omit")
        return value

    def _effort(name: str, default: str | None) -> str | None:
        raw = _text(name, "")
        if not raw:
            return default
        # "omit" also cancels a value the fallback has: empty means inherit.
        if not re.fullmatch(r"[a-z_]{1,32}", raw):
            raise ConfigError(f"{name} must be lower-case letters or underscores, or omit")
        return None if raw == "omit" else raw

    def _rate(name: str, default: float, free_setting: str, free: bool) -> float:
        value = _number(name, default, allow_zero=free)
        if free and value != 0:
            raise ConfigError(f"{name} must be 0 when {free_setting} is true")
        return value

    def _model(role: str, fallback: ModelSettings) -> ModelSettings:
        """The role's own settings, each falling back to the fallback's."""
        provider = _text(f"{role}_PROVIDER", fallback.provider).lower()
        if provider not in PROVIDER_NAMES:
            raise ConfigError(f"{role}_PROVIDER must be one of: {', '.join(PROVIDER_NAMES)}")
        same_provider = provider == fallback.provider
        own_url = _text(f"{role}_BASE_URL", "")
        if own_url:
            _check_url(f"{role}_BASE_URL", own_url)
        base_url = own_url or (fallback.base_url if same_provider else "")
        model = _text(f"{role}_MODEL", fallback.model if same_provider else "")
        if not model:
            raise ConfigError(f"{role}_MODEL must be set for this provider")
        if provider == "openai":
            if not base_url:
                raise ConfigError(f"{role}_BASE_URL must be set for this provider")
            if urlsplit(base_url).path.rstrip("/").endswith("/chat/completions"):
                raise ConfigError(
                    f"{role}_BASE_URL must be the API root, without /chat/completions"
                )
        else:
            for name in OPENAI_SETTINGS:
                if _text(f"{role}_{name}", ""):
                    raise ConfigError(f"{role}_{name} applies to the openai provider only")
        if role in ("AGENT", "AGENT_FALLBACK") and _text(f"{role}_STRUCTURED_OUTPUT", ""):
            raise ConfigError(f"{role}_STRUCTURED_OUTPUT is not used: remove it")

        same_endpoint = same_provider and base_url == fallback.base_url
        same_model = same_endpoint and model == fallback.model
        # Settings of the openai provider belong to the service they were set for.
        inherited = fallback if same_endpoint else ModelSettings("", "", "", "", 0, 0, 0, 0)
        local = bool(base_url) and is_loopback(urlsplit(base_url).hostname or "")

        own_key = _api_key(f"{role}_API_KEY")
        keyless = _flag(f"{role}_NO_API_KEY")
        if keyless and own_key:
            raise ConfigError(f"{role}_NO_API_KEY cannot be true when {role}_API_KEY is set")
        if keyless is None:
            keyless = inherited.no_api_key and not own_key
        if keyless:
            if not local:
                raise ConfigError(f"{role}_NO_API_KEY is for a loopback URL only")
            api_key = ""
        elif own_key:
            api_key = own_key
        else:
            # A key is never sent to an endpoint it was not set for.
            if not same_endpoint:
                raise ConfigError(f"{role}_API_KEY must be set for a different provider or URL")
            api_key = fallback.api_key
            if provider == "openai" and not api_key:
                raise ConfigError(f"{role}_API_KEY must be set, or {role}_NO_API_KEY=true")

        free = _flag(f"{role}_FREE_MODEL")
        if free is None:
            free = same_model and fallback.free
        if free and not local:
            raise ConfigError(f"{role}_FREE_MODEL is for a loopback URL only")
        # Rates set for another model or endpoint could under-charge this one.
        if not same_model:
            for name in ("INPUT_COST_PER_1M_USD", "OUTPUT_COST_PER_1M_USD"):
                if not _text(f"{role}_{name}", ""):
                    raise ConfigError(
                        f"{role}_{name} must be set for a different model, provider or URL"
                    )
        # With no URL of its own, the Gemini SDK would use this process variable.
        sdk_url = os.environ.get("GOOGLE_GEMINI_BASE_URL", "")
        if provider == "gemini" and not base_url and sdk_url:
            _check_url("GOOGLE_GEMINI_BASE_URL", sdk_url)
        return ModelSettings(
            provider=provider,
            base_url=base_url,
            model=model,
            api_key=api_key,
            input_cost_per_1m_usd=_rate(
                f"{role}_INPUT_COST_PER_1M_USD",
                fallback.input_cost_per_1m_usd,
                f"{role}_FREE_MODEL",
                free,
            ),
            output_cost_per_1m_usd=_rate(
                f"{role}_OUTPUT_COST_PER_1M_USD",
                fallback.output_cost_per_1m_usd,
                f"{role}_FREE_MODEL",
                free,
            ),
            timeout_sec=_number(f"{role}_TIMEOUT_SEC", fallback.timeout_sec),
            max_output_tokens=_number(
                f"{role}_MAX_OUTPUT_TOKENS", fallback.max_output_tokens, int
            ),
            structured_output=_choice(
                f"{role}_STRUCTURED_OUTPUT", inherited.structured_output, STRUCTURED_OUTPUTS
            ),
            output_limit_param=_choice(
                f"{role}_OUTPUT_LIMIT_PARAM", inherited.output_limit_param, OUTPUT_LIMIT_PARAMS
            ),
            temperature=_temperature(f"{role}_TEMPERATURE", inherited.temperature),
            reasoning_effort=_effort(f"{role}_REASONING_EFFORT", inherited.reasoning_effort),
            no_api_key=keyless,
            free=free,
            # Not tied to the URL: it follows the role fallback.
            reserve_input_tokens=_number(
                f"{role}_RESERVE_INPUT_TOKENS", fallback.reserve_input_tokens, int
            ),
        )

    reserve_input_tokens = _number("BUDGET_RESERVE_INPUT_TOKENS", 610, int)
    gemini = ModelSettings(
        provider="gemini",
        base_url="",
        model=_text("GEMINI_MODEL", "gemini-3.5-flash-lite"),
        api_key=_api_key("GEMINI_API_KEY"),
        input_cost_per_1m_usd=_number("INPUT_COST_PER_1M_USD", 0.30),
        output_cost_per_1m_usd=_number("OUTPUT_COST_PER_1M_USD", 2.50),
        timeout_sec=5.0,
        max_output_tokens=_number("BUDGET_RESERVE_OUTPUT_TOKENS", 512, int),
        reserve_input_tokens=reserve_input_tokens,
    )
    def _fallback_model(role: str, primary: ModelSettings) -> ModelSettings | None:
        prefix = f"{role}_FALLBACK"
        fields = (
            "PROVIDER", "BASE_URL", "MODEL", "API_KEY", "API_KEY_FILE", "API_KEY_SECRET",
            "INPUT_COST_PER_1M_USD", "OUTPUT_COST_PER_1M_USD",
            "TIMEOUT_SEC", "MAX_OUTPUT_TOKENS", "RESERVE_INPUT_TOKENS",
            *OPENAI_SETTINGS,
        )
        if not any(_text(f"{prefix}_{name}", "") for name in fields):
            return None
        if not _text(f"{prefix}_PROVIDER", "") or not _text(f"{prefix}_MODEL", ""):
            raise ConfigError(
                f"{prefix}_PROVIDER and {prefix}_MODEL must be set when configuring fallback"
            )
        return _model(prefix, primary)

    classifier = _model("CLASSIFIER", gemini)
    agent = _model("AGENT", classifier)
    classifier_fallback = _fallback_model("CLASSIFIER", classifier)
    agent_fallback = _fallback_model("AGENT", agent)
    return classifier, agent, classifier_fallback, agent_fallback, reserve_input_tokens


def get_settings() -> Settings:
    """Return current settings. Real environment variables override .env (or the file
    ENV_FILE_PATH names).

    .env values are not written to os.environ, so child processes do not
    inherit the API key. Keys in files are read each time. A key in a secret manager
    may be fetched: code on the event loop uses aget_settings.
    """
    return _settings(_read_env_values(), read_keys=True)


async def aget_settings() -> Settings:
    """get_settings, off the event loop."""
    return await asyncio.to_thread(get_settings)


def get_settings_without_secrets() -> Settings:
    """Settings for code that calls no model: paths, modes and caps.

    As get_settings, but a key in a file or a secret manager is neither read nor
    fetched, and is not in the result. So this never waits for a network, and the
    ledger, the key database and cleanup do not depend on a secret manager.
    """
    return _settings(_read_env_values(), read_keys=False)


def _settings(values: dict[str, str], *, read_keys: bool) -> Settings:

    def _text(name: str, default: str) -> str:
        return values.get(name, "").strip() or default

    def _number(name: str, default: float, cast: type = float, allow_zero: bool = False):
        raw = _text(name, str(default))
        try:
            value = cast(raw)
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
        # A zero rate or reserve would silently disable the cost breaker.
        if not math.isfinite(value) or value < 0 or (value == 0 and not allow_zero):
            raise ConfigError(f"{name} must be a finite number above zero")
        return value

    def _switch(name: str, default: str = "0") -> bool:
        raw = _text(name, default)
        if raw not in ("0", "1"):
            raise ConfigError(f"{name} must be 0 or 1")
        return raw == "1"

    def _docker_host() -> str:
        host = _text("SANDBOX_DOCKER_HOST", "")
        # A network address would expose the daemon. The message omits the value.
        if host and not (host.startswith("unix:///") and all("!" <= c <= "~" for c in host)):
            raise ConfigError("SANDBOX_DOCKER_HOST must be a unix:///path address")
        return host

    def _docker_runtime() -> str:
        runtime = _text("SANDBOX_DOCKER_RUNTIME", "")
        if runtime and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", runtime):
            raise ConfigError("SANDBOX_DOCKER_RUNTIME must be a runtime name")
        return runtime

    classifier, agent, classifier_fallback, agent_fallback, reserve_input_tokens = _build_env_models(
        values, read_keys=read_keys
    )
    secrets.allow_symlinks(values)  # checked even if nothing uses it

    model_max_retries = _number("MODEL_MAX_RETRIES", 2, int, allow_zero=True)
    if not 0 <= model_max_retries <= 5:
        raise ConfigError("MODEL_MAX_RETRIES must be from 0 to 5")
    model_retry_backoff_sec = _number("MODEL_RETRY_BACKOFF_SEC", 0.5)
    if model_retry_backoff_sec > 10.0:
        raise ConfigError("MODEL_RETRY_BACKOFF_SEC must be at most 10.0")

    model_settings_path = _resolve_model_settings_path(_text("MODEL_SETTINGS_PATH", ""))

    def _path(name: str, default: str) -> Path:
        path = Path(_text(name, default))
        return path if path.is_absolute() else PROJECT_ROOT / path

    db_path = _path("SQLITE_DB_PATH", "data/guard_state.db")
    # Exactly as given, and the default only if it is not given at all: nothing but the
    # word itself may turn authentication off, and a mistake must not pass unnoticed.
    auth_mode = values.get("AUTH_MODE", "required")
    if auth_mode not in ("required", "disabled"):
        raise ConfigError("AUTH_MODE must be required or disabled")
    auth_db_path = _path("AUTH_DB_PATH", "data/auth.db")
    limits_db_path = _path("LIMITS_DB_PATH", "data/limits.db")
    ledger_file, auth_file = str(db_path.resolve()), str(auth_db_path.resolve())
    limits_file = str(limits_db_path.resolve())

    def _ensure_distinct(
        first_name: str, first_file: str, second_name: str, second_file: str, *, same_msg: str
    ) -> None:
        if _same_file(first_file, second_file):
            raise ConfigError(same_msg)
        # SQLite or AgentGuard would write one database's side file over the other database.
        if any(
            _same_file(first_file, second_file + suffix)
            or _same_file(second_file, first_file + suffix)
            for suffix in SIDE_FILES
        ):
            raise ConfigError(
                f"{first_name} and {second_name} must not name each other's side files: "
                + ", ".join(SIDE_FILES)
            )

    _ensure_distinct(
        "AUTH_DB_PATH",
        auth_file,
        "SQLITE_DB_PATH",
        ledger_file,
        same_msg="AUTH_DB_PATH must not be the ledger, SQLITE_DB_PATH",
    )
    _ensure_distinct(
        "LIMITS_DB_PATH",
        limits_file,
        "SQLITE_DB_PATH",
        ledger_file,
        same_msg="LIMITS_DB_PATH must not be the ledger, SQLITE_DB_PATH",
    )
    _ensure_distinct(
        "LIMITS_DB_PATH",
        limits_file,
        "AUTH_DB_PATH",
        auth_file,
        same_msg="LIMITS_DB_PATH must not be AUTH_DB_PATH",
    )
    model_settings_file = str(model_settings_path.resolve(strict=False))
    _ensure_distinct(
        "MODEL_SETTINGS_PATH",
        model_settings_file,
        "SQLITE_DB_PATH",
        ledger_file,
        same_msg="MODEL_SETTINGS_PATH must not be the ledger, SQLITE_DB_PATH",
    )
    _ensure_distinct(
        "MODEL_SETTINGS_PATH",
        model_settings_file,
        "AUTH_DB_PATH",
        auth_file,
        same_msg="MODEL_SETTINGS_PATH must not be AUTH_DB_PATH",
    )
    _ensure_distinct(
        "MODEL_SETTINGS_PATH",
        model_settings_file,
        "LIMITS_DB_PATH",
        limits_file,
        same_msg="MODEL_SETTINGS_PATH must not be LIMITS_DB_PATH",
    )

    if model_settings_path.exists() or model_settings_path.is_symlink():
        try:
            store = load_store(model_settings_path)
        except ModelSettingsStoreError as exc:
            raise ConfigError(str(exc)) from None
        if store.classifier_provider_id is not None:
            classifier = profile_to_model_settings(
                store.providers[store.classifier_provider_id], classifier
            )
        if store.agent_provider_id is not None:
            agent = profile_to_model_settings(
                store.providers[store.agent_provider_id], agent
            )

    max_request_body_bytes = _number("MAX_REQUEST_BODY_BYTES", 262_144, int)
    if max_request_body_bytes < 1024:
        raise ConfigError("MAX_REQUEST_BODY_BYTES must be at least 1024")
    session_hours = _number("CONSOLE_SESSION_HOURS", 12.0)
    # Within these a session has a finite end, after its start.
    if not MIN_SESSION_HOURS <= session_hours <= MAX_SESSION_HOURS:
        raise ConfigError(
            f"CONSOLE_SESSION_HOURS must be from {MIN_SESSION_HOURS} to {MAX_SESSION_HOURS}"
        )

    raw_hosts = _text("ALLOWED_HOSTS", "")
    raw_origins = _text("ALLOWED_ORIGINS", "")
    hosts_explicit = bool(raw_hosts)
    origins_explicit = bool(raw_origins)

    if hosts_explicit:
        allowed_hosts, mcp_allowed_hosts, parsed_hosts = _parse_allowed_hosts(raw_hosts)
        hostnames_to_check = [hostname for hostname, _ in parsed_hosts]
    else:
        allowed_hosts = DEFAULT_ALLOWED_HOSTS
        mcp_allowed_hosts = DEFAULT_MCP_ALLOWED_HOSTS
        parsed_hosts = []
        hostnames_to_check = []

    if origins_explicit:
        allowed_origins, origin_hostnames = _parse_allowed_origins(raw_origins)
        mcp_allowed_origins = allowed_origins
        hostnames_to_check.extend(origin_hostnames)
    elif hosts_explicit:
        allowed_origins = _derive_origins_from_hosts(parsed_hosts)
        mcp_allowed_origins = allowed_origins
    else:
        allowed_origins = DEFAULT_ALLOWED_ORIGINS
        mcp_allowed_origins = DEFAULT_ALLOWED_ORIGINS

    if auth_mode == "disabled" and any(not _is_loopback_host_entry(h) for h in hostnames_to_check):
        raise ConfigError("Non-loopback ALLOWED_HOSTS/ALLOWED_ORIGINS require AUTH_MODE=required")

    def _cap(name: str, default: float) -> float:
        value = _number(name, default, allow_zero=True)
        if value <= MAX_AMOUNT_NANO / NANO_PER_GBP:
            return value
        if name not in _clamped:
            _clamped.add(name)
            logger.warning("%s is above the largest amount; using %d", name, MAX_AMOUNT_NANO // NANO_PER_GBP)
        return MAX_AMOUNT_NANO / NANO_PER_GBP

    def _daily_cap(name: str, alias: str, default: float) -> float:
        """The daily cap, or its older name's value, or the default."""
        if _text(name, ""):
            return _cap(name, default)
        return _cap(alias, default)

    alert_threshold_pct = _number("BUDGET_ALERT_THRESHOLD_PCT", 80, int, allow_zero=True)
    if alert_threshold_pct > 99:
        raise ConfigError("BUDGET_ALERT_THRESHOLD_PCT must be a whole number from 0 to 99")

    raw_output_mode = _text("OUTPUT_SCREENING_MODE", "regex")
    if raw_output_mode not in ("off", "regex", "full"):
        raise ConfigError("OUTPUT_SCREENING_MODE must be off, regex, or full")
    output_screening_mode = cast(Literal["off", "regex", "full"], raw_output_mode)

    return Settings(
        classifier=classifier,
        agent=agent,
        usd_to_gbp=_number("USD_TO_GBP", 0.80),
        session_budget_cap_gbp=_cap("SESSION_BUDGET_CAP_GBP", 0.05),
        global_budget_cap_gbp=_daily_cap(
            "GLOBAL_DAILY_BUDGET_CAP_GBP", "GLOBAL_BUDGET_CAP_GBP", 0.50
        ),
        sandbox_provider=_text("SANDBOX_PROVIDER", "docker"),
        sandbox_docker_image=_text("SANDBOX_DOCKER_IMAGE", "agentguard-sandbox:latest"),
        cloudrun_sandbox_url=_text("CLOUDRUN_SANDBOX_URL", ""),
        sandbox_docker_host=_docker_host(),
        sandbox_docker_runtime=_docker_runtime(),
        sandbox_require_rootless=_switch("SANDBOX_REQUIRE_ROOTLESS"),
        sandbox_runtime_limits_verified=_switch("SANDBOX_RUNTIME_LIMITS_VERIFIED"),
        sqlite_db_path=db_path,
        budget_reserve_input_tokens=reserve_input_tokens,
        preset3_session_cap_gbp=_cap("PRESET3_SESSION_CAP_GBP", 0.0022),
        preset3_max_steps=_number("PRESET3_MAX_STEPS", 6, int),
        ledger_retention_days=_number("LEDGER_RETENTION_DAYS", 0, int, allow_zero=True),
        audit_store_input=_switch("AUDIT_STORE_INPUT"),
        client_budget_cap_gbp=_daily_cap(
            "CLIENT_DAILY_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP", 0.10
        ),
        global_monthly_budget_cap_gbp=_cap("GLOBAL_MONTHLY_BUDGET_CAP_GBP", 5.00),
        client_monthly_budget_cap_gbp=_cap("CLIENT_MONTHLY_BUDGET_CAP_GBP", 1.00),
        budget_alert_threshold_pct=alert_threshold_pct,
        auth_mode=auth_mode,
        auth_db_path=auth_db_path,
        console_session_hours=session_hours,
        limits_db_path=limits_db_path,
        rate_limit_rpm=_number("RATE_LIMIT_RPM", 60, int),
        rate_limit_burst=_number("RATE_LIMIT_BURST", 10, int),
        max_concurrent_runs_per_client=_number("MAX_CONCURRENT_RUNS_PER_CLIENT", 2, int),
        run_lease_ttl_sec=_number("RUN_LEASE_TTL_SEC", 300.0),
        sandbox_max_containers=_number("SANDBOX_MAX_CONTAINERS", 4, int),
        sandbox_slot_wait_sec=_number("SANDBOX_SLOT_WAIT_SEC", 30.0),
        max_request_body_bytes=max_request_body_bytes,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        mcp_allowed_hosts=mcp_allowed_hosts,
        mcp_allowed_origins=mcp_allowed_origins,
        hosts_explicit=hosts_explicit,
        origins_explicit=origins_explicit,
        model_settings_path=model_settings_path,
        model_max_retries=model_max_retries,
        model_retry_backoff_sec=model_retry_backoff_sec,
        classifier_fallback=classifier_fallback,
        agent_fallback=agent_fallback,
        secret_cache_ttl_sec=secrets.cache_ttl_sec(values),
        secret_permissions_mode=secrets.permissions_mode(values),
        output_screening_mode=output_screening_mode,
        output_redact_secrets=_switch("OUTPUT_REDACT_SECRETS", "1"),
        output_block_on_flag=_switch("OUTPUT_BLOCK_ON_FLAG"),
    )


def amount_nano(gbp: float, *, up: bool) -> int:
    """A GBP amount of zero or more in nano-pounds: up for spend, down for caps."""
    if gbp >= MAX_AMOUNT_NANO / NANO_PER_GBP:
        return MAX_AMOUNT_NANO
    # From the shortest decimal form, so that 0.3 is 300,000,000 and no more.
    exact = Fraction(repr(float(gbp))) * NANO_PER_GBP
    return max(0, math.ceil(exact) if up else math.floor(exact))


def token_cost_nano(rates: ModelRates, input_tokens: int, output_tokens: int) -> int:
    """Cost of a model call, rounded up. output_tokens includes thought tokens.

    A cost above the largest amount is that amount.
    """
    exact = (
        input_tokens * Fraction(repr(rates.input_cost_per_1m_usd))
        + output_tokens * Fraction(repr(rates.output_cost_per_1m_usd))
    ) * Fraction(repr(rates.usd_to_gbp)) * (NANO_PER_GBP // 1_000_000)
    return min(math.ceil(exact), MAX_AMOUNT_NANO)


def token_cost_gbp(rates: ModelRates, input_tokens: int, output_tokens: int) -> float:
    """token_cost_nano in pounds, for callers of the API."""
    return token_cost_nano(rates, input_tokens, output_tokens) / NANO_PER_GBP
