"""Server-side model provider settings store, stored outside the repository tree."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import stat
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel

SCHEMA_VERSION = 1
PROVIDER_NAMES = ("gemini", "openai")
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

_WRITE_LOCK = threading.Lock()


class ModelSettingsStoreError(RuntimeError):
    """Raised when the model settings store cannot be safely read, validated, or written."""


class ModelSettingsValidationError(ValueError):
    """Raised when a model profile or role assignment fails validation."""


@dataclass(frozen=True)
class ModelProfile:
    """Stored provider profile for classifier or agent."""

    id: str
    name: str
    provider: str
    base_url: str
    model: str
    api_key: str = field(repr=False)
    no_api_key: bool = False
    free: bool = False
    input_cost_per_1m_usd: float = 0.0
    output_cost_per_1m_usd: float = 0.0
    timeout_sec: float = 30.0
    max_output_tokens: int = 1024

    def to_view(self) -> ModelProfileView:
        return ModelProfileView(
            id=self.id,
            name=self.name,
            provider=self.provider,
            base_url=self.base_url,
            model=self.model,
            api_key_set=bool(self.api_key),
            no_api_key=self.no_api_key,
            free=self.free,
            input_cost_per_1m_usd=self.input_cost_per_1m_usd,
            output_cost_per_1m_usd=self.output_cost_per_1m_usd,
            timeout_sec=self.timeout_sec,
            max_output_tokens=self.max_output_tokens,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "api_key": self.api_key,
            "no_api_key": self.no_api_key,
            "free": self.free,
            "input_cost_per_1m_usd": self.input_cost_per_1m_usd,
            "output_cost_per_1m_usd": self.output_cost_per_1m_usd,
            "timeout_sec": self.timeout_sec,
            "max_output_tokens": self.max_output_tokens,
        }


class ModelProfileView(BaseModel):
    """Write-only public view of a ModelProfile (never exposes api_key)."""

    id: str
    name: str
    provider: str
    base_url: str
    model: str
    api_key_set: bool
    no_api_key: bool
    free: bool
    input_cost_per_1m_usd: float
    output_cost_per_1m_usd: float
    timeout_sec: float
    max_output_tokens: int


@dataclass
class ModelSettingsStore:
    """In-memory representation of model_settings.json."""

    schema_version: int = SCHEMA_VERSION
    classifier_provider_id: str | None = None
    agent_provider_id: str | None = None
    providers: dict[str, ModelProfile] = field(default_factory=dict)


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_base_url(url: str) -> str:
    cleaned = url.strip()
    try:
        parts = urlsplit(cleaned)
        _ = parts.port
        valid = (
            parts.hostname is not None
            and (
                parts.scheme == "https"
                or (parts.scheme == "http" and _is_loopback_host(parts.hostname))
            )
            and not any(char in parts.netloc for char in "@\\")
            and "?" not in cleaned
            and "#" not in cleaned
            and all("!" <= char <= "~" for char in cleaned)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ModelSettingsValidationError(
            "base_url must be an https URL (http only for a loopback host) "
            "without credentials, query, or fragment."
        )
    return cleaned


def _url_is_loopback(url: str) -> bool:
    if not url:
        return False
    hostname = urlsplit(url).hostname
    return bool(hostname and _is_loopback_host(hostname))


def slugify_profile_id(name: str, existing: set[str]) -> str:
    """Generate a valid, unique profile ID from a display name."""
    slug = re.sub(r"[^a-z0-9_-]+", "-", name.strip().lower()).strip("-_")
    if not slug or not slug[0].isalnum():
        slug = "provider"
    base = slug[:28]
    candidate = base
    counter = 2
    while candidate in existing or not PROFILE_ID_RE.fullmatch(candidate):
        suffix = f"-{counter}"
        candidate = f"{base[: 32 - len(suffix)]}{suffix}"
        counter += 1
    return candidate


def validate_profile(profile: ModelProfile) -> ModelProfile:
    """Validate and normalize a ModelProfile, raising ModelSettingsValidationError on failure."""
    pid = profile.id.strip()
    if not PROFILE_ID_RE.fullmatch(pid):
        raise ModelSettingsValidationError(
            "Profile id must match ^[a-z0-9][a-z0-9_-]{0,31}$."
        )

    name = profile.name.strip()
    if not name or len(name) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ModelSettingsValidationError("Profile name must be 1-64 printable characters.")

    provider = profile.provider.strip().lower()
    if provider not in PROVIDER_NAMES:
        raise ModelSettingsValidationError(f"provider must be one of: {', '.join(PROVIDER_NAMES)}.")

    base_url = profile.base_url.strip()
    if provider == "openai":
        if not base_url:
            raise ModelSettingsValidationError("base_url is required for openai providers.")
        base_url = _validate_base_url(base_url)
        if urlsplit(base_url).path.rstrip("/").endswith("/chat/completions"):
            raise ModelSettingsValidationError(
                "base_url must be the API root without /chat/completions."
            )
    else:
        if base_url:
            base_url = _validate_base_url(base_url)

    model = profile.model.strip()
    if not model or len(model) > 128 or not all("!" <= c <= "~" for c in model):
        raise ModelSettingsValidationError(
            "model must be 1-128 printable ASCII characters without spaces."
        )

    api_key = profile.api_key
    if not all("!" <= c <= "~" for c in api_key):
        raise ModelSettingsValidationError("api_key must be printable ASCII without spaces.")

    if profile.no_api_key:
        if not _url_is_loopback(base_url):
            raise ModelSettingsValidationError(
                "no_api_key is allowed only when base_url points to a loopback host."
            )
        if api_key:
            raise ModelSettingsValidationError("api_key must be empty when no_api_key is enabled.")
    elif provider == "openai" and not api_key:
        raise ModelSettingsValidationError(
            "api_key is required for openai providers unless no_api_key is enabled."
        )

    in_rate = float(profile.input_cost_per_1m_usd)
    out_rate = float(profile.output_cost_per_1m_usd)
    if profile.free:
        if not _url_is_loopback(base_url):
            raise ModelSettingsValidationError(
                "free is allowed only when base_url points to a loopback host."
            )
        if in_rate != 0.0 or out_rate != 0.0:
            raise ModelSettingsValidationError("Rates must be 0 when free is enabled.")
    else:
        if not (math.isfinite(in_rate) and in_rate > 0 and math.isfinite(out_rate) and out_rate > 0):
            raise ModelSettingsValidationError(
                "Input and output rates must be finite numbers greater than zero."
            )

    timeout_sec = float(profile.timeout_sec)
    if not (math.isfinite(timeout_sec) and 0 < timeout_sec <= 3600):
        raise ModelSettingsValidationError("timeout_sec must be between 0 and 3600.")

    max_output_tokens = int(profile.max_output_tokens)
    if max_output_tokens < 1:
        raise ModelSettingsValidationError("max_output_tokens must be at least 1.")

    return ModelProfile(
        id=pid,
        name=name,
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
        no_api_key=bool(profile.no_api_key),
        free=bool(profile.free),
        input_cost_per_1m_usd=in_rate,
        output_cost_per_1m_usd=out_rate,
        timeout_sec=timeout_sec,
        max_output_tokens=max_output_tokens,
    )


def _check_existing_file_permissions(path: Path) -> None:
    if path.is_symlink():
        raise ModelSettingsStoreError("Model settings file must not be a symlink.")
    try:
        st = path.lstat()
    except OSError as exc:
        raise ModelSettingsStoreError(f"Cannot stat model settings file: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ModelSettingsStoreError("Model settings path must be a regular file.")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        try:
            path.chmod(mode & 0o700)
            mode = stat.S_IMODE(path.lstat().st_mode)
        except OSError as exc:
            raise ModelSettingsStoreError(
                "Model settings file has overly permissive permissions."
            ) from exc
        if mode & 0o077:
            raise ModelSettingsStoreError(
                "Model settings file must not be readable or writable by group or others."
            )


def _parse_store(raw: dict[str, Any]) -> ModelSettingsStore:
    if not isinstance(raw, dict):
        raise ModelSettingsStoreError("Model settings file must contain a JSON object.")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise ModelSettingsStoreError("Unsupported model settings schema_version.")

    raw_providers = raw.get("providers")
    if not isinstance(raw_providers, dict):
        raise ModelSettingsStoreError("Model settings 'providers' must be an object.")

    providers: dict[str, ModelProfile] = {}
    for pid, entry in raw_providers.items():
        if not isinstance(pid, str) or not isinstance(entry, dict):
            raise ModelSettingsStoreError("Invalid provider entry in model settings.")
        try:
            profile = validate_profile(
                ModelProfile(
                    id=pid,
                    name=str(entry.get("name", "")),
                    provider=str(entry.get("provider", "")),
                    base_url=str(entry.get("base_url", "")),
                    model=str(entry.get("model", "")),
                    api_key=str(entry.get("api_key", "")),
                    no_api_key=bool(entry.get("no_api_key", False)),
                    free=bool(entry.get("free", False)),
                    input_cost_per_1m_usd=float(entry.get("input_cost_per_1m_usd", 0.0)),
                    output_cost_per_1m_usd=float(entry.get("output_cost_per_1m_usd", 0.0)),
                    timeout_sec=float(entry.get("timeout_sec", 30.0)),
                    max_output_tokens=int(entry.get("max_output_tokens", 1024)),
                )
            )
        except (TypeError, ValueError, OverflowError, ModelSettingsValidationError) as exc:
            raise ModelSettingsStoreError(f"Invalid provider profile '{pid}': {exc}") from exc
        if pid != profile.id:
            raise ModelSettingsStoreError(
                f"Provider profile key '{pid}' must match normalized id '{profile.id}'."
            )
        providers[pid] = profile

    classifier_id = raw.get("classifier_provider_id")
    agent_id = raw.get("agent_provider_id")
    for role_name, selected in (("classifier_provider_id", classifier_id), ("agent_provider_id", agent_id)):
        if selected is not None and (not isinstance(selected, str) or selected not in providers):
            raise ModelSettingsStoreError(f"{role_name} references unknown provider.")

    return ModelSettingsStore(
        schema_version=SCHEMA_VERSION,
        classifier_provider_id=classifier_id,
        agent_provider_id=agent_id,
        providers=providers,
    )


def load_store(path: Path) -> ModelSettingsStore:
    """Load and validate the model settings store; returns empty store if file does not exist."""
    if not path.exists() and not path.is_symlink():
        return ModelSettingsStore()
    _check_existing_file_permissions(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelSettingsStoreError(f"Failed to read model settings store: {exc}") from exc
    return _parse_store(data)


def save_store(path: Path, store: ModelSettingsStore) -> None:
    """Atomically write the model settings store with 0600 permissions outside the repo."""
    if path.is_symlink():
        raise ModelSettingsStoreError("Model settings path must not be a symlink.")
    for role_name, selected in (
        ("classifier_provider_id", store.classifier_provider_id),
        ("agent_provider_id", store.agent_provider_id),
    ):
        if selected is not None and selected not in store.providers:
            raise ModelSettingsValidationError(f"{role_name} references unknown provider.")

    payload = {
        "schema_version": SCHEMA_VERSION,
        "classifier_provider_id": store.classifier_provider_id,
        "agent_provider_id": store.agent_provider_id,
        "providers": {pid: profile.to_dict() for pid, profile in store.providers.items()},
    }
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")

    with _WRITE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink():
            raise ModelSettingsStoreError("Model settings parent directory must not be a symlink.")
        tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
        fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(encoded)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
