"""Model provider keys: where they come from, and what may be told of them.

A key is a value in the environment or the settings file, a file (<NAME>_FILE), or a secret
manager reference (<NAME>_SECRET). Nothing here writes a key to os.environ, a log
or a message: errors name the variable only. See docs/secrets_management.md.
"""

import base64
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import stat
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx2

if TYPE_CHECKING:
    from core.config import Settings

logger = logging.getLogger(__name__)

KEY_NAMES = (
    "GEMINI_API_KEY",
    "CLASSIFIER_API_KEY",
    "AGENT_API_KEY",
    "CLASSIFIER_FALLBACK_API_KEY",
    "AGENT_FALLBACK_API_KEY",
)
# Where a key may come from, as endings of its name. At most one may be set.
SOURCES = ("", "_FILE", "_SECRET")
# Stands for a key that was not read (see resolve_api_key). Never a real key.
UNRESOLVED = "unresolved"

MAX_SECRET_BYTES = 4096
MAX_RESPONSE_BYTES = 64 * 1024
GROUP_OTHER = 0o077
DEFAULT_CACHE_TTL_SEC = 300.0
MAX_CACHE_TTL_SEC = 86_400.0
PERMISSIONS_MODES = ("warn", "refuse")

GCP_API_URL = "https://secretmanager.googleapis.com/v1/"
SECRET_MANAGER_TIMEOUT_SEC = 5.0
CLOUD_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_RESOURCE = re.compile(
    r"projects/([A-Za-z0-9_.-]+)/secrets/([A-Za-z0-9_.-]+)/versions/(?:latest|[0-9]+)"
)

# Service accounts, and workload identity. Not a person's credentials.
CREDENTIAL_TYPES = ("service_account", "external_account")
CREDENTIALS_REFUSED = (
    "gcloud user credentials are not accepted: use a service account, workload identity"
    " or metadata service credentials"
)
# In a credentials file, fields that name a program to run.
COMMAND_FIELDS = ("executable", "command")
SECURE_CONNECT_PATH = "~/.secureConnect/context_aware_metadata.json"
HTTP_REFUSED = "a Google credentials address that is not HTTPS is not accepted"
# Where clouds serve a machine's own identity, over plain HTTP only. Addresses that are
# link-local or loopback need not be named.
METADATA_HOSTS = frozenset({"metadata.google.internal", "localhost", "fd00:ec2::254"})
COMMAND_REFUSED = (
    "credentials that run a command (an executable credential source, or SecureConnect)"
    " are not accepted"
)

# What the docker and gcloud commands may see of this process's environment. gcloud
# needs its own credential selectors; no model provider key is in either list.
DOCKER_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR",
    "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
)  # fmt: skip
GCLOUD_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR",
    "CLOUDSDK_CONFIG", "CLOUDSDK_CORE_PROJECT", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
    "GOOGLE_APPLICATION_CREDENTIALS", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
)  # fmt: skip

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ConfigError(ValueError):
    """A setting is missing or invalid."""


# --- settings ---


def allow_symlinks(values: Mapping[str, str]) -> bool:
    raw = values.get("SECRET_ALLOW_SYMLINK_FILES", "").strip() or "0"
    if raw not in ("0", "1"):
        raise ConfigError("SECRET_ALLOW_SYMLINK_FILES must be 0 or 1")
    return raw == "1"


def permissions_mode(values: Mapping[str, str]) -> str:
    mode = values.get("SECRET_PERMISSIONS_MODE", "").strip() or "warn"
    if mode not in PERMISSIONS_MODES:
        raise ConfigError(f"SECRET_PERMISSIONS_MODE must be one of: {', '.join(PERMISSIONS_MODES)}")
    return mode


def cache_ttl_sec(values: Mapping[str, str]) -> float:
    raw = values.get("SECRET_CACHE_TTL_SEC", "").strip()
    try:
        ttl = float(raw) if raw else DEFAULT_CACHE_TTL_SEC
    except ValueError:
        ttl = math.nan
    if not 0 <= ttl <= MAX_CACHE_TTL_SEC:
        raise ConfigError(f"SECRET_CACHE_TTL_SEC must be from 0 to {MAX_CACHE_TTL_SEC:.0f}")
    return ttl


# --- files ---


def _posix_permissions() -> bool:
    """Whether mode bits and O_NOFOLLOW mean anything here."""
    return os.name == "posix" and hasattr(os, "O_NOFOLLOW")


def _open_regular(path: str, follow: bool) -> tuple[int, os.stat_result]:
    """Open a regular file. With follow, a link is resolved first, and one put in its
    place meanwhile is refused. The checks are made on the opened file itself.
    """
    if follow:
        path = os.path.realpath(path)
    # O_NONBLOCK: opening a named pipe must not wait for its writer.
    flags = os.O_RDONLY
    for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags)
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):
            raise OSError("not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd, status


def _too_open(status: os.stat_result) -> bool:
    return bool(stat.S_IMODE(status.st_mode) & GROUP_OTHER)


def _open_checked_env_file(path: str, follow: bool) -> tuple[int, os.stat_result] | None:
    """The settings file, or None if there is none. Anything else that stops it being read
    is an error: an unreadable file or a broken link is not an absent file.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        error = type(exc).__name__
    else:
        try:
            return _open_regular(path, follow)
        except OSError as exc:
            error = type(exc).__name__
    raise ConfigError(
        f"the settings file could not be opened ({error}): it must be a readable regular file, and a"
        " symbolic link only with SECRET_ALLOW_SYMLINK_FILES=1 in the process environment"
    )


def read_env_file(path: str) -> tuple[str | None, bool]:
    """The text of the settings file, and whether users other than its owner may access it.

    Both are of the one file that was opened. No file: None. The file cannot say
    whether it may be a link, so only the process environment decides that.
    """
    opened = _open_checked_env_file(path, allow_symlinks(os.environ))
    if opened is None:
        return None, False
    fd, status = opened
    with os.fdopen(fd, "rb") as file:
        data = file.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:  # raised here, so that the error holds no part of the file
        raise ConfigError("the settings file must be UTF-8 text")
    return text, _too_open(status)


def _read_secret_file(env_var: str, path: str, follow: bool) -> str:
    """The key in a file only its owner can access."""
    if not _posix_permissions():
        raise ConfigError(f"{env_var} needs POSIX file permissions, which this system does not have")
    if os.path.isabs(path):
        target = path
    else:
        if follow:
            raise ConfigError(f"{env_var} must be an absolute path with SECRET_ALLOW_SYMLINK_FILES=1")
        if ".." in path.split("/"):
            raise ConfigError(f"{env_var} must not contain '..'")
        target = os.path.join(_ROOT, path)
    error = ""
    data = b""
    try:
        fd, status = _open_regular(target, follow)
        with os.fdopen(fd, "rb") as file:
            if _too_open(status):
                error = "file has overly permissive permissions (must not be group/other accessible)"
            else:
                data = file.read(MAX_SECRET_BYTES + 1)
    except (OSError, ValueError) as exc:
        error = (
            f"file could not be read ({type(exc).__name__}): it must be a regular file, and"
            " a symbolic link only with SECRET_ALLOW_SYMLINK_FILES=1"
        )
    if error:
        raise ConfigError(f"{env_var} {error}")
    return _key_text(env_var, data)


def _key_text(env_var: str, data: bytes) -> str:
    if len(data) > MAX_SECRET_BYTES:
        raise ConfigError(f"{env_var} must hold at most {MAX_SECRET_BYTES} bytes")
    try:
        key = data.decode("utf-8").rstrip("\r\n").strip()
    except UnicodeDecodeError:
        key = "\0"
    if not key:
        raise ConfigError(f"{env_var} must not be empty")
    _check_key(env_var, key)
    return key


def _check_key(env_var: str, key: str) -> None:
    # It is sent in an HTTP header. The message must not include it.
    if not all("!" <= char <= "~" for char in key):
        raise ConfigError(f"{env_var} must be printable ASCII without spaces")


# --- secret manager ---


class _FetchError(Exception):
    """The message is shown: never a response body, a token or another error's text."""


@dataclass
class _CachedSecret:
    """One reference. The other fields change under _state_lock only.

    flight is held during a fetch, so that callers do not fetch at the same time.
    """

    flight: threading.Lock = field(default_factory=threading.Lock)
    value: str | None = field(default=None, repr=False)
    digest: bytes = field(default=b"", repr=False)
    fetched_at: float = 0.0
    error: str = ""
    completed: int = 0  # fetches so far
    epoch: int = 0  # raised when the key is refused
    result_epoch: int = -1  # the epoch in which the last fetch began


_cache: dict[str, _CachedSecret] = {}
_state_lock = threading.Lock()
_clock = time.monotonic


def clear_cache() -> None:
    with _state_lock:
        _cache.clear()


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def invalidate_by_value(value: str) -> None:
    """Forget a key that its service refused, so that the next settings fetch it again.

    Changes no settings already made. Waits for no fetch, so it may be called from
    the event loop. A fetch already under way is not kept either.
    """
    if not value:
        return
    digest = _digest(value)
    with _state_lock:
        for entry in _cache.values():
            if entry.digest == digest:
                entry.epoch += 1


def parse_reference(env_var: str, reference: str) -> str:
    """The resource name in a gcp: reference. Nothing else may reach the URL."""
    scheme, _, rest = reference.partition(":")
    resource = rest.removeprefix("//")
    match = _RESOURCE.fullmatch(resource) if scheme == "gcp" else None
    # A name of dots only would change the path of the URL.
    if match is None or any(not name.strip(".") for name in match.groups()):
        raise ConfigError(
            f"{env_var} must be gcp:projects/<project>/secrets/<secret>/versions/<number or latest>"
        )
    return resource


def _names_a_command(value: Any) -> bool:
    """Whether decoded JSON has a field for a program to run, at any depth."""
    if isinstance(value, dict):
        return any(
            key.casefold() in COMMAND_FIELDS or _names_a_command(item)
            for key, item in value.items()
        )
    return isinstance(value, list) and any(map(_names_a_command, value))


def _credentials_info() -> dict[str, Any] | None:
    """What the credentials file holds, or None without one: the metadata service.

    Found where google-auth would look. Refuses credentials for which it would run a
    program, with this process's whole environment, keys included.
    """
    import google.auth._cloud_sdk

    if os.path.lexists(os.path.expanduser(SECURE_CONNECT_PATH)):
        raise _FetchError(COMMAND_REFUSED)
    path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not path:
        path = google.auth._cloud_sdk.get_application_default_credentials_path()
        if not os.path.lexists(path):
            return None
    fd, _ = _open_regular(path, follow=True)
    with os.fdopen(fd, "rb") as file:
        data = file.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise _FetchError("credentials file too large")
    info: Any = json.loads(data)
    if not isinstance(info, dict) or info.get("type") not in CREDENTIAL_TYPES:
        raise _FetchError(CREDENTIALS_REFUSED)
    if _names_a_command(info):
        raise _FetchError(COMMAND_REFUSED)
    return info


def _may_request(url: str, method: str, body: Any, headers: Any) -> bool:
    """Is this HTTPS, or a read of the machine's own metadata service?

    A grant is sent as a body and a token as Authorization, so neither can leave
    over plain HTTP.
    """
    parts = urlsplit(url)
    if parts.scheme == "https":
        return True
    host = parts.hostname or ""
    if parts.scheme != "http" or method not in ("GET", "PUT") or body:
        return False
    if "@" in parts.netloc:  # requests makes an Authorization header of it
        return False
    if any(name.lower() == "authorization" for name in headers or {}):
        return False
    if host in METADATA_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_link_local or address.is_loopback


def _access_token() -> str:
    import google.auth
    import google.auth.compute_engine
    import google.auth.transport._mtls_helper
    import google.auth.transport.requests

    info = _credentials_info()
    send = google.auth.transport.requests.Request()

    def request(
        url: str, method: str = "GET", body: Any = None, headers: Any = None,
        timeout: float | None = None, **kwargs: Any,
    ) -> Any:
        if not _may_request(url, method, body, headers):
            raise _FetchError(HTTP_REFUSED)
        # A redirect could lead to plain HTTP, and the library would follow it.
        kwargs["allow_redirects"] = False
        # Without one, requests would send what ~/.netrc or NETRC has for the host.
        kwargs.setdefault("auth", lambda prepared: prepared)
        # For these the library would look for a certificate of its own, and SecureConnect's
        # may come from a command. The check above cannot see a file made after it.
        mtls = google.auth.transport._mtls_helper.is_mtls_endpoint(url)
        if mtls and not kwargs.get("cert"):
            raise _FetchError(COMMAND_REFUSED)
        # The library's own time limit is two minutes.
        timeout = SECRET_MANAGER_TIMEOUT_SEC if timeout is None else timeout
        return send(url, method, body, headers, timeout, **kwargs)

    # Not google.auth.default(), which reads the file again: it may have been replaced,
    # and for some files it runs gcloud. These are made from what was checked.
    if info is None:
        credentials = google.auth.compute_engine.Credentials(scopes=[CLOUD_SCOPE])
    else:
        credentials, _ = google.auth.load_credentials_from_dict(
            info, scopes=[CLOUD_SCOPE], request=request
        )
    credentials.refresh(request)
    if not isinstance(credentials.token, str) or not credentials.token:
        raise _FetchError("no access token")
    return credentials.token


def _fetch(resource: str) -> bytes:
    # Not at the top: the module imports core.config, which imports this one.
    from core.providers import transport

    transport.quiet_loggers()
    headers = {"Authorization": f"Bearer {_access_token()}", "Accept-Encoding": "identity"}
    with httpx2.Client(
        follow_redirects=False,
        timeout=SECRET_MANAGER_TIMEOUT_SEC,
        verify=transport.ssl_context(),
    ) as client:
        response = client.get(f"{GCP_API_URL}{resource}:access", headers=headers)
    # The body of a failed reply is not read.
    if response.status_code != 200:
        raise _FetchError(f"HTTP {response.status_code}")
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise _FetchError("response too large")
    data: Any = json.loads(response.content)["payload"]["data"]
    return base64.b64decode(data, validate=True)


def _fetch_error(env_var: str, detail: str) -> ConfigError:
    return ConfigError(f"{env_var} could not be loaded from secret manager ({detail})")


def _resolve_secret(env_var: str, reference: str, ttl_sec: float) -> str:
    """The key behind a reference, from the cache if it is younger than ttl_sec."""
    resource = parse_reference(env_var, reference)
    with _state_lock:
        entry = _cache.setdefault(resource, _CachedSecret())
        seen = entry.completed
    if (key := _fresh(entry, ttl_sec)) is not None:
        return key
    with entry.flight:
        if (key := _fresh(entry, ttl_sec)) is not None:
            return key
        with _state_lock:
            epoch = entry.epoch
            # Another caller's fetch ended while this one waited: share how it ended.
            # A key refused since then is not shared.
            joined = entry.completed != seen and entry.result_epoch == epoch
            value, error = entry.value, entry.error
        if joined and error:
            raise _fetch_error(env_var, error)
        if joined and value is not None:
            return value

        value, error = None, ""
        started = _clock()
        try:
            value = _key_text(env_var, _fetch(resource))
        except (_FetchError, ConfigError) as exc:
            error = str(exc) if isinstance(exc, _FetchError) else "unusable value"
        except Exception as exc:
            # The type only: a message could hold a token or part of a reply.
            error = type(exc).__name__
        with _state_lock:
            entry.value, entry.error = value, error
            entry.fetched_at = started
            entry.completed += 1
            entry.result_epoch = epoch
            if value is not None:
                entry.digest = _digest(value)
    # Raised outside the handlers, so that it carries no other error.
    if value is None:
        raise _fetch_error(env_var, error)
    return value


def _fresh(entry: _CachedSecret, ttl_sec: float) -> str | None:
    with _state_lock:
        if entry.result_epoch != entry.epoch or _clock() - entry.fetched_at >= ttl_sec:
            return None
        return entry.value


# --- keys ---


def resolve_api_key(name: str, values: Mapping[str, str], *, read: bool = True) -> str:
    """The key called name, or "" if it is not set.

    Without read, a key in a file or a secret manager is not read, and UNRESOLVED
    stands for it: no I/O, for callers that need other settings only.
    """
    given = {
        name + ending: value
        for ending in SOURCES
        if (value := values.get(name + ending, "").strip())
    }
    if len(given) > 1:
        raise ConfigError(f"only one of {', '.join(given)} may be set")
    if not given:
        return ""
    [(env_var, value)] = given.items()
    if env_var == name:
        _check_key(name, value)
        return value
    if env_var == name + "_FILE":
        return _read_secret_file(env_var, value, allow_symlinks(values)) if read else UNRESOLVED
    if not read:
        parse_reference(env_var, value)
        return UNRESOLVED
    return _resolve_secret(env_var, value, cache_ttl_sec(values))


def check_secret_permissions_at_startup(settings: "Settings | None" = None) -> None:
    """Refuse a key file that others may access; warn of such a settings file, or refuse it too."""
    from core import config

    values, env_file_found, env_file_open = config.read_env()
    env_file = config.env_file_path()
    mode = permissions_mode(values) if settings is None else settings.secret_permissions_mode
    problem = ""
    if env_file_found and not _posix_permissions():
        problem = f"{env_file} permissions cannot be checked on this system"
    elif env_file_open:
        problem = f"{env_file} is accessible by group or other users; run: chmod 600 {env_file}"
    if problem and mode == "refuse":
        raise ConfigError(f"{problem} (SECRET_PERMISSIONS_MODE=refuse)")
    if problem:
        logger.warning("%s", problem)
    for name in KEY_NAMES:
        if path := values.get(f"{name}_FILE", "").strip():
            _read_secret_file(f"{name}_FILE", path, allow_symlinks(values))


# --- child processes ---


def scrubbed_child_env(allowlist: tuple[str, ...]) -> dict[str, str]:
    """The named variables of this process, for a child process. Nothing else."""
    return {name: os.environ[name] for name in allowlist if name in os.environ}
