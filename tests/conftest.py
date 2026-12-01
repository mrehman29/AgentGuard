import os
import pytest
import core.config
from core import auth, secrets

# The default PRESET3_SESSION_CAP_GBP, without reading any .env or ambient environment
core.config.dotenv_values = lambda *args, **kwargs: {}
os.environ.pop("PRESET3_SESSION_CAP_GBP", None)

# Role settings from the shell would change which model and rates the tests use.
ROLE_SETTINGS = tuple(
    f"{role}_{name}"
    for role in ("CLASSIFIER", "AGENT")
    for name in (
        "PROVIDER", "BASE_URL", "MODEL", "API_KEY", "INPUT_COST_PER_1M_USD",
        "OUTPUT_COST_PER_1M_USD", "TIMEOUT_SEC", "MAX_OUTPUT_TOKENS", "STRUCTURED_OUTPUT",
        "OUTPUT_LIMIT_PARAM", "TEMPERATURE", "REASONING_EFFORT", "NO_API_KEY", "FREE_MODEL",
        "RESERVE_INPUT_TOKENS",
    )
)
# As would where keys come from.
SECRET_SETTINGS = (
    *(name + ending for name in secrets.KEY_NAMES for ending in secrets.SOURCES),
    "SECRET_CACHE_TTL_SEC", "SECRET_PERMISSIONS_MODE", "SECRET_ALLOW_SYMLINK_FILES",
)


# Sandbox settings from the shell would change what the sandbox tests prove. To run
# the suite against another daemon or runtime, set AGENTGUARD_TEST_SANDBOX_<name>.
for name in ("DOCKER_HOST", "DOCKER_RUNTIME", "REQUIRE_ROOTLESS", "RUNTIME_LIMITS_VERIFIED"):
    chosen = os.environ.get(f"AGENTGUARD_TEST_SANDBOX_{name}")
    if chosen is None:
        os.environ.pop(f"SANDBOX_{name}", None)
    else:
        os.environ[f"SANDBOX_{name}"] = chosen


TIMING_SCALE_VARIABLE = "AGENTGUARD_CI_TIMING_SCALE"
MAX_TIMING_SCALE = 3.0


def parse_timing_scale(value: str | None) -> float:
    """The factor in `value`: 1 when unset, never below 1 or above the maximum."""
    scale = 1.0 if value is None else float(value)
    if not 1.0 <= scale <= MAX_TIMING_SCALE:
        raise ValueError(f"{TIMING_SCALE_VARIABLE} must be from 1 to {MAX_TIMING_SCALE:g}, not {value!r}")
    return scale


@pytest.fixture
def timing_scale() -> float:
    """Multiplies a wall-clock speed bound, for shared CI runners that are slower.

    CI sets AGENTGUARD_CI_TIMING_SCALE=3; unset, the bounds are as written. Use it
    only for speed targets, never for a timeout, a size limit or a security bound.
    """
    return parse_timing_scale(os.environ.get(TIMING_SCALE_VARIABLE))


@pytest.fixture(autouse=True)
def pin_default_preset3_cap(monkeypatch):
    monkeypatch.delenv("PRESET3_SESSION_CAP_GBP", raising=False)
    for name in ROLE_SETTINGS:
        monkeypatch.delenv(name, raising=False)
        for role in ("CLASSIFIER_FALLBACK", "AGENT_FALLBACK"):
            monkeypatch.delenv(f"{role}_{name.split('_', 1)[1]}", raising=False)
    for name in SECRET_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    secrets.clear_cache()
    monkeypatch.setenv("MODEL_MAX_RETRIES", "0")
    monkeypatch.delenv("MODEL_RETRY_BACKOFF_SEC", raising=False)
    monkeypatch.setattr(core.config, "dotenv_values", lambda *args, **kwargs: {})


@pytest.fixture(autouse=True)
def test_authentication(monkeypatch, tmp_path):
    """Tests that are not about authentication run with it disabled.

    No test uses data/auth.db, and none inherits stdio trust from another.
    """
    monkeypatch.delenv("CONSOLE_SESSION_HOURS", raising=False)
    monkeypatch.setenv("AUTH_MODE", "disabled")
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setattr(auth, "_stdio", False)


LIMIT_SETTINGS = (
    "RATE_LIMIT_RPM",
    "RATE_LIMIT_BURST",
    "MAX_CONCURRENT_RUNS_PER_CLIENT",
    "RUN_LEASE_TTL_SEC",
    "SANDBOX_MAX_CONTAINERS",
    "SANDBOX_SLOT_WAIT_SEC",
    "MAX_REQUEST_BODY_BYTES",
)


@pytest.fixture(autouse=True)
def test_limits(monkeypatch, tmp_path):
    """Isolate rate/concurrency DB and sandbox slot lockfiles per test."""
    for name in LIMIT_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RATE_LIMIT_BURST", "1000")
    monkeypatch.setenv("RATE_LIMIT_RPM", "6000")
    monkeypatch.setenv("MAX_CONCURRENT_RUNS_PER_CLIENT", "100")
    monkeypatch.setenv("LIMITS_DB_PATH", str(tmp_path / "limits.db"))
    monkeypatch.setenv("MODEL_SETTINGS_PATH", str(tmp_path / "model_settings.json"))
