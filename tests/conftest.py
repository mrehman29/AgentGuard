import os
import pytest
import core.config

# Pin default PRESET3_SESSION_CAP_GBP of 0.0017 without reading any .env or ambient environment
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


# Sandbox settings from the shell would change what the sandbox tests prove. To run
# the suite against another daemon or runtime, set AGENTGUARD_TEST_SANDBOX_<name>.
for name in ("DOCKER_HOST", "DOCKER_RUNTIME", "REQUIRE_ROOTLESS", "RUNTIME_LIMITS_VERIFIED"):
    chosen = os.environ.get(f"AGENTGUARD_TEST_SANDBOX_{name}")
    if chosen is None:
        os.environ.pop(f"SANDBOX_{name}", None)
    else:
        os.environ[f"SANDBOX_{name}"] = chosen


@pytest.fixture(autouse=True)
def pin_default_preset3_cap(monkeypatch):
    monkeypatch.delenv("PRESET3_SESSION_CAP_GBP", raising=False)
    for name in ROLE_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(core.config, "dotenv_values", lambda *args, **kwargs: {})
