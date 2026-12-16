"""Tests for core.redaction, audit redaction, and log filtering (Issue #36 AC2)."""

import hashlib
import io
import logging
import sys

import pytest

from core import audit
from core.config import ConfigError, get_settings, get_settings_without_secrets
from core.redaction import (
    SecretRedactingFilter,
    install_log_redaction,
    redact_secrets,
    redact_value,
)
from core.schemas import Decision, GuardEvaluation, OwaspTag, Stage


def _synthetic_secrets() -> list[tuple[str, str]]:
    """Build synthetic secret strings dynamically so no literal credentials appear in source."""
    return [
        ("agentguard_token", "ag_" + "0123456789ab_" + "x" * 24),
        ("agentguard_token", "ags_" + "y" * 24),
        ("anthropic_key", "sk-ant-" + "a" * 24),
        ("openai_key", "sk-proj-" + "b" * 24),
        ("google_api_key", "AIza" + "C" * 35),
        ("aws_access_key", "AKIA" + "1234567890ABCDEF"),
        ("github_token", "ghp_" + "d" * 36),
        ("github_token", "github_pat_" + "e" * 24),
        ("slack_token", "xoxb-" + "1234567890-abcdef"),
        ("stripe_key", "sk_live_" + "f" * 24),
        ("huggingface_token", "hf_" + "g" * 30),
        ("jwt", "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12),
        (
            "pem_private_key",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
        ),
        ("url_credentials", "postgresql://admin:supersecret123@db.example.com:5432/prod"),
        ("auth_header", "Authorization: Bearer opaque_token_value_123456"),
        ("credential", "api_key=my_secret_value_123456"),
    ]


def test_redact_secrets_all_pattern_families_and_benign_text():
    for expected_kind, secret in _synthetic_secrets():
        res = redact_secrets(f"prefix {secret} suffix")
        assert res.count == 1, f"expected 1 redaction for {expected_kind}, got {res}"
        assert expected_kind in res.kinds
        assert f"[REDACTED:{expected_kind}]" in res.text
        assert secret not in res.text

    benign = "Hello world! 2 + 2 = 4. Normal output with no secrets."
    benign_res = redact_secrets(benign)
    assert benign_res.count == 0
    assert benign_res.kinds == ()
    assert benign_res.text == benign

    empty_res = redact_secrets("")
    assert empty_res.count == 0
    assert empty_res.text == ""

    surrogate_res = redact_secrets("bad\\ud800 " + "AIza" + "Z" * 35)
    assert surrogate_res.count == 1
    assert "[REDACTED:google_api_key]" in surrogate_res.text


def test_redact_value_recursive():
    secret = "sk-proj-" + "z" * 24
    nested = {
        "code": f"print('{secret}')",
        "items": [secret, ("inner", secret)],
        "num": 42,
    }
    redacted = redact_value(nested)
    assert secret not in str(redacted)
    assert redacted["code"] == "print('[REDACTED:openai_key]')"
    assert redacted["items"][0] == "[REDACTED:openai_key]"
    assert redacted["items"][1] == ("inner", "[REDACTED:openai_key]")
    assert redacted["num"] == 42


def test_redact_value_redacts_dict_keys():
    secret = "sk-proj-" + "k" * 24
    redacted = redact_value({secret: "safe", "nested": {secret: [secret]}})
    assert secret not in str(redacted)
    assert list(redacted) == ["[REDACTED:openai_key]", "nested"]
    assert redacted["[REDACTED:openai_key]"] == "safe"
    assert redacted["nested"]["[REDACTED:openai_key]"] == ["[REDACTED:openai_key]"]


def test_output_redact_secrets_default_and_disable(monkeypatch):
    monkeypatch.delenv("OUTPUT_REDACT_SECRETS", raising=False)
    assert get_settings().output_redact_secrets is True
    assert get_settings_without_secrets().output_redact_secrets is True

    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "0")
    assert get_settings().output_redact_secrets is False
    assert get_settings_without_secrets().output_redact_secrets is False

    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "invalid")
    with pytest.raises(ConfigError):
        get_settings()


def test_audit_config_error_fail_closed_and_max_input_boundary(monkeypatch):
    secret = "sk-proj-" + "m" * 24
    # Place secret straddling MAX_INPUT_CHARS boundary
    prefix = "a" * (audit.MAX_INPUT_CHARS - 10)
    raw = prefix + secret + " tail"
    tr = audit.trace(audit.new_request_id(), "sandbox_output", {"stdout": raw}, store_input=True)

    # input_sha256 must hash the original unredacted payload
    expected_payload = audit.classifier_payload("sandbox_output", {"stdout": raw})
    expected_sha = hashlib.sha256(expected_payload.encode("utf-8", "surrogatepass")).hexdigest()
    assert tr.input_sha256 == expected_sha
    assert tr.input_text is not None
    assert secret not in tr.input_text
    assert tr.input_truncated is True

    # Simulate ConfigError when reading settings in audit.py -> fail closed to True (redact)
    def broken_settings():
        raise ConfigError("broken config")

    monkeypatch.setattr(audit, "get_settings_without_secrets", broken_settings)
    guard = GuardEvaluation(
        decision=Decision.BLOCK,
        risk_score=100,
        owasp_tag=OwaspTag.LLM02,
        reason=f"Leaked {secret}",
        stage=Stage.OWASP_LLM,
        latency_ms=1,
    )
    entry = audit.decision_entry(tr, guard, session_id="s1", source="web", label="output screen")
    assert entry.audit is not None
    assert secret not in (entry.audit.reason or "")
    assert "[REDACTED:openai_key]" in (entry.audit.reason or "")

    plain = audit.plain_entry(
        audit.new_request_id(),
        session_id="s1",
        source="web",
        label="test",
        outcome="ERROR",
        reason=f"Failed with {secret}",
    )
    assert plain.audit is not None
    assert secret not in (plain.audit.reason or "")
    assert "[REDACTED:openai_key]" in (plain.audit.reason or "")


def test_secret_redacting_filter_child_logger_and_exc_info():
    secret = "AIza" + "K" * 35
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))

    root = logging.getLogger("test_redaction_root")
    root.handlers.clear()
    root.setLevel(logging.DEBUG)
    root.propagate = False
    root.addHandler(handler)

    install_log_redaction([root])
    # Idempotency check
    install_log_redaction([root])
    assert sum(isinstance(f, SecretRedactingFilter) for f in handler.filters) == 1

    child = logging.getLogger("test_redaction_root.child")
    child.info("Token leaked: %s", secret)

    try:
        raise RuntimeError(f"boom {secret}")
    except RuntimeError:
        child.exception("Failed handling %s", secret)

    logged = stream.getvalue()
    assert secret not in logged
    assert "[REDACTED:google_api_key]" in logged


def test_install_log_redaction_scrubs_core_loggers_under_web_topology():
    """Under `uvicorn app.main:app` the root logger has no handlers, so without
    a filtered fallback handler `core.*` WARNING+ records fall through to
    `logging.lastResort` unfiltered."""
    import uvicorn.config

    core_secret = "sk-proj-" + "w" * 24
    uvi_secret = "AIza" + "U" * 35
    names = ("", "uvicorn", "uvicorn.access", "uvicorn.error")
    saved = [
        (
            logging.getLogger(name),
            logging.getLogger(name).handlers[:],
            logging.getLogger(name).level,
            logging.getLogger(name).propagate,
            logging.getLogger(name).disabled,
        )
        for name in names
    ]
    saved_stderr = sys.stderr
    saved_stdout = sys.stdout
    err_stream = io.StringIO()
    out_stream = io.StringIO()
    try:
        root = logging.getLogger()
        root.handlers.clear()
        sys.stderr = err_stream
        sys.stdout = out_stream

        # Passing an isolated child logger must NOT mutate the global root logger.
        isolated = logging.getLogger("test_isolated_non_root")
        isolated.handlers.clear()
        install_log_redaction([isolated])
        assert root.handlers == []

        # Configure real Uvicorn logging topology (`root.handlers` remains empty).
        uvicorn.config.Config("app.main:app").configure_logging()
        assert root.handlers == []

        install_log_redaction(
            [
                logging.getLogger(),
                logging.getLogger("uvicorn"),
                logging.getLogger("uvicorn.access"),
                logging.getLogger("uvicorn.error"),
            ]
        )
        assert len(root.handlers) == 1

        logging.getLogger("core.web_topology").warning("token leaked: %s", core_secret)
        logging.getLogger("uvicorn.error").info("server error: %s", uvi_secret)

        logged = err_stream.getvalue()
        assert core_secret not in logged
        assert uvi_secret not in logged
        assert logged.count("[REDACTED:openai_key]") == 1
        assert logged.count("[REDACTED:google_api_key]") == 1
    finally:
        sys.stderr = saved_stderr
        sys.stdout = saved_stdout
        for lgr, handlers, level, propagate, disabled in saved:
            lgr.handlers[:] = handlers
            lgr.setLevel(level)
            lgr.propagate = propagate
            lgr.disabled = disabled


def _dashed_alphabet_secrets() -> list[tuple[str, str]]:
    """Minimum-length secrets of every pattern whose alphabet includes "-", ending in "-"."""
    return [
        ("agentguard_token", "ag_" + "0123456789ab_" + "x" * 19 + "-"),
        ("agentguard_token", "ags_" + "y" * 19 + "-"),
        ("anthropic_key", "sk-ant-" + "a" * 19 + "-"),
        ("openai_key", "sk-" + "b" * 19 + "-"),
        ("openai_key", "sk-proj-" + "b" * 19 + "-"),
        ("google_api_key", "AIza" + "C" * 34 + "-"),
        ("slack_token", "xoxb-" + "1" * 9 + "-"),
        ("jwt", "eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + "." + "c" * 9 + "-"),
    ]


@pytest.mark.parametrize(("kind", "secret"), _dashed_alphabet_secrets())
def test_secret_ending_in_hyphen_is_removed_completely(kind, secret):
    tag = f"[REDACTED:{kind}]"
    contexts = {
        "whole text": ("", ""),
        "start of text": ("", " trailing words"),
        "end of text": ("leading words ", ""),
        "parentheses": ("(", ")"),
        "quotes and comma": ('"', '", next'),
        "period": ("value ", ". Done"),
        "newline": ("line\n", "\nline"),
    }
    for name, (before, after) in contexts.items():
        res = redact_secrets(before + secret + after)
        assert res.text == before + tag + after, name
        assert res.count == 1, name
        assert res.kinds == (kind,), name
        # Idempotent: placeholders are never matched again.
        again = redact_secrets(res.text)
        assert again.text == res.text, name
        assert again.count == 0, name


def test_token_endings_keep_lengths_and_ordinary_words():
    # One character short of each minimum: not a recognised secret. (A short
    # "sk-ant-" key is still caught by the broader openai_key pattern.)
    for short in [
        "ags_" + "y" * 18 + "-",
        "sk-" + "b" * 18 + "-",
        "AIza" + "C" * 33 + "-",
        "xoxb-" + "1" * 8 + "-",
    ]:
        assert redact_secrets(f"x {short} y").count == 0, short
    # A fixed-length key: a "-" after its 39 characters is not part of it.
    google = "AIza" + "C" * 35
    assert redact_secrets(google + "-suffix").text == "[REDACTED:google_api_key]-suffix"
    assert redact_secrets(google + "C").count == 0
    # A dash-run secret swallows trailing dashes rather than leaving any behind.
    assert redact_secrets("sk-" + "b" * 20 + "--").text == "[REDACTED:openai_key]"
    # Ordinary hyphenated words are untouched.
    benign = "sk-learn task-runner my-xoxb-tool hf_ agent-ags_ well-known AIza-prefix"
    assert redact_secrets(benign).count == 0
    # Alphabets without "-" keep their word-boundary endings.
    for kind, secret in [
        ("aws_access_key", "AKIA" + "1234567890ABCDEF"),
        ("github_token", "ghp_" + "d" * 36),
        ("stripe_key", "sk_live_" + "f" * 24),
        ("huggingface_token", "hf_" + "g" * 30),
    ]:
        assert redact_secrets(f"{secret}-").text == f"[REDACTED:{kind}]-"
