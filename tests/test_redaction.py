"""Tests for core.redaction, audit redaction, and log filtering (Issue #36 AC2)."""

import ast
import hashlib
import io
import json
import logging
import sys

import pytest

from core import audit
from core.config import ConfigError, get_settings, get_settings_without_secrets
from core.redaction import (
    SecretRedactingFilter,
    drop_unfinished_secret,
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

    surrogate_res = redact_secrets("bad\ud800 " + "AIza" + "Z" * 35)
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


def _assert_no_token_prefix(stored: str, secret: str) -> None:
    """No fragment of the secret: not whole, not cut off at the end of the stored copy."""
    assert secret not in stored
    for size in range(3, len(secret)):
        assert not stored.endswith(secret[:size]), f"kept {secret[:size]!r}"


@pytest.mark.parametrize("separator", [" ", "\n"])
def test_audit_config_error_fail_closed_and_max_input_boundary(monkeypatch, separator):
    secret = "sk-proj-" + "m" * 24
    # The serialized envelope before the value: the padding is counted from it, so the
    # token starts 10 characters before the stored copy ends and straddles the cut.
    envelope = audit.classifier_payload("sandbox_output", {"stdout": ""})
    lead = len(envelope) - len('"}}')
    escaped_separator = len(json.dumps(separator)) - 2
    prefix = "a" * (audit.MAX_INPUT_CHARS - 10 - lead - escaped_separator)
    raw = prefix + separator + secret + " tail"
    serialized = audit.classifier_payload("sandbox_output", {"stdout": raw})
    assert serialized.index(secret) == audit.MAX_INPUT_CHARS - 10
    tr = audit.trace(audit.new_request_id(), "sandbox_output", {"stdout": raw}, store_input=True)

    # input_sha256 must hash the original unredacted payload
    expected_sha = hashlib.sha256(serialized.encode("utf-8", "surrogatepass")).hexdigest()
    assert tr.input_sha256 == expected_sha
    assert tr.input_text is not None
    assert len(tr.input_text) == audit.MAX_INPUT_CHARS
    _assert_no_token_prefix(tr.input_text, secret)
    assert "sk-proj" not in tr.input_text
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


def _adversarial_inputs(size: int = 200_000) -> dict[str, str]:
    """Repeated secret prefixes that never complete: each once made a pattern rescan
    the rest of the text from every prefix (quadratic time)."""

    def repeat(unit: str, tail: str = "") -> str:
        return (unit * (size // len(unit) + 1))[:size] + tail

    return {
        "url scheme://user: without @": repeat("https://x:"),
        "database url without @": repeat("postgres://u:p"),
        "PEM headers without END": repeat("-----BEGIN PRIVATE KEY-----"),
        "sk- run ending in a non-ASCII letter": repeat("sk-", "é"),
        "sk-ant- run ending in a non-ASCII letter": repeat("sk-ant-", "é"),
        "ags_ run ending in a non-ASCII letter": repeat("ags_a-", "é"),
        "slack run ending in _": repeat("xoxb-", "_"),
        "jwt starts inside a run": repeat("eyJ-"),
        "url scheme://user: then a final @": repeat("https://x:", "@"),
        "url scheme://user: then @ and whitespace": repeat("https://x:", "@ "),
        "url scheme://user/ then @host": repeat("https://x/", "@h"),
        "jwt run after a hyphen-delimited prefix": "access-" + repeat("eyJ"),
        "jwt hyphen-delimited prefixes": repeat("access-eyJ"),
        "quoted credential without its closing quote": 'token="' + repeat("a!") + " ",
        "credential keys with no value": repeat("token "),
        "credential value of backslashes": 'token="' + repeat("\\"),
        "camelCase credential keys": repeat("aToken"),
        "authorization keys with no value": repeat("authorization: "),
        "credential assignments, then a stop": repeat("token=", ","),
        "quoted credential assignments": repeat('token="'),
        "url user parts, then a stop": repeat("https://u:", '"'),
        "jwt run, a dot, and an unfinished second segment": repeat("eyJ-", ".eyJ" + "-" * size),
    }


@pytest.mark.parametrize("name", sorted(_adversarial_inputs()))
def test_redaction_is_linear_on_adversarial_input(name):
    import time

    text = _adversarial_inputs()[name]
    start = time.perf_counter()
    result = redact_secrets(text)
    # Generous: each took 9-128 s before; linear time takes milliseconds.
    assert time.perf_counter() - start < 2.0, name
    assert isinstance(result.count, int)


def test_url_credentials_still_redacted_completely():
    for url in [
        "postgresql://admin:supersecret123@db.example.com:5432/prod",
        "https://user:pa/ss:w0rd@host.example/path?q=1",
        "redis://default:" + "p" * 40 + "@cache:6379",
    ]:
        res = redact_secrets(f"connect {url} now")
        assert res.text == "connect [REDACTED:url_credentials] now", url
    # A password may hold another scheme: the whole URL is still removed, user included.
    for url in [
        "https://alice:prefixhttps://nested:password@host.example/path",
        "postgres://u:p/a:s:s@db.example:5432/x",
        "mysql://admin:redis://x:y@db/z",
    ]:
        assert redact_secrets(f"connect {url} now").text == (
            "connect [REDACTED:url_credentials] now"
        ), url
    # A start whose user part fails does not hide the credential URL after it.
    assert redact_secrets("https://x/https://u:pw@host").text == (
        "https://x/[REDACTED:url_credentials]"
    )
    # Two credential URLs in one run of text are both removed.
    two = "https://a:b@h1/x,https://c:d@h2/y"
    assert "b@h1" not in redact_secrets(two).text
    assert "d@h2" not in redact_secrets(two).text


def test_jwt_after_a_hyphen_delimited_prefix_is_redacted():
    jwt = "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12
    for prefix in ("access-", "id-", "x-y-", "eyJ- "):
        assert redact_secrets(f"{prefix}{jwt} end").text == f"{prefix}[REDACTED:jwt] end", prefix
    # Not at a word boundary: unchanged, as before.
    assert redact_secrets(f"x_{jwt}").text == f"x_{jwt}"


def _stored(tool_name: str, args: dict | None = None, raw: str | None = None) -> audit.DecisionTrace:
    return audit.trace(audit.new_request_id(), tool_name, args, raw=raw, store_input=True)


def test_audit_redacts_input_values_before_serialization(monkeypatch):
    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "1")
    openai_key = "sk-proj-" + "n" * 24
    google_key = "AIza" + "P" * 35
    password = "s3cr3t-value-123"
    args = {
        "code": f'password="{password}"\nfirst line\n{openai_key}',
        "nested": {"items": [{"deep": f"token: {google_key}"}, (f"x {openai_key}",)]},
        openai_key: "a secret as a key",
    }
    tr = _stored("execute_python", args)
    original = audit.classifier_payload("execute_python", args)
    assert tr.input_sha256 == hashlib.sha256(original.encode("utf-8", "surrogatepass")).hexdigest()
    assert tr.input_text is not None
    for fragment in (password, "s3cr3t", openai_key, "sk-proj", google_key, "AIza"):
        assert fragment not in tr.input_text, fragment
    stored = json.loads(tr.input_text)
    assert stored["args"]["code"] == "password=\"[REDACTED:credential]\"\nfirst line\n[REDACTED:openai_key]"
    assert "[REDACTED:openai_key]" in stored["args"]
    assert stored["args"]["nested"]["items"][0]["deep"] == "token: [REDACTED:google_api_key]"
    assert tr.input_truncated is False

    raw = f'password="{password}"\n{openai_key}'
    tr_raw = _stored("execute_python", raw=raw)
    assert tr_raw.input_text is not None
    for fragment in (password, openai_key):
        assert fragment not in tr_raw.input_text
    raw_original = json.dumps({"tool_name": "execute_python", "raw": raw}, ensure_ascii=False)
    assert tr_raw.input_sha256 == hashlib.sha256(raw_original.encode("utf-8")).hexdigest()


def test_audit_redaction_failure_stores_no_text(monkeypatch):
    secret = "sk-proj-" + "f" * 24

    def broken(_value):
        raise RuntimeError("boom")

    monkeypatch.setattr(audit, "redact_value", broken)
    tr = _stored("execute_python", {"code": secret})
    assert tr.input_sha256 is not None
    assert tr.input_text is None


def test_audit_bounds_redaction_work_on_oversized_input(monkeypatch):
    secret = "sk-proj-" + "w" * 24
    seen: list[int] = []
    real = audit.redact_value

    def counting(value):
        seen.extend(len(item) for item in _strings_in(value))
        return real(value)

    monkeypatch.setattr(audit, "redact_value", counting)
    # Over the bound: the text is cut at the last whitespace before it, so the
    # secret that straddles the bound is dropped whole, not kept as a fragment.
    code = "word " * (audit.REDACT_BOUND_CHARS // 5 - 2) + "x" * 7 + " " + secret + " end"
    assert code.index(secret) < audit.REDACT_BOUND_CHARS < code.index(secret) + len(secret)
    tr = _stored("execute_python", {"code": code})
    assert sum(seen) <= audit.REDACT_BOUND_CHARS
    assert tr.input_truncated is True
    assert tr.input_text is not None and len(tr.input_text) == audit.MAX_INPUT_CHARS
    original = audit.classifier_payload("execute_python", {"code": code})
    assert tr.input_sha256 == hashlib.sha256(original.encode("utf-8")).hexdigest()

    # Without whitespace, many strings: the total is still bounded.
    seen.clear()
    many = {f"k{i}": "y" * 50_000 for i in range(20)}
    tr_many = _stored("execute_python", many)
    assert sum(seen) <= audit.REDACT_BOUND_CHARS
    assert tr_many.input_truncated is True


@pytest.mark.parametrize("separator", [":", " "])
@pytest.mark.parametrize("branch", ["args", "raw"])
@pytest.mark.parametrize(
    "target",
    [
        "AIza" + "Z" * 35,  # fixed length (the reviewer's case)
        "AKIA" + "Q" * 16,  # fixed length
        "sk-" + "B" * 20,  # minimum length
    ],
)
def test_audit_bound_keeps_no_fragment_when_redaction_shortens_the_text(
    monkeypatch, target, branch, separator
):
    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "1")
    # A long key before the bound redacts to a short placeholder: the text after it
    # moves forward by far more than REDACT_BOUND_CHARS - MAX_INPUT_CHARS, so a
    # fragment kept at the bound would land inside the stored copy.
    available = audit.REDACT_BOUND_CHARS - len("execute_python")
    if branch == "args":
        available -= len("code")
    lead = "sk-" + "A" * (available - 3 - len(separator) - (len(target) - 1))
    value = lead + separator + target
    assert len(value) == available + 1  # the bound cuts the target's last character
    if branch == "args":
        tr = _stored("execute_python", {"code": value})
        original = audit.classifier_payload("execute_python", {"code": value})
    else:
        tr = _stored("execute_python", raw=value)
        original = json.dumps({"tool_name": "execute_python", "raw": value}, ensure_ascii=False)
    assert tr.input_sha256 == hashlib.sha256(original.encode("utf-8")).hexdigest()
    assert tr.input_truncated is True
    assert tr.input_text is not None
    for size in range(4, len(target) + 1):
        assert target[:size] not in tr.input_text, f"kept {target[:size]!r}"
    assert "A" * 30 not in tr.input_text


# 0 extra lines: the bound falls inside the END line; 100: inside the body.
@pytest.mark.parametrize("extra_lines", [0, 100])
def test_audit_bound_drops_a_private_key_cut_before_its_end(monkeypatch, extra_lines):
    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "1")
    body = ("MIIB" + "Q" * 60 + "\n") * (audit.REDACT_BOUND_CHARS // 65 + extra_lines)
    # Split across two literals on purpose: a contiguous "-----BEGIN ... KEY-----"
    # window of 64+ characters in the raw source trips the secret scan's private-key
    # rule (gitleaks); the split keeps the runtime value identical without that window.
    pem = "-----BEGIN PRIVATE " + "KEY-----\n" + body + "-----END PRIVATE KEY-----"
    tr = _stored("execute_python", {"code": "key:\n" + pem})
    assert tr.input_truncated is True
    assert tr.input_text is not None
    assert "MIIB" not in tr.input_text
    assert "BEGIN PRIVATE KEY" not in tr.input_text
    assert json.loads(tr.input_text)["args"]["code"] == "key:\n"


@pytest.mark.parametrize("branch", ["args", "raw"])
@pytest.mark.parametrize(
    ("kind", "other_end"),
    [
        ("", "-----END PUBLIC KEY-----"),  # the reviewer's case
        ("RSA ", "-----END RSA PUBLIC KEY-----"),
        ("OPENSSH ", "-----END OPENSSH KEY-----"),
    ],
)
def test_audit_bound_another_end_line_does_not_finish_a_private_key(
    monkeypatch, branch, kind, other_end
):
    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "1")
    # The private key's own END line lies past the bound; an END line of another kind
    # lies inside it. Uncut, the whole block is one private key.
    value = (
        f"-----BEGIN {kind}PRIVATE KEY-----\nMIIB" + "Q" * 60 + f"\n{other_end}\n"
        + ("BODY" + "R" * 60 + "\n") * 5000
        + f"-----END {kind}PRIVATE KEY-----"
    )
    assert len(value) > audit.REDACT_BOUND_CHARS
    assert redact_secrets(value).text == "[REDACTED:pem_private_key]"
    if branch == "args":
        tr = _stored("execute_python", {"code": value})
        original = audit.classifier_payload("execute_python", {"code": value})
    else:
        tr = _stored("execute_python", raw=value)
        original = json.dumps({"tool_name": "execute_python", "raw": value}, ensure_ascii=False)
    assert tr.input_sha256 == hashlib.sha256(original.encode("utf-8")).hexdigest()
    assert tr.input_truncated is True
    assert tr.input_text is not None
    for fragment in ("PRIVATE KEY", "MIIB", "BODY", "RRRR"):
        assert fragment not in tr.input_text, fragment

    # Control: the private key ends inside the bound; text past the bound follows it.
    control = (
        "-----BEGIN PRIVATE KEY-----\nMIIB" + "Q" * 60 + "\n-----END PRIVATE KEY-----\n"
        + ("note " * (audit.REDACT_BOUND_CHARS // 5 + 100))
    )
    tr_control = _stored("execute_python", {"code": control})
    assert tr_control.input_truncated is True
    assert tr_control.input_text is not None
    assert tr_control.input_text.startswith(
        '{"tool_name": "execute_python", "args": {"code": "[REDACTED:pem_private_key]\\nnote '
    )
    assert "MIIB" not in tr_control.input_text


def _strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings_in(key)
            yield from _strings_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings_in(item)


def test_filter_keeps_access_log_arguments_formattable():
    from uvicorn.logging import AccessFormatter

    secret = "sk-proj-" + "v" * 24
    formatter = AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False)

    def access_record(path: str) -> logging.LogRecord:
        return logging.LogRecord(
            "uvicorn.access", logging.INFO, __file__, 1,
            '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:5000", "GET", path, "1.1", 200), None,
        )

    record = access_record(f"/run?key={secret}")
    assert SecretRedactingFilter().filter(record) is True
    assert isinstance(record.args, tuple) and len(record.args) == 5
    line = formatter.format(record)
    assert secret not in line
    assert line == '127.0.0.1:5000 - "GET /run?key=[REDACTED:openai_key] HTTP/1.1" 200 OK'

    # An ordinary access record is left exactly as it was.
    plain = access_record("/health")
    args = plain.args
    SecretRedactingFilter().filter(plain)
    assert plain.args is args
    assert formatter.format(plain) == '127.0.0.1:5000 - "GET /health HTTP/1.1" 200 OK'

    # A secret only visible once a non-string argument is formatted: message
    # redacted, arguments dropped (fail closed).
    class Holder:
        def __str__(self) -> str:
            return secret

    held = logging.LogRecord("core.x", logging.INFO, __file__, 1, "value %s", (Holder(),), None)
    SecretRedactingFilter().filter(held)
    assert held.args == ()
    assert held.getMessage() == "value [REDACTED:openai_key]"


# 32 characters of the token alphabet that no other pattern recognises.
_OPAQUE = "Zq9x" * 8


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ('"password": "', '"'),
        ('{"password":"', '"}'),
        ("{'password': '", "'}"),
        ('\\"password\\": \\"', '\\"'),
        ("DB_PASSWORD=", ""),
        ('"DB_PASSWORD": "', '"'),
        ("_token: ", ""),
        ("AWS_SECRET_ACCESS_KEY=", " "),
        ("client_secret = '", "'"),
        ("X-Api-Key: ", "\n"),
        ('"accessToken":"', '",'),
        ("dbPassword=", "&user=1"),
        ("password=", ", next"),
    ],
)
def test_credential_assignment_forms_are_redacted(before, after):
    text = f"x {before}{_OPAQUE}{after}"
    res = redact_secrets(text)
    assert res.text == f"x {before}[REDACTED:credential]{after}"
    assert (res.count, res.kinds) == (1, ("credential",))
    again = redact_secrets(res.text)
    assert (again.text, again.count) == (res.text, 0)


@pytest.mark.parametrize(
    ("before", "after"),
    [('"Authorization": "Bearer ', '"'), ("{'authorization': 'Basic ", "'}"),
     ('\\"Authorization\\": \\"Bearer ', '\\"')],
)
def test_quoted_authorization_key_is_redacted(before, after):
    assert redact_secrets(before + _OPAQUE + after).text == f"{before}[REDACTED:auth_header]{after}"


def test_credential_value_is_removed_to_its_end():
    symbols = "p@ss!" + "k#9$" * 4
    assert redact_secrets(f'"password": "{symbols}"').text == '"password": "[REDACTED:credential]"'
    assert redact_secrets(f"password={_OPAQUE}!@#tail next").text == (
        "password=[REDACTED:credential] next"
    )
    # Cut before its closing quote, it is still recognised.
    assert redact_secrets(f'"password": "{symbols}').text == '"password": "[REDACTED:credential]'


@pytest.mark.parametrize(
    "text",
    [
        "max_tokens=100000000000",
        '"token_count": "123456789012"',
        '"password": "short"',
        '"password": "two words of text"',
        '"password": null, "token": 123',
        "tokenizer: abcdefghijklmnop",
        "mypassword=abcdefghijklmnop",
        "password=p@ssw0rd!long1234",  # a documented limit: a symbol comes too early
        '"token": "[REDACTED:openai_key]"',
        "OPENAI_API_KEY=[REDACTED:openai_key]",
        '"Authorization": "Bearer [REDACTED:auth_header]"',
    ],
)
def test_credential_patterns_leave_other_text(text):
    res = redact_secrets(text)
    assert (res.text, res.count) == (text, 0)


@pytest.mark.parametrize("options", [{}, {"indent": 1}, {"separators": (",", ":")}])
def test_redacted_json_stays_valid(options):
    doc = {
        "db": {"DB_PASSWORD": _OPAQUE, "list": [{"clientSecret": "a\\b" + _OPAQUE}]},
        "Authorization": f"Bearer {_OPAQUE}", "plain": 'say "hi"', "token": 7,
    }
    # Numbers of 12 or more characters: whole, negative, and with an exponent.
    numbers = {"next_page_token": 1234567890123456, "api_key": -123456789012,
               "secret": 1.234567890123e300}
    text = json.dumps(doc | numbers, **options)
    expected = {
        "db": {"DB_PASSWORD": "[REDACTED:credential]",
               "list": [{"clientSecret": "[REDACTED:credential]"}]},
        "Authorization": "Bearer [REDACTED:auth_header]", "plain": 'say "hi"', "token": 7,
    }
    in_text = expected | dict.fromkeys(numbers, "[REDACTED:credential]")
    redacted = redact_secrets(text)
    assert json.loads(redacted.text) == in_text
    assert redact_secrets(redacted.text).count == 0
    # The same document: inside a JSON string, as a Python literal, and as a dict.
    nested = redact_secrets(json.dumps({"body": text})).text
    assert _OPAQUE not in nested and json.loads(json.loads(nested)["body"]) == in_text
    assert ast.literal_eval(redact_secrets(repr(doc | numbers)).text) == in_text
    assert redact_value(doc) == expected


@pytest.mark.parametrize(
    ("before", "quote"),
    [('"token": ', '"'), ("{'token':", "'"), ('\\"token\\": ', '\\"'), ("token: ", ""), ("token=", "")],
)
def test_a_value_without_quotes_gets_those_of_its_key(before, quote):
    redacted = redact_secrets(f"{before}123456789012, x").text
    assert redacted == f"{before}{quote}[REDACTED:credential]{quote}, x"
    assert redact_secrets(redacted).text == redacted


def test_redact_value_uses_the_key_of_a_value():
    value = {"password": _OPAQUE, "token": "short", "api_key": None, "note": _OPAQUE,
             "secret": {"token": _OPAQUE}, "pwd": "[REDACTED:openai_key]"}
    redacted = redact_value(value)
    assert redacted == value | {"password": "[REDACTED:credential]",
                                "secret": {"token": "[REDACTED:credential]"}}
    assert redact_value(redacted) == redacted


def test_audit_redacts_a_credential_named_by_its_key(monkeypatch):
    monkeypatch.setenv("OUTPUT_REDACT_SECRETS", "1")
    args = {"password": _OPAQUE}
    tr = _stored("login", args)
    original = audit.classifier_payload("login", args)
    assert tr.input_sha256 == hashlib.sha256(original.encode("utf-8")).hexdigest()
    raw = _stored("login", raw=json.dumps(args))
    for text in (tr.input_text, raw.input_text):
        assert text is not None and _OPAQUE not in text and "[REDACTED:credential]" in text


def _cut_samples() -> list[tuple[str, str]]:
    """(text, the secret bytes in it)."""
    long_password = "p@ss!" + "k#9$" * 200
    named = [(s, s) for _, s in _synthetic_secrets() if s.startswith(("ag", "sk-", "AIza", "AKIA", "xoxb"))]
    return [
        *named,
        ("ghp_" + "d" * 36, "d" * 36),
        ("eyJ" + "a" * 900 + ".eyJ" + "b" * 90 + "." + "c" * 43, "a" * 900),
        ("postgres://admin:supersecret123@db.example/x", "supersecret123"),
        ("Authorization: Bearer " + _OPAQUE, _OPAQUE),
        (f'"db_password": "{_OPAQUE}"', _OPAQUE),
        (f'{{"password":"{long_password}"}}', long_password),
        # The key is before the last run, and the value is longer than a short run.
        (f'"password": "{long_password}"', long_password),
        ("DB_PASSWORD = " + _OPAQUE * 12, _OPAQUE * 12),
        ("-----BEGIN PRIVATE " + "KEY-----\n" + ("Kx7" * 20 + "\n") * 9 + "-----END PRIVATE KEY-----",
         "Kx7" * 20),
    ]


@pytest.mark.parametrize("before", ["words before ", '{"n":"' + "y" * 400 + '","b":', "",
     '{"url":"https://a.example:80/x","token":"' + "y" * 400 + '","max_tokens":1,"b":'])
def test_no_cut_leaves_a_fragment_of_a_secret(before):
    for sample, secret in _cut_samples():
        text = before + sample
        at = text.index(secret)
        for end in range(at + 6, len(text) + 1):
            kept = redact_secrets(drop_unfinished_secret(text[:end])).text
            assert secret[:6] not in kept, (sample[:20], end)


def test_a_cut_keeps_ordinary_output_in_one_long_run():
    """Minified JSON: only the element at the cut may go, whatever its other text holds."""
    row = {"url": "https://a.example/x", "max_tokens": 100, "id": "task-1", "risk_level": 2,
           "at": "http://localhost:8080/tags_a/shelf_b", "disk-name": "tokenizer", "pwd": "/srv"}
    text = json.dumps([row] * 20, separators=(",", ":"))
    assert " " not in text
    start = text.index(',"', len(text) // 2)
    for end in range(start, start + 400):
        last = max(text.rfind(',"', 0, end), text.rfind("{", 0, end))
        kept = drop_unfinished_secret(text[:end])
        assert text.startswith(kept) and len(kept) >= last, end


def test_a_cut_keeps_text_that_holds_no_secret():
    assert drop_unfinished_secret("a" * 16384) == "a" * 16384
    assert drop_unfinished_secret("one two thr") == "one two "
    pem = "-----BEGIN PRIVATE " + "KEY-----\nMIIB\n-----END PRIVATE KEY-----"
    assert redact_secrets(drop_unfinished_secret(pem + "\nmore te")).text == (
        "[REDACTED:pem_private_key]\nmore "
    )


@pytest.mark.parametrize("name", sorted(_adversarial_inputs()))
def test_dropping_an_unfinished_secret_is_linear(name):
    import time

    text = _adversarial_inputs()[name]
    start = time.perf_counter()
    drop_unfinished_secret(text)
    assert time.perf_counter() - start < 2.0, name
