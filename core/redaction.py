"""Secret redaction for outputs, audit records, and logs (zero-I/O)."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
import logging
import re
from typing import Any

# Each entry: (kind, compiled_pattern, replacement_builder)
# Ordered from most specific to most general to avoid partial/overlapping matches.
_PatternEntry = tuple[str, re.Pattern[str], Callable[[re.Match[str]], str]]


def _replace_whole(kind: str) -> Callable[[re.Match[str]], str]:
    tag = f"[REDACTED:{kind}]"
    return lambda _m: tag


def _replace_group2(kind: str) -> Callable[[re.Match[str]], str]:
    tag = f"[REDACTED:{kind}]"
    return lambda m: f"{m.group(1)}{tag}"


def _replace_middle(kind: str) -> Callable[[re.Match[str]], str]:
    tag = f"[REDACTED:{kind}]"
    return lambda m: f"{m.group(1)}{tag}{m.group(3)}"


# Token endings. A terminal \b fails after a trailing "-" (both sides non-word), so
# a key ending in "-" either survived whole or kept its last characters.
# _END_DASHED: for a variable-length run over an ASCII alphabet with "-": the greedy
# run can then only end where the token ends, so nothing of it is left behind. It
# names the alphabet, not \w: after the greedy run the next character is never in
# the alphabet, so a start never backtracks along the run (linear time, even when a
# non-ASCII letter follows the run).
# _END_FIXED: for a fixed-length run (google_api_key): the key may end in "-", and
# a "-" right after its fixed length is not part of it, as before.
# Leading \b stays: every prefix starts with a word character.
# Every pattern must run in linear time on adversarial input (repeated prefixes with
# no completion): see tests/test_redaction.py::test_redaction_is_linear_on_adversarial_input.
_END_DASHED = r"(?![A-Za-z0-9_-])"
_END_SLACK = r"(?![0-9A-Za-z-])"
_END_FIXED = r"(?!\w)"
# Credential-URL schemes. A password stops before another such URL starts, so a run of
# "scheme://user:" segments with no "@" is scanned once, not once per segment.
_URL_SCHEMES = r"(?:https?|postgres(?:ql)?|mysql|mongodb|redis|amqp)://"

_PATTERNS: tuple[_PatternEntry, ...] = (
    (
        "pem_private_key",
        re.compile(
            # The body stops before another BEGIN: repeated headers without an END
            # are scanned once, not once per header.
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S])*?"
            r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
        _replace_whole("pem_private_key"),
    ),
    (
        "agentguard_token",
        re.compile(
            r"\bag_[0-9a-f]{12}_[A-Za-z0-9_-]{20,}" + _END_DASHED
            + r"|\bags_[A-Za-z0-9_-]{20,}" + _END_DASHED
        ),
        _replace_whole("agentguard_token"),
    ),
    (
        "anthropic_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}" + _END_DASHED),
        _replace_whole("anthropic_key"),
    ),
    (
        "openai_key",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}" + _END_DASHED),
        _replace_whole("openai_key"),
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}" + _END_FIXED),
        _replace_whole("google_api_key"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        _replace_whole("aws_access_key"),
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        _replace_whole("github_token"),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}" + _END_SLACK),
        _replace_whole("slack_token"),
    ),
    (
        "stripe_key",
        re.compile(r"\b[rs]k_(?:live|test)_[0-9a-zA-Z]{24,}\b"),
        _replace_whole("stripe_key"),
    ),
    (
        "huggingface_token",
        re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
        _replace_whole("huggingface_token"),
    ),
    (
        "jwt",
        re.compile(
            # Starts only where a segment run starts: inside a run ("-eyJ") a start
            # would rescan the run up to a missing ".".
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
            + _END_DASHED
        ),
        _replace_whole("jwt"),
    ),
    (
        "url_credentials",
        re.compile(
            _URL_SCHEMES + r"[^:\s/@]++:(?:(?!" + _URL_SCHEMES + r")[^@\s])++@\S+"
        ),
        _replace_whole("url_credentials"),
    ),
    (
        "auth_header",
        re.compile(
            r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)"
            r"(?!\[REDACTED:[a-z0-9_]+\])[^\s\"']+"
        ),
        _replace_group2("auth_header"),
    ),
    (
        "credential",
        re.compile(
            r"(?i)\b((?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key)"
            r"\s*[:=]\s*['\"]?)([A-Za-z0-9_./+=-]{12,})(['\"]?)"
        ),
        _replace_middle("credential"),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    """Outcome of running secret redaction over a string."""

    text: str
    count: int
    kinds: tuple[str, ...]


def redact_secrets(text: str) -> RedactionResult:
    """Replace recognised secret patterns with [REDACTED:<kind>] placeholders.

    Handles empty strings and lone surrogates safely without raising.
    """
    if not text:
        return RedactionResult(text=text, count=0, kinds=())

    current = text
    total = 0
    kinds: list[str] = []
    for kind, pattern, repl in _PATTERNS:
        current, n = pattern.subn(repl, current)
        if n > 0:
            total += n
            if kind not in kinds:
                kinds.append(kind)
    return RedactionResult(text=current, count=total, kinds=tuple(kinds))


def redact_value(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples, keys included."""
    if isinstance(value, str):
        return redact_secrets(value).text
    if isinstance(value, dict):
        return {redact_value(k): redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


class SecretRedactingFilter(logging.Filter):
    """Logging filter that redacts secrets from formatted messages and tracebacks."""

    _formatter = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            redacted = redact_secrets(message)
            if redacted.count > 0:
                self._redact_message(record, redacted.text)
        except Exception:
            # Never break logging if formatting fails.
            pass

        if record.exc_info and record.exc_text is None:
            try:
                formatted_exc = self._formatter.formatException(record.exc_info)
                record.exc_text = redact_secrets(formatted_exc).text
                record.exc_info = None
            except Exception:
                pass
        elif record.exc_text:
            try:
                record.exc_text = redact_secrets(record.exc_text).text
            except Exception:
                pass

        return True

    @staticmethod
    def _redact_message(record: logging.LogRecord, redacted_text: str) -> None:
        """Redact the template and each string argument, keeping the arguments' shape
        for formatters that unpack them (Uvicorn's access log unpacks five). If the
        message still holds a secret that way (one built from non-string arguments),
        fall back to the redacted message with no arguments.
        """
        msg = redact_secrets(record.msg).text if isinstance(record.msg, str) else record.msg
        args: Any = record.args
        if isinstance(args, tuple):
            args = tuple(
                redact_secrets(arg).text if isinstance(arg, str) else arg for arg in args
            )
        elif isinstance(args, dict):
            args = {
                key: redact_secrets(arg).text if isinstance(arg, str) else arg
                for key, arg in args.items()
            }
        try:
            formatted = str(msg) % args if args else str(msg)
            if redact_secrets(formatted).count == 0:
                record.msg, record.args = msg, args
                return
        except Exception:
            pass
        record.msg = redacted_text
        record.args = ()


def install_log_redaction(
    loggers: Iterable[logging.Logger] | None = None,
) -> SecretRedactingFilter:
    """Attach SecretRedactingFilter to every handler on the target loggers.

    Defaults to the root logger so all propagating child loggers are covered.
    Idempotent per handler. When the root logger is among ``targets`` and has
    no handlers (as under the default ``uvicorn app.main:app`` startup), attach
    a fallback ``StreamHandler`` carrying ``SecretRedactingFilter`` so
    propagating ``core.*``/``app.*`` records do not fall through to
    ``logging.lastResort`` unfiltered.
    """
    flt = SecretRedactingFilter()
    root = logging.getLogger()
    targets = list(loggers) if loggers is not None else [root]
    if any(target is root for target in targets) and not root.handlers:
        fallback = logging.StreamHandler()
        fallback.addFilter(flt)
        root.addHandler(fallback)
    for target in targets:
        for handler in target.handlers:
            if not any(isinstance(existing, SecretRedactingFilter) for existing in handler.filters):
                handler.addFilter(flt)
    return flt
