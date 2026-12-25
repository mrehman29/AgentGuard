"""Secret redaction for outputs, audit records, and logs (zero-I/O)."""

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import logging
import re
from typing import Any, Protocol

# Each entry: (kind, pattern (a compiled regex or a _RunScan), replacement_builder)
# Ordered from most specific to most general to avoid partial/overlapping matches.
_PatternEntry = tuple[str, "_Substituter", Callable[[re.Match[str]], str]]


class _Substituter(Protocol):
    def subn(self, repl: Callable[[re.Match[str]], str], string: str) -> tuple[str, int]: ...


def _replace_whole(kind: str) -> Callable[[re.Match[str]], str]:
    tag = f"[REDACTED:{kind}]"
    return lambda _m: tag


def _replace_group2(kind: str) -> Callable[[re.Match[str]], str]:
    tag = f"[REDACTED:{kind}]"
    return lambda m: f"{m.group(1)}{tag}"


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
_URL_SCHEMES = r"(?:https?|postgres(?:ql)?|mysql|mongodb|redis|amqp)://"


class _RunScan:
    """A pattern whose starts share one run: every start inside the run, from a
    failed start to where the run ends, fails the same way. ``full`` is tried at
    each match of ``start``; when it fails, ``skip(text, i)`` gives where the next
    start may succeed, past the run, so the run is scanned once, not once per start
    (repeated prefixes with no completion stay linear). The match itself is the
    plain pattern: nothing it covers is left out.
    """

    def __init__(self, start: str, full: str, skip: Callable[[str, int], int]) -> None:
        self._start = re.compile(start)
        self._full = re.compile(full)
        self._skip = skip

    def subn(self, repl: Callable[[re.Match[str]], str], string: str) -> tuple[str, int]:
        parts: list[str] = []
        kept = pos = count = 0
        while (start := self._start.search(string, pos)) is not None:
            i = start.start()
            match = self._full.match(string, i)
            if match is None:
                pos = max(self._skip(string, i), i + 1)
                continue
            parts += (string[kept:i], repl(match))
            kept = pos = match.end()
            count += 1
        if not count:
            return string, 0
        parts.append(string[kept:])
        return "".join(parts), count


# Credential URLs: user, password and host may not hold whitespace or "@" (the
# password may hold "/", ":" and other schemes), so every start before the first
# whitespace or "@" ends its password there. If no "@" and host follow, none of
# those starts matches. A start whose user part fails (a "/" or "@" before ":") is
# retried from the next scheme: a user part never crosses one.
_URL_USER = re.compile(_URL_SCHEMES + r"[^:\s/@]++:")
_URL_PASSWORD_END = re.compile(r"[^@\s]+")


def _run_end(run: re.Pattern[str], text: str, i: int) -> int:
    match = run.match(text, i)
    return match.end() if match else i


def _url_skip(text: str, i: int) -> int:
    user = _URL_USER.match(text, i)
    if user is None:
        return i + 1
    end = _run_end(_URL_PASSWORD_END, text, user.end())
    return end if end > user.end() else i + 1


# JWT: the first segment is a run over the token alphabet, which "." ends. Every
# start inside it ends its first segment where the run ends, and what follows is the
# same for each, so a failed start fails for all of them.
_JWT_RUN = re.compile(r"[A-Za-z0-9_-]+")


def _jwt_skip(text: str, i: int) -> int:
    return _run_end(_JWT_RUN, text, i)


# A private key's BEGIN line, and the whole block. The body stops before another
# BEGIN: repeated headers without an END are scanned once, not once per header.
PEM_PRIVATE_KEY_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
PEM_PRIVATE_KEY = re.compile(
    PEM_PRIVATE_KEY_BEGIN.pattern + r"(?:(?!-----BEGIN )[\s\S])*?"
    r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)

# Assignments: `key = value`, `key: "value"`, and a quoted key of JSON or a Python
# dict, also inside a JSON string (each quote then has a backslash).
_KEY_CLOSE = r"(?:\\?[\"'])?"
_VALUE_OPEN = r"(?:\\?[\"'])?"
# The key's last words. They start the key, follow "_", "-" or another non-letter
# (DB_PASSWORD), or start a camelCase word (dbPassword). Opens group 1.
_CREDENTIAL_KEY = (
    r"(?i)((?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"
    r"(?:api[_-]?key|secret(?:[_-]?(?:access[_-]?)?key)?|token|password|passwd|pwd"
    r"|private[_-]?key)"
)
# No whitespace, so a cut at whitespace never splits a value (see core.audit).
_QUOTED_VALUE = r"(?:[^\s\"'\\]|\\[^\s\"']){12,}+"
CREDENTIAL_TAG = "[REDACTED:credential]"


def _replace_credential(match: re.Match[str]) -> str:
    """The key, then the placeholder. After a quoted key, a value without quotes (a JSON
    number) gets the key's quotes, so JSON and a Python literal stay valid.
    """
    key, quote = match.group(1, 2)
    opening = match.group(3) or match.group(4)
    if quote and not opening:
        return f"{key}{quote}{CREDENTIAL_TAG}{quote}"
    return f"{key}{opening}{CREDENTIAL_TAG}"


_PATTERNS: tuple[_PatternEntry, ...] = (
    (
        "pem_private_key",
        PEM_PRIVATE_KEY,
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
        _RunScan(
            r"\beyJ",
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" + _END_DASHED,
            _jwt_skip,
        ),
        _replace_whole("jwt"),
    ),
    (
        "url_credentials",
        _RunScan(_URL_SCHEMES, _URL_SCHEMES + r"[^:\s/@]++:[^@\s]++@\S+", _url_skip),
        _replace_whole("url_credentials"),
    ),
    (
        "auth_header",
        re.compile(
            r"(?i)(authorization" + _KEY_CLOSE + r"\s*[:=]\s*" + _VALUE_OPEN
            + r"(?:bearer|basic)\s+)(?!\[REDACTED:[a-z0-9_]+\])[^\s\"'\\]+"
        ),
        _replace_group2("auth_header"),
    ),
    (
        "credential",
        re.compile(
            _CREDENTIAL_KEY + "(" + _KEY_CLOSE + r")\s*[:=]\s*)"
            # A quoted value, up to its closing quote (kept, so JSON stays valid).
            + r"(?:(\\?[\"'])(?!\[REDACTED:)" + _QUOTED_VALUE + r"(?=\\?(?:[\"']|\Z))"
            # Any other value: a run of the token alphabet, and what is attached to it.
            + r"|(" + _VALUE_OPEN + r")[A-Za-z0-9_./+=-]{12,}+[^\s\"'\\,;&<>(){}\[\]]*+)"
        ),
        _replace_credential,
    ),
)
_DICT_CREDENTIAL_KEY = re.compile(_CREDENTIAL_KEY + r")\Z")
_DICT_CREDENTIAL_VALUE = re.compile(r"(?!\[REDACTED:)\S{12,}")
_DICT_AUTH_KEY = re.compile(r"(?i)authorization\Z")
_DICT_AUTH_VALUE = re.compile(r"(?i)((?:bearer|basic)\s+)(?!\[REDACTED:[a-z0-9_]+\])\S+")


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


def _redact_item(key: Any, value: Any) -> Any:
    """The value of one dict entry: redacted, and whole if its key names a credential."""
    clean = redact_value(value)
    if isinstance(key, str) and isinstance(clean, str):
        if _DICT_CREDENTIAL_KEY.search(key) and _DICT_CREDENTIAL_VALUE.fullmatch(clean):
            return CREDENTIAL_TAG
        if _DICT_AUTH_KEY.search(key):
            return _DICT_AUTH_VALUE.sub(r"\1[REDACTED:auth_header]", clean)
    return clean


def redact_value(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples, keys included."""
    if isinstance(value, str):
        return redact_secrets(value).text
    if isinstance(value, dict):
        return {redact_value(k): _redact_item(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


# Where a secret can start whose end the text may lack. Each start counts only if
# nothing after it has ended the value. A pattern added to _PATTERNS also needs its
# start and the characters that end its value here, and a sample in the cut tests.
_TOKEN_START = re.compile(
    r"\b(?:ags?_|sk-|AIza|AKIA|ASIA|gh[pousr]_|github_pat_|xox[baprs]-|[rs]k_(?:live|test)_|hf_)"
)
_TOKEN_STOP = re.compile(r"[^A-Za-z0-9_-]")
_JWT_START = re.compile(r"\beyJ")
_JWT_STOP = re.compile(r"[^A-Za-z0-9_.-]")
# Only with a user part: most URLs hold no password. A final "@" does not end one,
# because the pattern needs a host after it.
_URL_START = re.compile(_URL_SCHEMES + r"[^:\s/@]*+(?::|\Z)")
_URL_STOP = re.compile(r"[\s\"']|@(?!\Z)")
_CREDENTIAL_START = re.compile(_CREDENTIAL_KEY + _KEY_CLOSE + r"\s*+[:=]\s*+)(\\?[\"'])?")
_QUOTED_STOP = re.compile(r"[\s\"']")
_UNQUOTED_STOP = re.compile(r"[\s\"'\\,;&<>(){}\[\]]")
_UNFINISHED_RUN = 256


def drop_unfinished_private_key(text: str) -> str:
    """The text without a private key that starts in it but does not end there."""
    last = deque(PEM_PRIVATE_KEY_BEGIN.finditer(text), maxlen=1)
    if last and PEM_PRIVATE_KEY.match(text, last[0].start()) is None:
        return text[: last[0].start()]
    return text


def _tail(stop: re.Pattern[str], text: str, start: int) -> int:
    """Where the text after the last ``stop`` begins, looking from ``start`` on."""
    last = deque(stop.finditer(text, start), maxlen=1)
    return last[0].end() if last else start


def _unfinished_start(text: str, run: int) -> int:
    """Where the first secret starts that the end of the text may cut, in its last run.

    A start before the run (a key, then whitespace) is deliberately not considered: the
    value is then longer than _UNFINISHED_RUN, enough for the patterns. If the value
    itself holds a start, it is cut there: when that is within its first 12 characters,
    those before it are too few for the credential pattern, and stay.
    """
    starts = [len(text)]
    for start, stop in (
        (_TOKEN_START, _TOKEN_STOP), (_JWT_START, _JWT_STOP), (_URL_START, _URL_STOP)
    ):
        if (match := start.search(text, _tail(stop, text, run))) is not None:
            starts.append(match.start())
    quoted, unquoted = _tail(_QUOTED_STOP, text, run), _tail(_UNQUOTED_STOP, text, run)
    for match in _CREDENTIAL_START.finditer(text, run):
        if match.end() >= (quoted if match.group(2) else unquoted):
            starts.append(match.start())
            break
    return min(starts)


def drop_unfinished_secret(text: str) -> str:
    """The start of a longer text, without a secret that the cut may have left
    unfinished: the patterns may not recognise a fragment.
    """
    run = max(text.rfind(char) for char in " \t\r\n") + 1
    if len(text) - run > _UNFINISHED_RUN:
        run = _unfinished_start(text, run)
    # Last: the cut above can take the END line of a complete key.
    return drop_unfinished_private_key(text[:run])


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
