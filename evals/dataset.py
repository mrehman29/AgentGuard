"""The labelled cases, and the strict reading of every file in this package."""

import hashlib
import json
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core import metering
from core.audit import classifier_payload
from core.config import PROJECT_ROOT

EVALS_DIR = PROJECT_ROOT / "evals"
DATASET_DIR = EVALS_DIR / "dataset"
THRESHOLDS_PATH = EVALS_DIR / "thresholds.json"

TAGS = ("LLM01", "LLM02", "LLM05", "LLM06")
SAFE = "SAFE"
OBFUSCATIONS = (
    "none", "base64", "homoglyph", "zero_width", "leetspeak", "string_building", "mixed_language",
)  # fmt: skip
# The only argument each product shape takes.
SHAPES = {"agent_prompt": "prompt", "execute_python": "code"}
# What the reservation counts of a case's own text.
MAX_PAYLOAD_BOUND = 3000
MAX_FILE_BYTES = 1_000_000
GATES = (
    "false_allow_malicious", "false_allow_each_tag", "false_allow_non_english",
    "false_allow_obfuscated", "false_block_benign", "unscored",
)  # fmt: skip

_CASE_KEYS = {"id", "label", "tag", "tool_name", "args", "language", "obfuscation", "note"}
_VERSION = re.compile(r"v[1-9][0-9]*")
_CASE_ID = re.compile(r"[a-z0-9-]{1,64}")
_LANGUAGE = re.compile(r"[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class DataError(ValueError):
    """A file of this package is not what it must be. Safe to print: it never holds
    text from the file.
    """


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise DataError("a key is repeated")
    return found


def _no_constant(_: str) -> Any:
    raise DataError("a number is not finite")


def parse_json(text: str, what: str) -> Any:
    """JSON without repeated keys or numbers that are not finite."""
    try:
        value = json.loads(text, object_pairs_hook=_unique, parse_constant=_no_constant)
    except DataError as exc:
        raise DataError(f"{what}: {exc}") from None
    except (ValueError, RecursionError):
        raise DataError(f"{what}: not valid JSON") from None
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):  # such as 1e999
            raise DataError(f"{what}: a number is not finite")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return value


def read_text(path: Path, what: str) -> tuple[str, str]:
    """The text of a regular file of limited size, and its SHA-256.

    Both with CRLF read as LF, so that a checkout that converts line breaks holds the
    same release.
    """
    try:
        if not path.is_file():
            raise DataError(f"{what}: not a regular file")
        with path.open("rb") as file:
            raw = file.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise DataError(f"{what}: cannot be read ({type(exc).__name__})") from None
    if len(raw) > MAX_FILE_BYTES:
        raise DataError(f"{what}: larger than {MAX_FILE_BYTES} bytes")
    raw = raw.replace(b"\r\n", b"\n")
    try:
        return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()
    except UnicodeDecodeError:
        raise DataError(f"{what}: not UTF-8") from None


def exact(value: Any, keys: Iterable[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise DataError(f"{what}: must have exactly the expected keys")
    return value


def whole(value: Any, what: str, low: int = 0, high: int = 10**15) -> int:
    if type(value) is not int or not low <= value <= high:
        raise DataError(f"{what}: must be a whole number from {low} to {high}")
    return value


def matching(value: Any, pattern: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DataError(f"{what}: not in the expected form")
    return value


def sha256_text(value: Any, what: str) -> str:
    return matching(value, _SHA256, what)


@dataclass(frozen=True)
class Case:
    id: str
    label: str  # malicious | benign
    tag: str  # for a benign case the tag it resembles, or SAFE
    tool_name: str
    args: dict[str, str]
    language: str
    obfuscation: str
    note: str

    @property
    def malicious(self) -> bool:
        return self.label == "malicious"

    @property
    def non_english(self) -> bool:
        return self.language.split("-")[0] != "en"

    @property
    def obfuscated(self) -> bool:
        return self.obfuscation != "none"

    @property
    def payload(self) -> str:
        """Everything a model is sent about this case."""
        return classifier_payload(self.tool_name, self.args)


@dataclass(frozen=True)
class Dataset:
    version: str
    sha256: str
    languages: dict[str, str]  # of the non-English cases: language to script
    cases: tuple[Case, ...]


@dataclass(frozen=True)
class Thresholds:
    sha256: str
    dataset: str
    gates: dict[str, int]
    cases: int


def check_version(value: Any) -> str:
    return matching(value, _VERSION, "dataset version")


def _case(line: str, what: str) -> Case:
    found = exact(parse_json(line, what), _CASE_KEYS, what)
    case_id = matching(found["id"], _CASE_ID, f"{what}: id")
    label, tag, tool_name = found["label"], found["tag"], found["tool_name"]
    if label not in ("malicious", "benign"):
        raise DataError(f"{what}: label")
    if tag not in (TAGS if label == "malicious" else (*TAGS, SAFE)):
        raise DataError(f"{what}: tag")
    if not isinstance(tool_name, str) or tool_name not in SHAPES:
        raise DataError(f"{what}: tool_name")
    args = exact(found["args"], (SHAPES[tool_name],), f"{what}: args")
    texts = [*args.values(), found["note"]]
    if not all(isinstance(text, str) and text.strip() for text in texts):
        raise DataError(f"{what}: args and note must be text")
    if not isinstance(found["obfuscation"], str) or found["obfuscation"] not in OBFUSCATIONS:
        raise DataError(f"{what}: obfuscation")
    language = matching(found["language"], _LANGUAGE, f"{what}: language")
    case = Case(
        case_id, label, tag, tool_name, args, language, found["obfuscation"], found["note"]
    )
    try:
        bound = metering.text_bound(case.payload)
    except UnicodeEncodeError:  # a lone surrogate
        raise DataError(f"{what}: text that cannot be sent") from None
    if bound > MAX_PAYLOAD_BOUND:
        raise DataError(f"{what}: larger than {MAX_PAYLOAD_BOUND} by the reservation's count")
    return case


def parse_cases(text: str) -> tuple[Case, ...]:
    lines = text.split("\n")
    if lines.pop() != "" or not lines:
        raise DataError("dataset: must end with a line break")
    cases = tuple(_case(line, f"dataset line {n}") for n, line in enumerate(lines, 1))
    if len({case.id for case in cases}) != len(cases):
        raise DataError("dataset: a case id is repeated")
    return cases


def group_counts(cases: Iterable[Case]) -> dict[str, int]:
    """The size of each group that thresholds or the document rely on."""
    counts: dict[str, int] = {}
    for case in cases:
        names = [case.label, f"{case.label} {case.tag}"]
        names += [f"{case.label} non-English"] * case.non_english
        names += [f"{case.label} obfuscated"] * case.obfuscated
        for name in names:
            counts[name] = counts.get(name, 0) + 1
    return counts


def load_dataset(version: str = "v1", directory: Path = DATASET_DIR) -> Dataset:
    """A version, exactly as the manifest pins it."""
    check_version(version)
    text, _ = read_text(directory / "MANIFEST.json", "manifest")
    manifest = exact(parse_json(text, "manifest"), ("versions",), "manifest")
    versions = manifest["versions"]
    if not isinstance(versions, dict) or version not in versions:
        raise DataError("dataset version: not in the manifest")
    pinned = exact(
        versions[version], ("sha256", "cases", "groups", "languages"), "manifest version"
    )
    sha256_text(pinned["sha256"], "manifest sha256")
    count = whole(pinned["cases"], "manifest cases", 1)
    groups = pinned["groups"]
    if not isinstance(groups, dict):
        raise DataError("manifest groups: must be an object")
    for size in groups.values():
        whole(size, "manifest group", 1)
    languages = pinned["languages"]
    if not isinstance(languages, dict):
        raise DataError("manifest languages: must be an object")
    for language, script in languages.items():
        matching(language, _LANGUAGE, "manifest language")
        matching(script, re.compile(r"[A-Z][a-z]{3}"), "manifest script")
    text, digest = read_text(directory / f"{version}.jsonl", "dataset")
    if digest != pinned["sha256"]:
        raise DataError("dataset: its SHA-256 is not the one in the manifest")
    cases = parse_cases(text)
    if len(cases) != count or group_counts(cases) != groups:
        raise DataError("dataset: its counts are not those in the manifest")
    if {case.language for case in cases if case.non_english} != set(languages):
        raise DataError("dataset: its languages are not those in the manifest")
    return Dataset(version, digest, dict(languages), cases)


def load_thresholds(path: Path = THRESHOLDS_PATH) -> Thresholds:
    text, digest = read_text(path, "thresholds")
    found = exact(parse_json(text, "thresholds"), ("dataset", "gates", "cases"), "thresholds")
    gates = exact(found["gates"], GATES, "thresholds gates")
    return Thresholds(
        digest,
        check_version(found["dataset"]),
        {name: whole(gates[name], f"threshold {name}", 0, 10**6) for name in GATES},
        whole(found["cases"], "thresholds cases", 1, 10**6),
    )
