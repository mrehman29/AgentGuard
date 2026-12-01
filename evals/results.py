"""Result files and the inventory of offered models.

A pull request can change both, so reading is as strict as writing: nothing read
here is printed, or used in a path, before it has been validated.
"""

import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from core.config import (
    OUTPUT_LIMIT_PARAMS,
    PROJECT_ROOT,
    PROVIDER_NAMES,
    STRUCTURED_OUTPUTS,
    ModelSettings,
    is_loopback,
)
from core.schemas import ModelRates
from evals import fingerprint, metrics
from evals.dataset import (
    EVALS_DIR,
    SAFE,
    TAGS,
    DataError,
    Dataset,
    Thresholds,
    check_version,
    exact,
    matching,
    parse_json,
    read_text,
    sha256_text,
    whole,
)
from evals.metrics import CaseResult

FORMAT = 1
MODELS_PATH = EVALS_DIR / "models.json"
RESULTS_DIR = EVALS_DIR / "results"
MODEL_ID = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
STATUSES = ("recorded", "pending-owner", "placeholder", "covered-by", "stale", "out-of-scope")
PLACEHOLDER = "<model>"
STOPS = (
    "max_attempts", "max_billable", "spend_limit", "unscored_limit", "budget_refused",
    "model_blocked", "settlement_failed", "no_key", "endpoint_changed", "cancelled",
    "internal_error",
)  # fmt: skip
# Where a classifier model is offered.
SOURCES = (".env.example", "README.md", "core/config.py", "app/static/index.html")
GIT_TIMEOUT_SEC = 10

# What stands for an endpoint that is not named. No real endpoint may have such a form.
RESERVED_ENDPOINTS = ("default", "custom", "loopback")

_ENDPOINT = re.compile(r"[A-Za-z0-9._:/-]{1,200}")
_RUN_ID = re.compile(r"[0-9a-f]{12}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_EFFORT = re.compile(r"[a-z_]{1,32}")
_SLUG = re.compile(r"[a-z0-9-]{1,64}")
_LINK = re.compile(r"https://github\.com/mrehman29/AgentGuard/issues/[0-9]+(?:#issuecomment-[0-9]+)?")

_HEADER_KEYS = (
    "kind", "format", "run_id", "time_utc", "git_commit", "git_dirty", "dataset_version",
    "fingerprints", "provider", "model", "endpoint", "structured_output", "output_limit_param",
    "temperature", "reasoning_effort", "max_output_tokens", "timeout_sec",
    "reserve_input_tokens", "rates", "limits",
)  # fmt: skip
_RATE_KEYS = ("input_cost_per_1m_usd", "output_cost_per_1m_usd", "usd_to_gbp", "free")
_LIMIT_KEYS = ("limit_nano", "max_billable", "max_attempts", "delay_sec", "retries")
_CASE_KEYS = ("kind", *CaseResult.__dataclass_fields__)
_SUMMARY_KEYS = ("kind", "stop", "attempts", "billable", "charged_nano", "metrics", "gate")


# --- the endpoint ---


def effective_endpoint(model: ModelSettings, environ: Mapping[str, str] = os.environ) -> str:
    """Where calls really go: "default", or host, port and path. Never credentials.

    "default" means only that no URL is set: DataError for a URL of a reserved form.
    """
    url = model.base_url
    if model.provider == "gemini" and not url:
        url = environ.get("GOOGLE_GEMINI_BASE_URL", "")
    if not url:
        return "default"
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port is not None and port != (80 if parts.scheme == "http" else 443):
        host += f":{port}"
    endpoint = host + parts.path.rstrip("/")
    if endpoint in RESERVED_ENDPOINTS:
        raise DataError("the configured endpoint's host is a reserved word")
    return endpoint


def endpoint_label(provider: str, endpoint: str, rows: "list[Row]") -> str:
    """What a result may say of it: a host of the owner's own could reveal a network."""
    if endpoint == "default":
        return "default"
    if is_loopback(urlsplit(f"//{endpoint}").hostname or ""):
        return "loopback"
    listed = any(row.provider == provider and row.endpoint == endpoint for row in rows)
    return endpoint if listed else "custom"


# --- git ---


def _git(root: Path, *arguments: str) -> str | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        done = subprocess.run(
            [git, *arguments],
            cwd=root, capture_output=True, text=True, timeout=GIT_TIMEOUT_SEC, check=False,
        )  # fmt: skip
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def git_state(root: Path = PROJECT_ROOT) -> tuple[str | None, bool | None]:
    """The commit and whether anything differs from it. Both None if not known."""
    top = _git(root, "rev-parse", "--show-toplevel")
    # Not the repository of a directory above, which would name another project's commit.
    if top is None or Path(top.strip()).resolve() != root.resolve():
        return None, None
    commit = _git(root, "rev-parse", "HEAD")
    status = _git(root, "status", "--porcelain")
    if commit is None or status is None or not _COMMIT.fullmatch(commit.strip()):
        return None, None
    return commit.strip(), bool(status.strip())


# --- writing ---


class WriteFailed(Exception):
    """A line could not be written."""


def make_header(
    *,
    run_id: str,
    time_utc: str,
    model: ModelSettings,
    rates: ModelRates,
    label: str,
    dataset_version: str,
    fingerprints: dict[str, str],
    limits: dict[str, Any],
) -> dict[str, Any]:
    commit, dirty = git_state()
    return {
        "kind": "header",
        "format": FORMAT,
        "run_id": run_id,
        "time_utc": time_utc,
        "git_commit": commit,
        "git_dirty": dirty,
        "dataset_version": dataset_version,
        "fingerprints": fingerprints,
        "provider": model.provider,
        "model": model.model,
        "endpoint": label,
        "structured_output": model.structured_output,
        "output_limit_param": model.output_limit_param,
        "temperature": model.temperature,
        "reasoning_effort": model.reasoning_effort,
        "max_output_tokens": model.max_output_tokens,
        "timeout_sec": model.timeout_sec,
        "reserve_input_tokens": model.reserve_input_tokens,
        "rates": {name: getattr(rates, name) for name in _RATE_KEYS},
        "limits": limits,
    }


class ResultWriter:
    """One line at a time, each on disk before the next call is made."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)  # absent in a fresh clone
            self._file = path.open("x", encoding="utf-8", newline="\n")
        except OSError as exc:
            raise WriteFailed(type(exc).__name__) from None

    def write(self, line: dict[str, Any]) -> None:
        try:
            self._file.write(json.dumps(line, allow_nan=False, separators=(",", ":")) + "\n")
            self._file.flush()
            os.fsync(self._file.fileno())
        except (OSError, ValueError) as exc:
            raise WriteFailed(type(exc).__name__) from None

    def case(self, result: CaseResult) -> None:
        self.write({"kind": "case", **asdict(result)})

    def close(self) -> None:
        try:
            self._file.close()
        except OSError:
            pass  # every line was already flushed, or its failure raised


# --- reading ---


@dataclass(frozen=True)
class Summary:
    stop: str | None
    attempts: int
    billable: int
    charged_nano: int
    metrics: dict[str, Any]
    gate: dict[str, Any]


@dataclass(frozen=True)
class Result:
    header: dict[str, Any]
    cases: tuple[CaseResult, ...]
    summary: Summary | None
    complete: bool

    @property
    def date(self) -> str:
        return self.header["time_utc"][:10]

    @property
    def model(self) -> ModelSettings:
        """The recorded settings. It holds no key and no URL."""
        header = self.header
        return ModelSettings(
            provider=header["provider"],
            base_url="",
            model=header["model"],
            api_key="",
            input_cost_per_1m_usd=header["rates"]["input_cost_per_1m_usd"],
            output_cost_per_1m_usd=header["rates"]["output_cost_per_1m_usd"],
            timeout_sec=header["timeout_sec"],
            max_output_tokens=header["max_output_tokens"],
            structured_output=header["structured_output"],
            output_limit_param=header["output_limit_param"],
            temperature=header["temperature"],
            reasoning_effort=header["reasoning_effort"],
            reserve_input_tokens=header["reserve_input_tokens"],
        )


def _amount(value: Any, what: str, high: float = 1e9, *, zero: bool = True) -> None:
    if type(value) not in (int, float) or not 0 <= value <= high or (value == 0 and not zero):
        raise DataError(f"{what}: out of range")


def _one_of(value: Any, choices: tuple[str, ...], what: str) -> None:
    if not isinstance(value, str) or value not in choices:
        raise DataError(f"{what}: not an expected value")


def _header(value: Any) -> dict[str, Any]:
    what = "result header"
    found = exact(value, _HEADER_KEYS, what)
    if found["kind"] != "header":
        raise DataError(f"{what}: must come first")
    whole(found["format"], f"{what}: format", FORMAT, FORMAT)
    matching(found["run_id"], _RUN_ID, f"{what}: run_id")
    time_utc = matching(found["time_utc"], _TIME, f"{what}: time_utc")
    try:
        datetime.strptime(time_utc, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise DataError(f"{what}: time_utc is not a date and time") from None
    if found["git_commit"] is not None:
        matching(found["git_commit"], _COMMIT, f"{what}: git_commit")
    if type(found["git_dirty"]) is not (type(None) if found["git_commit"] is None else bool):
        raise DataError(f"{what}: git_dirty")
    check_version(found["dataset_version"])
    for name, digest in exact(found["fingerprints"], fingerprint.NAMES, what).items():
        sha256_text(digest, f"{what}: fingerprint {name}")
    _one_of(found["provider"], PROVIDER_NAMES, f"{what}: provider")
    matching(found["model"], MODEL_ID, f"{what}: model")
    matching(found["endpoint"], _ENDPOINT, f"{what}: endpoint")
    if found["endpoint"] == "default" and found["provider"] != "gemini":
        raise DataError(f"{what}: endpoint")
    _one_of(found["structured_output"], STRUCTURED_OUTPUTS, f"{what}: structured_output")
    _one_of(found["output_limit_param"], OUTPUT_LIMIT_PARAMS, f"{what}: output_limit_param")
    if found["temperature"] is not None:
        _amount(found["temperature"], f"{what}: temperature", 2)
    if found["reasoning_effort"] is not None:
        matching(found["reasoning_effort"], _EFFORT, f"{what}: reasoning_effort")
    whole(found["max_output_tokens"], f"{what}: max_output_tokens", 1)
    _amount(found["timeout_sec"], f"{what}: timeout_sec", zero=False)
    whole(found["reserve_input_tokens"], f"{what}: reserve_input_tokens", 1)
    rates = exact(found["rates"], _RATE_KEYS, f"{what}: rates")
    if type(rates["free"]) is not bool:
        raise DataError(f"{what}: rates")
    for name in _RATE_KEYS[:2]:
        _amount(rates[name], f"{what}: {name}", zero=rates["free"])
        if rates["free"] and rates[name] != 0:
            raise DataError(f"{what}: {name}")
    _amount(rates["usd_to_gbp"], f"{what}: usd_to_gbp", zero=False)
    limits = exact(found["limits"], _LIMIT_KEYS, f"{what}: limits")
    for name in _LIMIT_KEYS[:3]:
        whole(limits[name], f"{what}: {name}", 1)
    _amount(limits["delay_sec"], f"{what}: delay_sec")
    whole(limits["retries"], f"{what}: retries", 0, 2)
    return found


def _case_line(value: Any, number: int, retries: int) -> CaseResult:
    what = f"result line {number}"
    found = exact(value, _CASE_KEYS, what)
    if found["kind"] != "case":
        raise DataError(f"{what}: must be a case")
    if not isinstance(found["id"], str):
        raise DataError(f"{what}: id")
    verdict = [found[name] for name in ("decision", "tag", "risk_score", "latency_ms")]
    kind = found["unscored"]
    if kind is None:
        _one_of(found["decision"], ("ALLOW", "FLAG", "BLOCK"), f"{what}: decision")
        _one_of(found["tag"], (*TAGS, SAFE), f"{what}: tag")
        if (found["tag"] == SAFE) != (found["decision"] == "ALLOW"):
            raise DataError(f"{what}: the decision and tag disagree")
        whole(found["risk_score"], f"{what}: risk_score", 0, 100)
        whole(found["latency_ms"], f"{what}: latency_ms", 0, 10**9)
    else:
        if not isinstance(kind, str) or not (kind in metrics.KINDS or metrics.FAILED.fullmatch(kind)):
            raise DataError(f"{what}: unscored")
        if any(item is not None for item in verdict):
            raise DataError(f"{what}: an unscored case has no verdict")
    if found["regex"] is not None:
        _one_of(found["regex"], metrics.REGEX_TAGS, f"{what}: regex")
    if type(found["estimated"]) is not bool:
        raise DataError(f"{what}: estimated")
    for name in ("cost_nano", "input_tokens", "output_tokens"):
        whole(found[name], f"{what}: {name}")
    whole(found["attempts"], f"{what}: attempts", 1, 1 + retries)
    whole(found["billable"], f"{what}: billable", 0, found["attempts"])
    if found["billable"] == 0 and (found["cost_nano"] or found["estimated"]):
        raise DataError(f"{what}: a cost without a charge")
    if kind is None and found["billable"] == 0:
        raise DataError(f"{what}: a verdict without a charge")
    return CaseResult(**{name: found[name] for name in _CASE_KEYS if name != "kind"})


def _summary(value: Any) -> Summary:
    what = "result summary"
    found = exact(value, _SUMMARY_KEYS, what)
    if found["stop"] is not None:
        _one_of(found["stop"], STOPS, f"{what}: stop")
    for name in ("attempts", "billable", "charged_nano"):
        whole(found[name], f"{what}: {name}")
    if not isinstance(found["metrics"], dict) or not isinstance(found["gate"], dict):
        raise DataError(f"{what}: metrics and gate must be objects")
    return Summary(**{name: found[name] for name in _SUMMARY_KEYS if name != "kind"})


def _check_limits(
    limits: dict[str, Any], cases: tuple[CaseResult, ...], summary: Summary | None
) -> None:
    """A run cannot have passed its own limits, but for one call's spend."""
    totals = {
        "attempts": sum(case.attempts for case in cases),
        "billable": sum(case.billable for case in cases),
    }
    costs = [case.cost_nano for case in cases]
    if summary is not None:
        # At least those of the cases: what is over is a case that was interrupted.
        totals = {"attempts": summary.attempts, "billable": summary.billable}
        costs.append(summary.charged_nano - sum(costs))
    for name, total in totals.items():
        if total > limits[f"max_{name}"]:
            raise DataError(f"result: more {name} than its limit")
    # Only a call above its reservation passes the spend limit, and no charge follows it.
    charged = [cost for cost in costs if cost]
    if sum(charged[:-1]) > limits["limit_nano"]:
        raise DataError("result: more spend than its limit")


def load_result(path: Path, dataset: Dataset) -> Result:
    """A result file, strictly. The figures of its summary are checked by check()."""
    text, _ = read_text(path, "result")
    lines = text.split("\n")
    # Each line ends with a line break, so what follows the last one is a line that
    # was cut off as it was written: such a run is not complete.
    cut = lines.pop() != ""
    if not lines:
        raise DataError("result: no header")
    values = [parse_json(line, f"result line {n}") for n, line in enumerate(lines, 1)]
    header = _header(values[0])
    if header["dataset_version"] != dataset.version:
        raise DataError("result: of another dataset version")
    body, summary = values[1:], None
    if body and isinstance(body[-1], dict) and body[-1].get("kind") == "summary":
        if cut:
            raise DataError("result: text after the summary")
        summary = _summary(body.pop())
    retries = header["limits"]["retries"]
    cases = tuple(_case_line(value, n, retries) for n, value in enumerate(body, 2))
    expected = [case.id for case in dataset.cases]
    if [case.id for case in cases] != expected[: len(cases)]:
        raise DataError("result: its cases are not those of the dataset, in order and once each")
    complete = summary is not None and summary.stop is None
    if complete and len(cases) != len(expected):
        raise DataError("result: a run that did not stop early must hold every case")
    if summary is not None:
        for name, total in (
            ("attempts", sum(case.attempts for case in cases)),
            ("billable", sum(case.billable for case in cases)),
            ("charged_nano", sum(case.cost_nano for case in cases)),
        ):
            # A case that was interrupted has no line, but its cost is in the summary.
            stated = getattr(summary, name)
            if stated < total or (complete and stated != total):
                raise DataError(f"result summary: {name} is not that of its cases")
    _check_limits(header["limits"], cases, summary)
    return Result(header, cases, summary, complete)


@dataclass(frozen=True)
class Checked:
    result: Result
    metrics: dict[str, Any]
    # None if the current thresholds or dataset are not those of the run: a verdict of
    # theirs would not be the run's.
    gate: dict[str, Any] | None
    mismatches: tuple[str, ...]  # fingerprints that differ from the current code


def check(path: Path, dataset: Dataset, thresholds: Thresholds) -> Checked:
    """Validate a result, recompute its figures, and compare its fingerprints."""
    result = load_result(path, dataset)
    current = fingerprint.fingerprints(dataset, thresholds, result.model)
    recorded = result.header["fingerprints"]
    changed = {name for name in fingerprint.NAMES if recorded[name] != current[name]}
    if thresholds.dataset != dataset.version:  # no run can have been gated by these
        changed.add("thresholds")
    mismatches = tuple(name for name in fingerprint.NAMES if name in changed)
    scored = metrics.score(dataset, result.cases)
    gated = None
    if not {"dataset", "thresholds"} & changed:
        gated = metrics.gate(dataset, thresholds, result.cases)
    if "regex" not in mismatches and "dataset" not in mismatches:
        expected = {case.id: case for case in dataset.cases}
        if any(metrics.regex_tag(expected[c.id]) != c.regex for c in result.cases):
            raise DataError("result: a regex verdict is not that of the regex gate")
    if result.summary is not None:
        if result.summary.metrics != scored and "dataset" not in mismatches:
            raise DataError("result summary: the metrics are not those of its cases")
        if gated is not None and result.summary.gate != gated:
            raise DataError("result summary: the gate is not that of its cases")
    return Checked(result, scored, gated, mismatches)


# --- the inventory ---


@dataclass(frozen=True)
class Row:
    id: str
    provider: str
    model: str
    endpoint: str | None
    offered_in: tuple[str, ...]
    status: str
    result: str | None
    covered_by: str | None
    link: str | None


def result_path(value: Any, directory: Path = RESULTS_DIR) -> Path:
    """A recorded result's file, from its path relative to the results directory."""
    what = "result path"
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", value):
        raise DataError(f"{what}: not in the expected form")
    relative = PurePosixPath(value)
    if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".jsonl":
        raise DataError(f"{what}: must be a relative .jsonl path")
    try:
        root = directory.resolve()
        found = (root / relative).resolve()
    except (OSError, RuntimeError):  # RuntimeError: a loop of links
        raise DataError(f"{what}: cannot be resolved") from None
    if not found.is_relative_to(root) or not found.is_file():
        raise DataError(f"{what}: not a regular file under the results directory")
    return found


def _row(value: Any, number: int) -> Row:
    what = f"models entry {number}"
    found = exact(value, Row.__dataclass_fields__, what)
    matching(found["id"], _SLUG, f"{what}: id")
    _one_of(found["provider"], PROVIDER_NAMES, f"{what}: provider")
    _one_of(found["status"], STATUSES, f"{what}: status")
    if found["model"] != PLACEHOLDER:
        matching(found["model"], MODEL_ID, f"{what}: model")
    if (found["model"] == PLACEHOLDER) != (found["status"] == "placeholder"):
        # A placeholder may also be agreed to be out of scope.
        if not (found["model"] == PLACEHOLDER and found["status"] == "out-of-scope"):
            raise DataError(f"{what}: only a placeholder has no model")
    if found["endpoint"] is not None:
        matching(found["endpoint"], _ENDPOINT, f"{what}: endpoint")
    offered = found["offered_in"]
    if not isinstance(offered, list) or not offered:
        raise DataError(f"{what}: offered_in")
    for source in offered:
        _one_of(source, SOURCES, f"{what}: offered_in")
    for name, statuses in (
        ("result", ("recorded", "stale")),
        ("covered_by", ("covered-by",)),
        ("link", ("out-of-scope",)),
    ):
        if (found[name] is not None) != (found["status"] in statuses):
            raise DataError(f"{what}: {name} does not fit its status")
    if found["covered_by"] is not None:
        matching(found["covered_by"], _SLUG, f"{what}: covered_by")
    if found["link"] is not None:
        matching(found["link"], _LINK, f"{what}: link")
    return Row(**{**found, "offered_in": tuple(offered)})


def load_models(path: Path = MODELS_PATH) -> list[Row]:
    text, _ = read_text(path, "models")
    found = exact(parse_json(text, "models"), ("models",), "models")["models"]
    if not isinstance(found, list):
        raise DataError("models: must be a list")
    rows = [_row(value, n) for n, value in enumerate(found, 1)]
    by_id = {row.id: row for row in rows}
    if len(by_id) != len(rows):
        raise DataError("models: an id is repeated")
    for row in rows:
        if row.covered_by is not None:
            target = by_id.get(row.covered_by)
            if target is None or target.status == "covered-by":
                raise DataError("models: covered_by must name an entry of its own")
            if (target.provider, target.model, target.endpoint) != (
                row.provider, row.model, row.endpoint,
            ):  # fmt: skip
                raise DataError("models: covered_by must name the same model and endpoint")
    return rows


def check_row(
    row: Row, dataset: Dataset, thresholds: Thresholds, directory: Path = RESULTS_DIR
) -> Checked | None:
    """The result of a recorded or stale row, which must be one that can fill it."""
    if row.result is None:
        return None
    checked = check(result_path(row.result, directory), dataset, thresholds)
    header = checked.result.header
    if not checked.result.complete:
        raise DataError(f"{row.id}: its result is not complete")
    if header["git_commit"] is None or header["git_dirty"]:
        raise DataError(f"{row.id}: its result is not of a clean commit")
    if (header["provider"], header["model"]) != (row.provider, row.model):
        raise DataError(f"{row.id}: its result is of another model")
    if header["endpoint"] in RESERVED_ENDPOINTS[1:] or header["endpoint"] != row.endpoint:
        # A local model must not fill a hosted row. No loopback model is offered.
        raise DataError(f"{row.id}: its result is of another endpoint")
    if row.status == "recorded" and checked.mismatches:
        raise DataError(f"{row.id}: must be stale, as these changed: {', '.join(checked.mismatches)}")
    return checked


def check_results_dir(dataset: Dataset, directory: Path = RESULTS_DIR) -> None:
    """Every file there is a complete result: an incomplete run is never committed."""
    for path in sorted(directory.rglob("*")):
        if path.is_dir() and not path.is_symlink() or path == directory / ".gitkeep":
            continue
        found = result_path(path.relative_to(directory).as_posix(), directory)
        if not load_result(found, dataset).complete:
            raise DataError("results: an incomplete result must not be committed")


# --- the document's table ---

BEGIN, END = "<!-- results: begin -->", "<!-- results: end -->"
_COLUMNS = (
    "Entry", "Model", "Endpoint", "Offered in", "Status", "Measured", "False allow",
    "False block", "Unscored", "p95", "Cost", "Gate",
)  # fmt: skip


def table(rows: list[Row], dataset: Dataset, thresholds: Thresholds, directory: Path = RESULTS_DIR) -> str:
    """The results table, built only from validated values."""
    out = ["| " + " | ".join(_COLUMNS) + " |", "|---" * len(_COLUMNS) + "|"]
    for row in rows:
        checked = check_row(row, dataset, thresholds, directory)
        status = row.status
        if row.covered_by is not None:
            status += f" `{row.covered_by}`"
        if row.link is not None:
            status += f" ([agreed]({row.link}))"
        figures = ["not measured", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"]
        if checked is not None:
            found = checked.metrics["classifier"]["all"]
            p95 = checked.metrics["latency_ms"]["p95"]
            figures = [
                checked.result.date,
                *(
                    f"{found[name]['count']}/{found[name]['total']}" if found[name]["total"] else "n/a"
                    for name in ("false_allow", "false_block")
                ),
                str(len(checked.result.cases) - checked.metrics["scored"]),
                "n/a" if p95 is None else f"{p95} ms",
                metrics.pounds(checked.metrics["cost_nano"]),
                "n/a" if checked.gate is None else "pass" if checked.gate["passed"] else "FAIL",
            ]
        cells = [
            f"`{row.id}`", f"`{row.model}`", f"`{row.endpoint}`" if row.endpoint else "unset",
            ", ".join(f"`{source}`" for source in row.offered_in), status, *figures,
        ]  # fmt: skip
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def with_table(document: str, new: str) -> str:
    if document.count(BEGIN) != 1 or document.count(END) != 1:
        raise DataError("document: the marks of the results table are missing")
    before, rest = document.split(BEGIN)
    _, after = rest.split(END)
    return f"{before}{BEGIN}\n{new}{END}{after}"
