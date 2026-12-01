"""python -m evals plan | run | check | report. See docs/classifier_evaluation.md."""

import argparse
import asyncio
import os
import shlex
import sys
from pathlib import Path

from core import providers
from core.config import PROJECT_ROOT, amount_nano
from evals import metrics, results, runner
from evals.dataset import DataError, load_dataset, load_thresholds, parse_json, read_text
from evals.runner import Options, Outcome, Prepared, Refused, Target

PASSED, FAILED, REFUSED, INCOMPLETE, LOST = range(5)
DOCUMENT = PROJECT_ROOT / "docs" / "classifier_evaluation.md"
# Proposed call limits of one measurement: room for some retries and charged failures.
MAX_BILLABLE, MAX_ATTEMPTS = 160, 220
REQUIRED = ("expect_model", "expect_endpoint", "limit_gbp", "max_billable", "max_attempts")


def warnings(target: Target) -> list[str]:
    """What a live run does besides measuring. Shown before any spend."""
    model = target.model
    out = [
        "This uses the production ledger and the global cap, which is never reset.",
        "A charge above a reservation blocks the model: production classification with it"
        " stops until",
        f"  python -m core.storage unblock --provider {model.provider} --model {model.model}",
        "Fix the cause first: see Model blocks in README.md.",
        "A run that stops early exits 3. It cannot be resumed and what it spent is lost.",
        "That includes one stopped by --max-billable just under"
        f" {len(target.dataset.cases)} scored cases.",
    ]
    if model.free:
        out.append(
            "The model is declared free: the spend limit has no effect, and only"
            " --max-billable and --max-attempts bound the run."
        )
    return out


def plan(target: Target, delay_sec: float, retries: int) -> list[str]:
    cases, settings = target.dataset.cases, target.settings
    matched = {
        label: sum(metrics.regex_tag(c) is not None for c in cases if c.label == label)
        for label in ("malicious", "benign")
    }
    totals = {label: sum(c.label == label for c in cases) for label in matched}
    command = [
        "python", "-m", "evals", "run", "--run", "--dataset", target.dataset.version,
        "--expect-model", target.name, "--expect-endpoint", target.endpoint,
        "--max-billable", str(MAX_BILLABLE), "--max-attempts", str(MAX_ATTEMPTS),
    ]  # fmt: skip
    if delay_sec != runner.DEFAULT_DELAY_SEC:
        command += ["--delay-sec", str(delay_sec)]
    if retries != runner.DEFAULT_RETRIES:
        command += ["--retries", str(retries)]
    return [
        f"dataset: {target.dataset.version}, {len(cases)} cases, sha256 {target.dataset.sha256}",
        f"model: {target.name}",
        f"endpoint: {target.endpoint} (recorded as: {target.label})",
        f"intended calls: {len(cases)}, one for each case, before retries",
        f"largest reservation: {metrics.pounds(max(target.reservations))} a call",
        f"all reservations: {metrics.pounds(sum(target.reservations))} (the spend limit stops"
        " a run first)",
        "caps: session "
        + metrics.pounds(amount_nano(settings.session_budget_cap_gbp, up=False))
        + ", global "
        + metrics.pounds(amount_nano(settings.global_budget_cap_gbp, up=False)),
        f"regex gate, offline: matches {matched['malicious']}/{totals['malicious']} malicious"
        f" and {matched['benign']}/{totals['benign']} benign",
        "No call was made. To measure, with the owner's go-ahead and a limit of your choice:",
        "  " + shlex.join(command) + " --limit-gbp <GBP>",
        *warnings(target),
    ]


def _number(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m evals", description="Measure the classifier.", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("plan", "show what a run would do; makes no call"),
        ("run", "measure, with --run and every limit; otherwise as plan"),
    ):
        command = commands.add_parser(name, help=text, allow_abbrev=False)
        command.add_argument("--dataset", default="v1")
        command.add_argument("--delay-sec", type=_number, default=runner.DEFAULT_DELAY_SEC)
        command.add_argument("--retries", type=int, default=runner.DEFAULT_RETRIES)
        if name == "run":
            command.add_argument("--run", action="store_true", help="make live, billed calls")
            command.add_argument("--expect-model", metavar="PROVIDER/MODEL")
            command.add_argument("--expect-endpoint", metavar="ENDPOINT")
            command.add_argument("--limit-gbp", type=_number)
            command.add_argument("--max-billable", type=int)
            command.add_argument("--max-attempts", type=int)
    command = commands.add_parser("check", help="validate a result file", allow_abbrev=False)
    command.add_argument("file", type=Path)
    commands.add_parser("report", help="rebuild the document's results table", allow_abbrev=False)
    return parser


def _say(line: str, error: bool = False) -> None:
    """Print a line of a run that may have made calls, or a refusal. One that cannot be
    printed is lost: output must decide neither the run nor its exit status.
    """
    stream = sys.stderr if error else sys.stdout
    if stream is None:  # closed when the process started; print would use stdout
        return
    try:
        print(line, file=stream, flush=True)
    except (OSError, ValueError):  # such as a closed pipe, or a character it cannot encode
        pass


def _discard_broken_output() -> None:
    """Output that cannot be flushed would make the interpreter exit with 120."""
    for stream in (sys.stdout, sys.stderr):
        if stream is None:  # closed when the process started: nothing to flush
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            try:
                null = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(null, stream.fileno())
                finally:
                    os.close(null)
            except (OSError, ValueError):
                pass


async def _measure(prepared: Prepared, writer: results.ResultWriter) -> Outcome:
    try:
        return await runner.run_eval(prepared, writer, progress=_say)
    finally:
        try:
            await providers.aclose_clients()
        except Exception as exc:  # it must not replace the outcome
            _say(f"clients could not be closed ({type(exc).__name__})", error=True)


def _run(args: argparse.Namespace) -> int:
    options = Options(
        args.expect_model, args.expect_endpoint, args.limit_gbp, args.max_billable,
        args.max_attempts, args.delay_sec, args.retries,
    )  # fmt: skip
    prepared = runner.prepare(options, args.dataset)
    target = prepared.target
    print(f"measuring {target.name} at {target.endpoint}, session {prepared.session_id}")
    for line in warnings(target):
        print(line)
    writer = runner.open_result(prepared)
    print(f"result: {writer.path}", flush=True)
    try:
        outcome = asyncio.run(_measure(prepared, writer))
    except KeyboardInterrupt:  # a second one
        _say("interrupted; the ledger holds the spend", error=True)
        return INCOMPLETE
    except Exception as exc:  # calls may have been made, so never "refused"
        _say(f"unexpected error ({type(exc).__name__}); the ledger holds the spend", error=True)
        return INCOMPLETE
    finally:
        writer.close()
    found = runner.summary(target, outcome)
    for line in metrics.lines(found["metrics"], found["gate"]):
        _say(line)
    _say(
        f"run: {outcome.attempts} attempts, {outcome.billable} charged,"
        f" {metrics.pounds(outcome.charged_nano)} in total"
    )
    if outcome.overshoot:
        _say(f"a charge exceeded its reservation: {target.name} is now blocked")
    if outcome.error is not None:
        _say(f"unexpected error ({outcome.error}); the ledger holds the spend", error=True)
    if outcome.write_failed is not None:
        _say(f"the result could not be written ({outcome.write_failed})", error=True)
        return LOST if outcome.attempts else REFUSED
    if outcome.stop is not None:
        _say(f"incomplete: stopped by {outcome.stop}")
        return INCOMPLETE
    return PASSED if found["gate"]["passed"] else FAILED


def _check(path: Path) -> int:
    # The version chooses the dataset, and is validated before it names a file.
    text, _ = read_text(path, "result")
    header = parse_json(text.split("\n", 1)[0], "result line 1")
    version = header.get("dataset_version") if isinstance(header, dict) else None
    checked = results.check(path, load_dataset(version or ""), load_thresholds())
    for line in metrics.lines(checked.metrics, checked.gate):
        print(line)
    for name in checked.mismatches:
        print(f"stale: the {name} fingerprint is not the current one")
    if not checked.result.complete:
        stop = checked.result.summary.stop if checked.result.summary else "no summary"
        print(f"incomplete: {stop}")
        return INCOMPLETE
    passed = checked.gate is not None and checked.gate["passed"]
    return PASSED if passed and not checked.mismatches else FAILED


def _report() -> int:
    dataset, thresholds = load_dataset(), load_thresholds()
    results.check_results_dir(dataset)
    new = results.table(results.load_models(), dataset, thresholds)
    text, _ = read_text(DOCUMENT, "document")
    DOCUMENT.write_text(results.with_table(text, new), encoding="utf-8", newline="\n")
    print(new, end="")
    return PASSED


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "check":
            return _check(args.file)
        if args.command == "report":
            return _report()
        if args.command == "run" and args.run:
            missing = [name for name in REQUIRED if getattr(args, name) is None]
            if missing:
                options = ", ".join("--" + name.replace("_", "-") for name in missing)
                raise Refused(f"--run also needs {options}")
            status = _run(args)
            _discard_broken_output()
            return status
        for line in plan(runner.load_target(args.dataset), args.delay_sec, args.retries):
            print(line)
        return PASSED
    except (Refused, DataError) as exc:
        _say(f"refused: {exc}", error=True)
        return REFUSED
    except OSError as exc:
        _say(f"refused: {type(exc).__name__}", error=True)
        return REFUSED


if __name__ == "__main__":
    sys.exit(main())
