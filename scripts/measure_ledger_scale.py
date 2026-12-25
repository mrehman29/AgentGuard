"""Measure the ledger at scale for docs/server_database_decision.md (#59).

    .venv/bin/python scripts/measure_ledger_scale.py NEW_DIRECTORY [--rows 500000]
        [--processes 4] [--threads 2] [--seconds 60] [--runs 3] [--repo PATH]
        [--json] [--strict]

The directory must not exist; the databases are left in it. Put it on the disk
whose speed matters (not a tmpfs). --repo measures another checkout's code with
this script, for figures from before a change.

The fill, the same for every checkout: a ledger made by the code under test,
then rows in one transaction, all dated in the current UTC month and half of
them today, spread over 50 clients and 1,000 sessions. 10 % are estimated, 1 %
written off and 1 % cleared. Then 200 summary rows at the month start and 200
reservations, made and recorded unsettled through the tracker, that have
expired.

Phase 1 counts the SQLite instructions (VM steps) and the time of the reserve,
commit, charge_estimated and record_unsettled transactions of a busy client's
new session, at ledger sizes 0, 10k, 100k and --rows (only sizes up to --rows).

Phase 2 runs --processes processes of --threads threads each, on the largest
ledger, for --seconds, --runs times. Each thread reserves and commits with no
pause; a commit that fails is followed by record_unsettled, as the server
does. Counted: pairs, reserves refused by a database error, commits that
failed, calls lost (the commit and record_unsettled both failed), and the time
of each pair. At the end every committed reservation must be gone and have its
usage row, the maintained totals must match the rows, and the totals the caps
read must equal the direct sums of the rows: of the whole ledger, of two clients,
and of two filled sessions and every session of the run, tokens included. The CPU
time of the writer processes includes that of asking for the write lock each
millisecond.

The exit status is 1 if a call was lost, the totals drifted or a writer thread
ended with an unexpected error, and with --strict also if a reserve was refused
or a commit failed.
"""

import argparse
import json
import logging
import multiprocessing
import os
import platform
import sqlite3
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLIENTS, SESSIONS = 50, 1000
SIZES = (0, 10_000, 100_000)
HOLD = 0.001  # GBP held by each reservation: above any call's cost here
CAP = "1000000"  # far above anything spent here: no cap refuses a call
CAP_SETTINGS = (
    "SESSION_BUDGET_CAP_GBP", "GLOBAL_DAILY_BUDGET_CAP_GBP", "CLIENT_DAILY_BUDGET_CAP_GBP",
    "GLOBAL_MONTHLY_BUDGET_CAP_GBP", "CLIENT_MONTHLY_BUDGET_CAP_GBP",
)


def use(repo: Path, path: Path):
    """Import the code under test from repo, pointed at the ledger at path."""
    sys.dont_write_bytecode = True  # leave the checkout as it was
    logging.disable(logging.ERROR)  # the fill's unsettled reservations are logged
    sys.path.insert(0, str(repo))
    os.environ["SQLITE_DB_PATH"] = str(path)
    for name in CAP_SETTINGS:
        os.environ[name] = CAP
    for name in ("GLOBAL_BUDGET_CAP_GBP", "CLIENT_BUDGET_CAP_GBP", "LEDGER_RETENTION_DAYS"):
        os.environ.pop(name, None)
    from core import budget_store, storage
    from core.schemas import ModelRates, TokenUsage

    rates = ModelRates(
        provider="gemini", model="measure", input_cost_per_1m_usd=0.3,
        output_cost_per_1m_usd=2.5, usd_to_gbp=0.8,
    )
    return budget_store, storage, rates, TokenUsage


def fill(repo: Path, path: Path, rows: int) -> None:
    budget_store, storage, rates, usage = use(repo, path)
    tracker = budget_store.SessionBudgetTracker()
    now = time.time()
    month, today = storage.month_start(now), budget_store.day_start(now)

    def row(number):
        client = number % CLIENTS
        if number % 2:
            created = today + (number % 997) / 997 * (now - today)
        else:
            created = month + (number % 991) / 991 * (now - month)
        kind = number % 100
        return (
            f"c{client}:s{number % SESSIONS}", f"c{client}", 1 + number % 3000,
            number % 600, number % 50, 1000 + number % 100_000, created,
            int(kind < 10), now if kind == 0 else None, int(kind == 1),
        )

    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("BEGIN")
    conn.executemany(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at, estimated, written_off_at, cleared)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (row(number) for number in range(rows)),
    )
    conn.executemany(
        "INSERT INTO usage (session_id, client_id, prompt_tokens, candidates_tokens,"
        " thoughts_tokens, cost_nano, created_at, summary) VALUES (?, ?, 0, 0, 0, ?, ?, 1)",
        ((f"c{n % CLIENTS}:summary{n}", f"c{n % CLIENTS}", 50_000 + n, month)
         for n in range(200)),
    )
    conn.execute("COMMIT")
    conn.close()
    for number in range(200):
        held = tracker.reserve(f"c{number % CLIENTS}:late{number}", HOLD, rates=rates,
                               ttl_sec=0.001)
        tracker.record_unsettled(held, usage(prompt_tokens=10, candidates_tokens=2))
    time.sleep(0.01)  # all of them have expired


def steps(tracker, action) -> tuple[list[int], float]:
    """VM steps between BEGIN and COMMIT of each transaction action makes, and its time."""
    real = tracker._connect
    found: list[int] = []

    def counting():
        connection = real()
        done = [0]

        def tick():
            done[0] += 1
            return 0

        def trace(sql):
            if sql.startswith("BEGIN"):
                done[0] = 0
            elif sql.startswith("COMMIT"):
                found.append(done[0] * 10)

        connection.set_progress_handler(tick, 10)
        connection.set_trace_callback(trace)
        return connection

    tracker._connect = counting
    try:
        began = time.perf_counter()
        action()
        return found, time.perf_counter() - began
    finally:
        tracker._connect = real


def phase_one(repo: Path, path: Path, size: int) -> dict:
    budget_store, _, rates, usage_type = use(repo, path)
    tracker = budget_store.SessionBudgetTracker()
    usage = usage_type(prompt_tokens=300, candidates_tokens=40)
    session = "c7:measure"

    def one(action):
        work, took = steps(tracker, action)
        return {"steps": sum(work), "ms": took * 1000}

    reserved: list = []
    found = {"reserve": one(lambda: reserved.append(
        tracker.reserve(session, HOLD, rates=rates, ttl_sec=600)))}
    found["commit"] = one(lambda: tracker.commit(reserved[0], usage))
    held = tracker.reserve(session, HOLD, rates=rates, ttl_sec=600)
    found["charge_estimated"] = one(lambda: tracker.charge_estimated(held))
    unsettled = tracker.reserve(session, HOLD, rates=rates, ttl_sec=600)
    found["record_unsettled"] = one(lambda: tracker.record_unsettled(unsettled, usage))
    return {"rows": size, **found}


def writer(repo: str, path: str, prefix: str, threads: int, seconds: float, results) -> None:
    budget_store, _, rates, usage_type = use(Path(repo), Path(path))
    tracker = budget_store.SessionBudgetTracker()
    lock = threading.Lock()
    found = {"pairs": [], "refused": 0, "failed": 0, "lost": 0, "capped": 0, "committed": [],
             "errors": 0, "error_messages": []}

    def write(thread: int) -> None:
        end = time.monotonic() + seconds
        count = 0
        while time.monotonic() < end:
            count += 1
            began = time.perf_counter()
            try:
                held = tracker.try_reserve(
                    f"load:{prefix}t{thread}n{count % 5}", HOLD, rates=rates, ttl_sec=600
                )
            except sqlite3.OperationalError:
                with lock:
                    found["refused"] += 1
                continue
            if not isinstance(held, str):
                with lock:
                    found["capped"] += 1
                continue
            usage = usage_type(prompt_tokens=100 + count % 50, candidates_tokens=10)
            try:
                tracker.commit(held, usage)
            except Exception:
                with lock:
                    found["failed"] += 1
                try:
                    tracker.record_unsettled(held, usage)
                except Exception:
                    with lock:
                        found["lost"] += 1
                continue
            with lock:
                found["pairs"].append(time.perf_counter() - began)
                found["committed"].append(held)

    def guarded(thread: int) -> None:
        try:
            write(thread)
        except Exception as error:  # ends this thread: the run is reported as failed
            with lock:
                found["errors"] += 1
                found["error_messages"].append(f"{type(error).__name__}: {error}")

    workers = [threading.Thread(target=guarded, args=(n,)) for n in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    used = os.times()
    found["cpu_sec"] = used.user + used.system
    results.put(found)


def check(repo: Path, path: Path, prefix: str, committed: list[str], pairs: int) -> dict:
    budget_store, storage, _, _ = use(repo, path)
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TEMP TABLE done (id TEXT PRIMARY KEY)")
        conn.executemany("INSERT INTO done VALUES (?)", ((held,) for held in committed))
        (left,) = conn.execute(
            "SELECT COUNT(*) FROM reservations WHERE id IN (SELECT id FROM done)"
        ).fetchone()
        (rows,) = conn.execute(
            "SELECT COUNT(*) FROM usage WHERE session_id LIKE ? AND summary = 0",
            (f"load:{prefix}%",),
        ).fetchone()
        drift = (
            len(storage.usage_totals_drift(conn)) if hasattr(storage, "usage_totals_drift")
            else None
        )
        oracle = None
        if hasattr(budget_store, "_usage_totals"):
            now = time.time()
            oracle = True
            for column, value in ((None, ""), ("client_id", "load"), ("client_id", "c7")):
                for since in (budget_store.day_start(now), storage.month_start(now)):
                    expected = list(storage.direct_totals(conn, column, value, since))
                    expected[2:] = [0, 0, 0]
                    oracle &= list(budget_store._usage_totals(conn, column, value, since)) == expected
            # Sessions have no period, and are the one scope whose tokens are kept.
            sessions = [row[0] for row in conn.execute(
                "SELECT DISTINCT session_id FROM usage WHERE session_id LIKE ?",
                (f"load:{prefix}%",),
            )]
            for session in ("c7:s7", "c8:s8", *sessions):
                oracle &= (
                    tuple(budget_store._usage_totals(conn, "session_id", session))
                    == tuple(storage.direct_totals(conn, "session_id", session))
                )
        # One row a pair: a failed commit rolls its row back, and record_unsettled
        # writes to the reservation only.
        return {"reservations_left": left, "rows_missing": pairs - rows, "drift": drift,
                "oracle": oracle}
    finally:
        conn.close()


def phase_two(repo: Path, path: Path, run: int, options) -> dict:
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    processes = [
        context.Process(target=writer, args=(
            str(repo), str(path), f"r{run}p{n}", options.threads, options.seconds, results))
        for n in range(options.processes)
    ]
    for process in processes:
        process.start()
    done = [results.get(timeout=options.seconds + 600) for _ in processes]
    for process in processes:
        process.join(timeout=60)
        if process.exitcode != 0:
            raise SystemExit(f"a writer process ended with {process.exitcode}")
    times = sorted(t for found in done for t in found["pairs"])
    committed = [held for found in done for held in found["committed"]]
    found = {
        "run": run + 1,
        "pairs": len(times),
        "pairs_per_sec": len(times) / options.seconds,
        **{key: sum(f[key] for f in done)
           for key in ("refused", "failed", "lost", "capped", "errors")},
        "error_messages": [message for f in done for message in f["error_messages"]],
        "p50_ms": times[len(times) // 2] * 1000 if times else None,
        "p99_ms": times[int(len(times) * 0.99)] * 1000 if times else None,
        "max_ms": times[-1] * 1000 if times else None,
        "cpu_sec": sum(f["cpu_sec"] for f in done),
    }
    found.update(check(repo, path, f"r{run}p", committed, len(times)))
    return found


def child_json(repo: Path, task: str, *args) -> dict:
    """Run one task in a fresh process, so the code under test is imported once per ledger."""
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    process = context.Process(target=_task, args=(results, str(repo), task, *map(str, args)))
    process.start()
    found = results.get(timeout=3600)
    process.join(timeout=60)
    if isinstance(found, str):
        raise SystemExit(found)
    return found


def _task(results, repo: str, task: str, path: str, size: str) -> None:
    try:
        if task == "fill":
            fill(Path(repo), Path(path), int(size))
            results.put({})
        else:
            results.put(phase_one(Path(repo), Path(path), int(size)))
    except BaseException as error:  # reported by the parent
        results.put(f"{task} failed: {type(error).__name__}: {error}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--rows", type=int, default=500_000)
    parser.add_argument("--processes", type=int, default=4)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", help="print one JSON object only")
    parser.add_argument("--strict", action="store_true",
                        help="also fail on refused reserves and failed commits")
    options = parser.parse_args()
    repo = options.repo.resolve()
    if not (repo / "core" / "budget_store.py").is_file():
        print(f"{repo} has no core/budget_store.py: not a checkout of this project",
              file=sys.stderr)
        return 2
    directory = options.directory.resolve()
    directory.mkdir()
    say = (lambda *a, **k: None) if options.json else print
    say(f"{platform.platform()}, Python {platform.python_version()},"
        f" SQLite {sqlite3.sqlite_version}, {os.cpu_count()} CPUs, directory {directory},"
        f" code {repo}")

    sizes = [size for size in SIZES if size <= options.rows]
    if options.rows not in sizes:
        sizes.append(options.rows)
    first = []
    for size in sizes:
        path = directory / f"ledger-{size}.db"
        child_json(repo, "fill", path, size)
        first.append(child_json(repo, "steps", path, size))
    say("\n| Usage rows | reserve steps | commit steps | charge_estimated steps |"
        " record_unsettled steps | reserve ms | commit ms |")
    say("|---|---|---|---|---|---|---|")
    for found in first:
        say(f"| {found['rows']:,} | {found['reserve']['steps']:,} | {found['commit']['steps']:,}"
            f" | {found['charge_estimated']['steps']:,} | {found['record_unsettled']['steps']:,}"
            f" | {found['reserve']['ms']:.1f} | {found['commit']['ms']:.1f} |")

    path = directory / f"ledger-{options.rows}.db"
    second = []
    say(f"\n{options.processes} processes x {options.threads} threads, {options.seconds:g} s"
        f" a run, {options.rows:,} rows")
    say("| Run | Pairs/s | Refused | Failed commits | Lost | Errors | Pair p50 ms | p99 ms | max ms |"
        " CPU s | Drift | Oracle |")
    say("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for run in range(options.runs):
        found = phase_two(repo, path, run, options)
        second.append(found)

        def figure(value):
            return "n/a" if value is None else f"{value:.1f}"

        say(f"| {found['run']} | {found['pairs_per_sec']:.1f} | {found['refused']} |"
            f" {found['failed']} | {found['lost']} | {found['errors']} |"
            f" {figure(found['p50_ms'])} |"
            f" {figure(found['p99_ms'])} | {figure(found['max_ms'])} |"
            f" {figure(found['cpu_sec'])} |"
            f" {'n/a' if found['drift'] is None else found['drift']} |"
            f" {'n/a' if found['oracle'] is None else found['oracle']} |", flush=True)

    lost = sum(f["lost"] + f["reservations_left"] + f["rows_missing"] for f in second)
    drift = None if second[0]["drift"] is None else sum(f["drift"] for f in second)
    errors = sum(f["errors"] for f in second)
    for found in second:
        for message in found["error_messages"]:
            print(f"run {found['run']}: a writer thread ended: {message}", file=sys.stderr)
    bad = lost > 0 or errors > 0 or bool(drift) or any(f["oracle"] is False for f in second)
    if options.strict:
        bad = bad or any(f["refused"] or f["failed"] or f["capped"] for f in second)
    if options.json:
        print(json.dumps({"sqlite": sqlite3.sqlite_version, "steps": first, "runs": second,
                          "lost": lost, "drift": drift, "errors": errors, "ok": not bad}))
    else:
        print(f"\nlost {lost}, drift {'n/a' if drift is None else drift},"
              f" errors {errors},"
              f" {'FAILED' if bad else 'ok'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
