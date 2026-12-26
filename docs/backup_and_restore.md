# AgentGuard Storage: Retention, Backup, and Restore Guide

This document describes the retention management, schema versioning, and backup/restore procedures for AgentGuard (Story #41).

## 1. Retention Settings

AgentGuard stores token usage metrics and audit log entries in its SQLite database (`SQLITE_DB_PATH`, default: `data/guard_state.db`). To prevent unbounded disk growth while preserving strict budget cap guarantees, AgentGuard provides configurable retention policies.

### Configuration (`.env` or Environment Variables)

- `LEDGER_RETENTION_DAYS`: Number of days to retain detailed audit entries and granular usage rows (default: `0`, meaning retention pruning is disabled by default and records are kept indefinitely). Set to an integer > 0 (e.g. `30`) to prune records older than that window when running retention.
- `CLIENT_DAILY_BUDGET_CAP_GBP` / `CLIENT_MONTHLY_BUDGET_CAP_GBP`: Default daily and monthly caps for clients (defaults: `0.10`, `1.00`; `CLIENT_BUDGET_CAP_GBP` is the older name of the daily cap).

### Cap Invariance Guarantee

> [!IMPORTANT]
> **Retention never alters what counts against a session cap, or against a client or global cap of the current UTC day or month.**
> `usage` rows older than the window (`created_at > 0 AND created_at < cutoff`) are added to one summary row per `(session_id, client_id, cleared, estimated, UTC month)`, holding their exact integer sum with `created_at` set to the start of that month (schema v5; older summaries have `created_at = 0.0`). A retention window shorter than a month therefore keeps the month's total. The window is at least a day, so nothing of the current UTC day is pruned. Measured and estimated spend are never added together. Later prunes merge into that summary, and merge any second summary a reset has brought into the same group.
> **Written-off rows are never folded** and stay in the table, as do **model blocks**.
> Legacy rows (made before schema v2, `created_at = 0.0`) are **never deleted**.
> **No reservation is ever deleted by retention.** An expired reservation counts as estimated spend, and can still be committed if its call finishes late. Reservations left by processes that died therefore stay in the table and keep counting until written off or cleared by a reset.
>
> Summary rows keep only their month. Rows with `created_at = 0.0` (legacy rows and summaries made before schema v5) count against session caps but in no daily or monthly period (Story #39).

Old audit `entries` are deleted; entries with no readable time are kept.

### Who may reset

Resetting a session also lowers its client's spend, so it reopens the client cap. Only an administrator may reset a session or a client; Story #33's routes enforce this. Global spend is never lowered by a reset.

### How a prune runs

A prune is **not one transaction**. It is a series of short ones, so that calls can keep using the ledger:

- Each transaction removes at most 500 entries and 500 usage rows and adds those rows to their summaries. How long it holds the write lock does not grow with the ledger, with the amount to prune, or with the size of one session or client.
- After each one the prune waits 0.125 s. That is longer than the longest sleep of a waiting SQLite writer (0.1 s), so waiting calls get the lock in the gap.
- **Every committed transaction leaves session, client and global totals as they were.** While a prune runs, and after one that stopped early, some old rows are summarised and others not yet.
- **Stopping is safe.** After an error, a cancelled `aapply_retention` (it stops after the transaction in progress) or a killed process, committed work stays. Run the prune again to finish it. The command prints counts only when it completes.
- **One prune runs on a ledger at a time.** A second one (command, cron job, `apply_retention` or `aapply_retention`, in any process) fails at once with `A prune is already running` and changes nothing; the command exits with status 1. Two prunes would take turns at the write lock and leave calls no gap. The lock is on `<db>.prune.lock`, created like `<db>.lock` (mode `0600`, same account), and ends with the prune, also after an error, a cancellation or a kill. Never delete the file.
- A backup during a prune is safe: it copies the ledger as of one committed transaction. Restore refuses while a prune runs.
- While calls keep the ledger busy, the prune asks for the write lock every millisecond. It stops with `database is locked` only after 60 s without getting it once. Run it again.

It takes time: the pauses alone are 0.125 s for every 500 rows (about 2 minutes for 500,000). Measured before schema 6 on a local ext4 disk with one audit entry per usage row (since schema 6 the totals' triggers also run for each row folded or deleted): 100,000 usage rows in 20,000 sessions took 32 s, with no single lock over 0.08 s; 500,000 rows took 2 to 5 minutes depending on the number of sessions and the load, with no single lock over 0.41 s. Another disk will differ.

The first start of this version on an existing ledger builds the index that finds summaries, in one transaction that grows with the ledger (0.25 s with 500,000 usage rows). The first start of schema 6 adds up the usage totals ([below](#upgrading-to-schema-version-6)).

### Known limit: sustained writing

Before schema 6, every reservation and every commit added up the usage rows of the period under the write lock, and on a large ledger sustained writing made calls fail with `database is locked`, with or without a prune ([issue #59](https://github.com/mrehman29/AgentGuard/issues/59)). Since schema 6 they read maintained totals, and every writer asks for the lock every millisecond.

Measured: 500,000 usage rows of the current month, 4 processes of 2 threads writing without pause for 60 s, 3 runs, on a local ext4 disk. No reservation was refused, no commit failed and no call was lost; the slowest reserve and commit pair took 0.92 s. The code before schema 6 had 172 reservations refused, 11 commits failed and 8 calls lost in the same test, with pairs of up to 9.9 s. Details: [server database decision](server_database_decision.md#sustained-writers-at-scale-59).

Outside that load the limit remains:

- More writers, a slower or network disk, or a [`check-totals --repair`](#checking-the-usage-totals) of a large ledger (which holds the write lock while it adds up every row) can still make a call wait past the 5 s busy timeout. Prunes, resets and write-offs work in short transactions, but they are more writers too.
- A refused reservation blocks the call.
- A commit is tried twice. If both fail, the call is blocked and a second, smaller write raises its reservation to the known cost. The reservation counts, and turns into estimated spend when it expires. If that write fails as well, it counts at its original amount: any excess over it, and a model block, are lost (logged).

### Running Retention Pruning

Retention pruning runs via CLI or cron only (never automatically on request paths):

#### Storage CLI
```bash
# Reads SQLITE_DB_PATH and LEDGER_RETENTION_DAYS from settings by default,
# automatically migrates schema if needed, and applies retention pruning:
.venv/bin/python -m core.storage prune

# Or specify database and retention days explicitly (the database must exist):
.venv/bin/python -m core.storage prune --db data/guard_state.db --days 30
```

#### Python API
```python
from core.budget_store import get_tracker

tracker = get_tracker()
# Synchronous
stats = tracker.apply_retention(retention_days=30)
# Asynchronous (non-blocking)
stats = await tracker.aapply_retention(retention_days=30)
```

---

## 2. Backup Procedure

AgentGuard databases operate in SQLite WAL (Write-Ahead Logging) mode. Copying the active `.db` file using standard OS commands (`cp`, `rsync`) while transactions are running can yield a corrupted or inconsistent snapshot.

AgentGuard utilizes the **SQLite Online Backup API** (`sqlite3.Connection.backup`), which locks pages safely and writes out a complete, clean, self-contained database file. A backup is written to a temporary file that has permissions `0600` from its creation, and replaces the destination only when complete. The command refuses a destination that is the source, one of the source's journal files, or a ledger that is in use.

Before upgrading an older ledger, startup copies it to `<db>.v5.bak`, `<db>.v4.bak`, `<db>.v3.bak` or `<db>.v2.bak` for a version 5, 4, 3 or 2 ledger, or `<db>.v1.bak` for an older one. If that name is taken, the copy gets a new name, such as `<db>.v2.bak.<number>`; existing copies are never overwritten. A failed upgrade leaves its copy behind, so take the name from the successful upgrade's log line, `backed up the ledger to ...`.

### Upgrading to schema version 3

Version 3 holds money as whole nano-pounds (spend and reservations rounded up, caps down: at most 1 nano-pound a row), marks estimated and written-off spend, and keeps model blocks.

1. **Stop every process that uses the ledger.** A process still running the old code would fail to commit to the new tables and then delete the reservation, losing a billed call.
2. Start the new version, or run `python -m core.storage migrate`.

The upgrade takes the ledger's lock exclusively. While another process has an old ledger open, a start refuses after 5 s; while another start is upgrading it (or a restore runs), it waits up to 120 s. **Processes from before Story #41 take no lock and cannot be detected: stop them yourself.** The rebuild is one transaction and either completes or changes nothing. Measured on a local ext4 disk, with the copy: 100,000 usage rows took about 1 s, 500,000 about 5 s and 2,000,000 about 17 s. A ledger that needs more than 120 s makes waiting starts give up (the upgrading one carries on); start them again afterwards.

Reservations that had already expired at the upgrade count as estimated spend against the **global cap only**. Their number and sum are logged, with a warning if this leaves the global cap closed; check the provider's bill and [write them off](#6-estimated-spend-and-model-blocks) if they were not billed.

**Rolling back:** older code refuses a version 3 ledger. Stop everything and restore the `.v2.bak` copy; spend recorded since the upgrade is lost.

### Upgrading to schema version 5

Version 5 (Story #39) adds budget periods: each reservation's creation time (`0.0` for reservations made before it, which count in no period once expired; a live one still counts), the `budget_limits` table of admin overrides, and the `budget_alerts` table of alerts raised. No row is changed or deleted. Stop every process first, as for version 3. **Rolling back:** older code refuses a version 5 ledger; restore the `.v4.bak` copy, losing spend recorded since.

### Upgrading to schema version 6

Version 6 (#59) keeps the ledger's usage totals in the `usage_totals` table: one row per session, per client and UTC day, and per UTC day for the whole ledger. Triggers on `usage` keep it, in the same transaction as each change to a row: three add and take away each row's part, and two are guards. `usage_no_replace` refuses an `INSERT OR REPLACE` of an existing row, and `usage_no_rekey` any change of a row's `id`: either could otherwise take a row away without its trigger. Reservations, commits and status reads read these totals instead of adding up the rows, so the time they hold the write lock no longer grows with the ledger. No existing row or column changes. Two indexes that nothing reads any more, `usage_counted` and `usage_counted_created`, are dropped (#92): without them a 500,000-row ledger is 18 % smaller and a bulk insert takes 15 % less CPU. Single calls are not faster, because the disk sync dominates them.

- It needs SQLite 3.30 or later (the image and CI use 3.53.1). With an older library the upgrade is refused and the ledger is unchanged; the copy described next may already have been made.
- Stop every process first, as for version 3. The upgrade copies the ledger to `<db>.v5.bak` and then adds up the totals from the rows, in one transaction that either completes or changes nothing. Measured on a local ext4 disk: 500,000 usage rows (an 88 MB ledger) took 2.7 s, of which the copy took 0.5 s. The next start took 0.16 s.
- A row whose cost or token count is not a whole number (only an edit outside AgentGuard makes one) stops the upgrade with its id, and nothing changes: correct the row and start again.
- **Rolling back:** older code refuses a version 6 ledger; restore the copy that the successful upgrade named in its log line (`backed up the ledger to ...`), losing spend recorded since. It is `<db>.v5.bak`, or `<db>.v5.bak.<number>` if an earlier failed attempt had already taken the plain name; the plain one is then the older copy.
- **A version 6 ledger from an unreleased build before #92** has the two indexes and no `usage_no_rekey`. Its first start drops the indexes, adds the guard and adds the totals up again, and logs one warning, `the ledger has no usage_no_rekey guard`. That took 1.7 to 2.6 s for 500,000 rows, and calls wait meanwhile.
- **A start repairs the totals.** If the `usage_totals` table or one of its triggers is missing or differs from what this version creates (for example after a manual edit), the start logs `the ledger's usage totals cannot be trusted (...)` and adds them up again from the rows, under the write lock: 2.4 s for 500,000 rows on the same disk, during which calls wait (past 5 s, they fail closed). A start waits up to 30 s for the write lock, and then fails. Until a start repairs them, the caps are checked against the stale totals: a dropped trigger lets spend go uncounted by the caps. Do not edit `usage_totals` or its triggers by hand. A start looks only at the table's and the triggers' definitions; [`check-totals`](#checking-the-usage-totals) also compares the amounts.
- **Totals with no rows left** (after a reset, or once a prune has folded a day's rows) are deleted at the end of each prune, 500 at a time. With retention off they stay, and do no harm. A session that still has spend keeps its total, as it keeps its rows.

### Resets and write-offs of many rows

An admin reset and `write-off-estimated --apply` change at most 5,000 usage rows in one transaction and pause 20 ms between two of them, so that calls get in (#92). With fewer rows a reset is one transaction, as before. Measured beside 4 writers that never pause, on a local ext4 disk:

| Rows changed | Longest hold of the write lock | Total time | Calls refused |
|---|---|---|---|
| 250,000, one transaction (before) | 10 to 14 s | 10 to 14 s | 5 to 6 |
| 250,000, in batches | 0.27 to 0.31 s | 11 to 13 s | 0 |
| 500,000, one transaction (before) | 14 to 22 s | 14 to 23 s | 5 to 13 |
| 500,000, in batches | 0.42 to 0.88 s | 29 to 36 s | 0 |

(One run each of a session reset, a client reset and a write-off, 2026-12-22, on a machine that was also doing other work: load average 5 to 11 on 8 threads.)

- **While a large reset runs,** spend falls in steps and the caps go on being enforced on the rest. A lowered session cap applies until the end. Spend settled after the reset began stays counted, and if it reaches an alert threshold by itself, the alert is raised when the reset ends. A session or client reset never lowers global spend.
- **Each transaction waits for the write lock anew:** up to 5 s in a reset, up to 60 s in a write-off. On a very busy ledger a reset of many batches can take the sum of its waits, and an HTTP proxy with a short timeout may give up before it ends; it runs on all the same.
- **A reset that fails part way** (a full disk, or no lock in time) answers 500, and what it cleared stays cleared. The log says how many rows, and the audit trail has a `reset` entry with outcome `ERROR` and the reason `partial reset: <rows> usage rows cleared, then <error type>`. Run it again: the second reset adds its own `OK` entry. It is a new reset, so it also clears the spend settled since the first one. A killed process records nothing; run the reset again.
- **A write-off that stops part way** (an error, Ctrl-C) logs its start time, how much it wrote off, and how to go on. After each batch it logs the amount so far, which is what is known after a kill. No row is written off twice.
  - **With `--before`,** run the same command again, with the same `--before`: it does the rest and nothing more.
  - **Without `--before`,** a plain rerun does the rest, but also writes off what was estimated since the first run started. Look at a run without `--apply` first. Do not add the first run's start time as `--before`: that leaves out the retention summaries it had not reached.
- With `--before`, rows that a prune summarises while the write-off runs are left out, as if the prune had come first.

### Checking the usage totals

```bash
.venv/bin/python -m core.storage check-totals [--repair] [--db PATH]
```

Compares `usage_totals`, which the caps are checked against, with the usage rows, and its table and triggers with what this version creates. Servers keep running, and it needs a ledger of the current version.

| Exit status | Meaning |
|---|---|
| 0 | The totals are exact, or `--repair` made them so |
| 3 | They are not: what is wrong is printed (the first 20 totals that differ), and nothing is changed |
| 1 | Error, such as a path that is not a ledger |

`--repair` adds the totals up again from the rows, in one transaction, and never changes a row. If they are exact it does nothing. The check takes no write lock, but **a repair holds it throughout**: on a local ext4 disk 0.8 s for 250,000 rows, 1.5 to 3.6 s for 500,000, 3.8 to 14.7 s for 1,000,000 and 9.3 to 13.8 s for 2,000,000, the longest on a machine that was also doing other work. Calls wait for it and are refused after 5 s. **Above about 250,000 usage rows, stop the servers first.** Repairing a copy of a live ledger is no way round that: the servers must be stopped before the copy is made, or the spend recorded after it is lost.

### Performing a Hot Online Backup

#### Storage CLI
```bash
.venv/bin/python -m core.storage backup data/guard_state.db backups/guard_state_$(date +%F).bak
```

#### Python API
```python
from core.budget_store import get_tracker

tracker = get_tracker()
# Synchronous
backup_path = tracker.backup("backups/guard_state_2026-11-27.bak")
# Asynchronous (non-blocking)
backup_path = await tracker.abackup("backups/guard_state_2026-11-27.bak")
```

---

## 3. Restore Procedure

Restoring replaces the target database with a verified backup.

### Safety Requirements & Checks
1. **Stop every process that uses the ledger** (web server, MCP stdio servers, CLI jobs). Each AgentGuard process holds a shared lock on `<db>.lock` while it has the ledger open, and restore needs it exclusively, so restore refuses while any of them is running, even if idle. Restore also takes SQLite's exclusive lock, which refuses while another program holds the database open. Both locks are held until the restore ends. Never delete the `.lock` file.
   - Not detected: a server running code from before this lock (older than Story #41), or another tool, that has no connection open at that moment. Stop those yourself.
   - The lock needs a local POSIX filesystem.
2. **Integrity & Schema Verification**: The backup is copied once, to a private file beside the target (`<db>.tmp.<number>`, mode `0600`). That copy is checked and then installed, so replacing the backup file meanwhile has no effect. If another program has the backup file locked, restore gives up after 10 s. It must pass `PRAGMA integrity_check`, contain the tables `usage`, `reservations`, `session_caps` and `entries` (and, at version 3+, `model_blocks`; at version 4+, `retention_window`; at version 5+, `budget_limits` and `budget_alerts`; at version 6, `usage_totals`) with the columns its version needs, and have `user_version` 0 to 6. At version 6 its usage totals must equal those of its rows, and its usage triggers must be those this version creates (see below). An older backup is upgraded at the next start.
3. **Safety Snapshot**: Overwriting an existing database requires `--force`. First `<db>.pre-restore.bak` (mode `0600`) is made. If that file exists, restore refuses; move it elsewhere first.
4. **One piece**: An existing database is overwritten through SQLite's backup API in a single transaction, so it ends as either the old ledger or the backup. If the target is not a readable database, its bytes are copied to the pre-restore file and the file is replaced. Over an existing file, restore needs room for the pre-restore copy and one more copy of the ledger.
   - A restore that is killed can leave `<db>.tmp.*` files. Delete them when no AgentGuard command is running.
   - A backup with an unfinished `-wal` or `-journal` file beside it is completed by SQLite when it is opened, which can change the backup file. To keep it byte for byte, restore a copy made together with that file.
5. **Forgotten Spend Warning**: Restoring reverts the budget state to the moment of the backup. Calls committed since then are lost from the ledger. Model blocks and write-off marks are those the backup held: a block made or cleared since, or a later write-off, is undone. The key database is separate (section 4).

### Restoring from Backup

#### Storage CLI
```bash
# Requires every process using the ledger to be stopped:
.venv/bin/python -m core.storage restore backups/guard_state_backup.bak data/guard_state.db --force
```

#### Python API
```python
from core.storage import restore_database

restore_database("backups/guard_state_backup.bak", "data/guard_state.db", force=True)
```

#### A backup refused for its usage totals

A version 6 backup whose usage totals disagree with its rows was edited or damaged, and restore refuses it (`its usage totals disagree with its usage rows`, or `its trigger ... was altered`). Restore an older backup if you have one. Otherwise [repair](#checking-the-usage-totals) a copy of it and restore the copy. No server uses the copy, so the length of the repair does not matter.

```bash
cp backups/guard_state_backup.bak backups/guard_state_fixed.bak    # the backup itself is left as it was
.venv/bin/python -m core.storage check-totals --repair --db backups/guard_state_fixed.bak
.venv/bin/python -m core.storage restore backups/guard_state_fixed.bak data/guard_state.db --force
```

The totals rebuilt this way are those of the backup's rows; whatever was edited in the rows stays. The repair creates a lock file beside the copy, `guard_state_fixed.bak.lock`; delete it after the restore, or leave it.

---

## 4. The Key Database (`auth.db`)

API keys (as hashes) and console sessions are in `AUTH_DB_PATH` (default `data/auth.db`), not in the ledger. Run everything in this section from the project directory, in one shell, with the settings the servers use. Resolve the path once and use it throughout:

```bash
AUTH_DB=$(.venv/bin/python -c 'from core.config import get_settings; print(get_settings().auth_db_path.resolve())')
echo "$AUTH_DB"    # by default <project>/data/auth.db
```

The key database also runs in WAL mode, so do not copy the live file with `cp`. The storage command's backup works for it (the copy is mode `0600`):

```bash
.venv/bin/python -m core.storage backup "$AUTH_DB" backups/auth_$(date +%F).bak
```

Protect backups like the database itself.

**An older copy brings back keys that were revoked after it was made, and console sessions that had not expired then.** The storage command's `restore` is for the ledger only and refuses this file. To restore it:

1. Stop everything that uses the key database: pause scheduled jobs (the backup below included) and anything else that creates or revokes keys, stop every web server, and wait for running `python -m core.auth` and backup commands to exit. Moving or replacing a database that a program has open can corrupt it, and a key revoked after the next step would be missed.
2. Only then take the last list of keys, if the file can still be read: `.venv/bin/python -m core.auth list`. Note every key revoked since the backup. Decide now whether that list is **complete**: it is not if the file cannot be read, has been damaged or replaced, or you cannot account for every revocation. From here until step 4 is done run no `core.auth` command: it would open, or create, the file you are replacing.
3. Move `$AUTH_DB` and any `$AUTH_DB-wal`, `$AUTH_DB-shm` and `$AUTH_DB-journal` files to another directory. A leftover `-wal` file would be applied to the restored copy.
4. Install the copy: `install -m 600 backups/auth_<date>.bak "$AUTH_DB"`.
5. End every session: `.venv/bin/python -m core.auth end-sessions`. This revokes no key: whoever holds a restored key can sign in again.
6. Revoke keys **before any server starts**, with `.venv/bin/python -m core.auth revoke --id <key id>`:
   - **The list from step 2 is complete:** every key on it.
   - **It is not, or there is none:** every active key that `.venv/bin/python -m core.auth list` now shows. Then create a replacement for each caller that should have access.

   Keys created since the backup are gone and must be created again.
7. Start the servers and resume the scheduled jobs.

A server does not start on a key database whose tables are missing or of another layout, and changes nothing in it.

---

## 5. Automated Maintenance (Cron Example)

To schedule daily backups and weekly retention pruning, standard cron entries can be configured. Each changes to the project directory first: `core` is imported from there, and so are `.env` and relative paths resolved. Give your own paths if `SQLITE_DB_PATH` or `AUTH_DB_PATH` is set (for the key database, what `echo "$AUTH_DB"` printed in section 4).

```cron
# Daily backup at 02:00 (mode 0600)
0 2 * * * cd /path/to/project && .venv/bin/python -m core.storage backup data/guard_state.db /path/to/backups/guard_$(date +\%Y\%m\%d).bak

# Daily backup of the key database
5 2 * * * cd /path/to/project && .venv/bin/python -m core.storage backup data/auth.db /path/to/backups/auth_$(date +\%Y\%m\%d).bak

# Weekly retention prune (prunes records older than 30 days) on Sunday at 03:00
0 3 * * 0 cd /path/to/project && .venv/bin/python -m core.storage prune --days 30

# Weekly check of the usage totals on Sunday at 04:00: prints nothing unless they are wrong.
# Without --repair: a repair makes calls wait, so choose its moment yourself (section 2).
0 4 * * 0 cd /path/to/project && { out=$(.venv/bin/python -m core.storage check-totals 2>&1) || echo "$out"; }
```

---

## 6. Estimated spend and model blocks

Operator commands. They need a ledger of the current version and never upgrade one, take the ledger's lock shared (servers keep running) and refuse a path that is not a ledger. There is no HTTP route or MCP tool for them.

```bash
.venv/bin/python -m core.storage estimated
.venv/bin/python -m core.storage write-off-estimated [--before ISO-8601-with-zone] [--apply] [--db PATH]
.venv/bin/python -m core.storage blocks
.venv/bin/python -m core.storage unblock --provider PROVIDER --model MODEL
```

What they do, when to use them, and what to change before unblocking: [Spend accounting](../README.md#spend-accounting). A write-off is a series of short transactions, so calls go on meanwhile: see [Resets and write-offs of many rows](#resets-and-write-offs-of-many-rows), also for what to do if one stops part way.

### Schema version 4 and the audit trail

Schema version 4 adds audit trail columns (`request_id`, `stage`, `risk_score`, `owasp_tag`, `reason`, `model`, `input_sha256`, `screened_input`, `input_truncated`), the `retention_window` table, and append-only triggers (`entries_no_update`, `entries_no_replace`, `entries_no_delete`) on `entries`.

- **Immutability**: Application code and SQLite triggers prevent `UPDATE`, `INSERT OR REPLACE`, and `DELETE` on `entries` outside retention pruning. This protects against application bugs and injected statements, not file-level tampering by someone with write access to the database file.
- **Trigger checks**: Opening the ledger through the application checks the triggers against the canonical DDL; missing triggers are re-created with an error log, and altered triggers refuse startup. Pre-upgrade `.bak` files and restored copies need not carry triggers until opened by the application.
- **Full input storage**: `AUDIT_STORE_INPUT=1` stores the screened input (up to 131,072 characters) in `screened_input`, which is also included in backups and `.bak` copies (mode `0600`). Note that `reason` (capped at 500 characters) can still quote a small amount of input even when `AUDIT_STORE_INPUT=0`.
- **Export**: Admins can export filtered entries via `GET /api/audit/export` or `python -m core.storage audit-export`. Passing `include_input=1` / `--include-input` returns whatever `screened_input` was stored even if `AUDIT_STORE_INPUT` is now `0`.

---

## 7. Deployment data directory

In the [Compose deployment](../README.md#deployment) every mutable file lives in one host directory, `AGENTGUARD_DATA_DIR`, mounted at `/var/lib/agentguard` in the container. It is owned by the service account (UID and GID 10001), mode `0700`, and must be on a local POSIX filesystem: SQLite's locks and WAL side files stay beside each database, so NFS and other shared filesystems can break them. Nothing mutable is in the image; recreating or replacing the container keeps all of it.

| File in the data directory | Setting | What it holds | Restoring an older copy |
|---|---|---|---|
| `guard_state.db` (+ `-wal`, `-shm`, `.lock`, `.prune.lock`, `.vN.bak`) | `SQLITE_DB_PATH` | The ledger: spend, reservations, caps, model blocks, audit trail | Spend, write-offs, blocks and audit entries recorded since are lost; caps can reopen (section 3) |
| `auth.db` (+ `-wal`, `-shm`) | `AUTH_DB_PATH` | Hashed API keys and console sessions | Revoked keys and unexpired sessions come back; follow section 4 |
| `limits.db`, `sandbox_slots/` | `LIMITS_DB_PATH` | Rate-limit and concurrency state, short-lived | Need not be backed up: stop the service and move them aside to start empty |
| `model_settings.json` | `MODEL_SETTINGS_PATH` | Model settings saved from the console (mode `0600`) | Settings saved since are lost; copy it with the service stopped or not writing |

Backups are made with the commands of sections 2 and 4, run **inside the container** so that they use its paths and account. Write them to the data directory, then move them off it to storage that only the operator can read. Run this from the checkout; `status --env` loads the host settings and the deployed release as `scripts/deploy.sh` uses them:

```bash
eval "$(bash scripts/deploy.sh status --env)"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
names="guard_state-$stamp.bak auth-$stamp.bak"
dest=/path/to/backups
docker compose exec -T agentguard sh -c 'cd /var/lib/agentguard && for f; do test ! -e "$f" || exit 1; done' sh $names &&
sudo sh -c 'cd "$1" && shift && for f; do test ! -e "$f" || exit 1; done' sh "$dest" $names &&
docker compose exec -T agentguard python -m core.storage backup \
    /var/lib/agentguard/guard_state.db "/var/lib/agentguard/guard_state-$stamp.bak" &&
docker compose exec -T agentguard python -m core.storage backup \
    /var/lib/agentguard/auth.db "/var/lib/agentguard/auth-$stamp.bak" &&
sudo mv -n "$AGENTGUARD_DATA_DIR/guard_state-$stamp.bak" "$AGENTGUARD_DATA_DIR/auth-$stamp.bak" "$dest/" ||
{ echo "backup FAILED at the step that printed an error above: find out why before running it again" >&2; false; }
```

`core.storage backup` replaces a file of the same name, so each run uses new names, to the second, and the first two commands stop it if either name is already taken in the data directory or in the destination (`/path/to/backups` must exist), so a rerun does not overwrite an earlier backup. Run one backup at a time, since the names are checked before the backups are made, not locked: for example, run each inside `bash scripts/deploy.sh hold`, which refuses a second holder (and any deploy) while it runs, until every process started in it has exited. The `&&` chain stops at the first failure, so nothing is moved unless both backups were just made, and the block then ends with a non-zero exit status (it uses `false`, not `exit`, so that a pasted block does not close the shell), so a script or scheduler that runs it sees the failure. If it stops, find out why before moving anything: the backups may have been made but not moved. Never copy a live `.db` file with `cp` or `rsync`. The backups are mode `0600`, owned by UID 10001: keep them in a directory that no one else can read. The image holds no backup.

### Restoring with Compose

A restore needs every process that uses the database stopped, which in this deployment means the service. Copy the backup into the data directory under a new name, then let the script restore it:

```bash
eval "$(bash scripts/deploy.sh status --env)"
sudo install -o 10001 -g 10001 -m 0600 /path/to/backups/guard_state-<stamp>.bak "$AGENTGUARD_DATA_DIR/restore-<stamp>.bak"
bash scripts/deploy.sh restore restore-<stamp>.bak
```

`restore` holds the project's lock throughout, so no deploy, rollback or other restore can start meanwhile. It stops the service, runs `core.storage restore` in a one-off container of the current release, as the service account, and starts that release again. The restore runs the image by its recorded ID, never by its tag, and the started release is checked against that ID: if the tag was changed meanwhile (`docker build`, `docker tag` or `docker pull`), a tag changed before the start is refused before anything starts, and one changed in the instant between that check and the start is stopped as soon as it is found; the run records nothing as completed and says how to tag the recorded image back. `core.storage restore` first copies the ledger it replaces to `guard_state.db.pre-restore.bak`; an earlier file of that name, with any `-wal` or `-shm` file of it, is renamed to `guard_state.db.pre-restore.bak.<time>` (and `.<time>-wal`, `.<time>-shm`) first, never overwritten. It records each phase in one step: replacing the ledger (once the service is stopped, before the ledger is touched), then the ledger replaced (before the release starts), then, once the release is healthy, `last change`. If you do not know whether a run finished, read `bash scripts/deploy.sh status`:

- **Completed:** `last change: restore of <copy> into <release>, completed <time>` and `pending restore:  none`. Do not run it again: it would replace everything written since with the copy again. The script refuses the same restore of the same copy then, naming when it completed. Only if you mean to lose what was written since, run it with `AGENTGUARD_RESTORE_AGAIN=1 bash scripts/deploy.sh restore <copy>`.
- **Ledger replaced, not finished:** `pending restore:  <copy> into <release>, ledger replaced; …`. The release may already have started and written to the ledger. Run the same restore (`bash scripts/deploy.sh restore <copy>`): it only starts the release and records the change, and never applies the copy again. Another copy is refused until it is finished; a deploy is allowed and replaces it.
- **Replacing the ledger:** `pending restore:  <copy> into <release>, replacing the ledger; the service is stopped …`. Run the same restore again: the service has not run since it stopped, so restoring again loses nothing. Deploys and rollbacks are refused until it is finished, because the ledger may be half replaced.
- **Stopped before changing anything:** `pending restore:  none`, and `last change` still names the change before it (for example `deploy of <release>`). The service may be stopped, if the run stopped just after stopping it, but the ledger is as it was. Run it again.

If the restore fails, the service stays stopped and the message says so: run it again with the right copy, or deploy a release. If the release does not become healthy on the restored ledger, run the same restore again (it only starts the release) or deploy a release. It refuses to run while a deploy or rollback is unfinished (`bash scripts/deploy.sh status` shows it), or when the service has no container, and says which.

For the key database, follow section 4 inside `bash scripts/deploy.sh hold`, which opens a shell holding the project's lock until you leave it and every process started in it has exited, so that nothing starts the service meanwhile. In that shell, load the settings (`eval "$(bash scripts/deploy.sh status --env)"`), stop the service (`docker compose stop agentguard`), run section 4's `core.auth` commands as `docker compose run --rm --no-deps agentguard python -m core.auth ...`, work on the files in `$AGENTGUARD_DATA_DIR` with `sudo`, keeping their owner and mode, start the service (`docker compose start agentguard`), then leave the shell. Inside it, deploys, rollbacks and restores are refused: the lock is taken. Every process started from the shell inherits the lock, so one left in the background keeps it after you leave: end background jobs first (`jobs`, then `kill %N`). `fuser -v /var/lib/agentguard-deploy/<project>/lock` lists the processes that still hold it.

### Rolling back a release

`bash scripts/deploy.sh rollback` switches only the image and never touches this directory. If the newer release upgraded the ledger's schema, the older release refuses it and stays unhealthy; `CHANGELOG.md` states, for each release, whether a rollback needs a restore. Then, **accepting that everything recorded since the upgrade is lost**, roll back with a restore of the copy that the upgrade made:

```bash
bash scripts/deploy.sh status                                    # the release a rollback would start
eval "$(bash scripts/deploy.sh status --env)"
sudo ls -lt "$AGENTGUARD_DATA_DIR" | grep 'guard_state\.db\.v'   # the copies made by upgrades
bash scripts/deploy.sh rollback --restore <the latest upgrade's copy>
```

The latest upgrade's copy is the path in its log line `backed up the ledger to … before upgrading it`, and the newest `guard_state.db.v<N>.bak*` in the list. It is `guard_state.db.v<N>.bak` only if that name was free: otherwise the upgrade adds a suffix (`guard_state.db.v<N>.bak.<nanoseconds>`), and the unsuffixed file is an older copy whose restore would also lose what was recorded before the latest upgrade. Give its file name only.

`rollback --restore` holds the project's lock from start to end. It chooses the release as `rollback` does (a pending rollback's target, else after a failed deploy the last healthy release, else the previous one), refuses it if its tag no longer names the recorded image, records the target and the copy together in one step, stops the service, restores the copy with the older release's image as `restore` does, and starts the older release. The newer release is never started in between. If you do not know whether a run finished (it was interrupted, or its output was lost), read `bash scripts/deploy.sh status` before running anything again. It is in one of three states:

- **Completed:** `last change: rollback to <older release>, with the ledger restored from <copy>, completed <time>`, or `rollback: none; the interrupted rollback to <older release> is complete` (its journal is applied by the next run). `current` is the older release and `rollback` says `would go back to <newer release>`. Do not run the command again: it would roll back to the newer release and restore the old copy under it, losing what was written since. The script refuses `rollback --restore` after a completed rollback with a restore, naming that change. Only if you mean that, run it with `AGENTGUARD_RESTORE_AGAIN=1`. A plain `rollback` still goes forward to the newer release, without any restore.
- **Interrupted, pending:** `pending rollback: <older release>`. Run the same command again, or a plain `bash scripts/deploy.sh rollback`. With `pending restore:  <copy>, before the pending rollback; not restored yet`, it restores that copy before it switches. With `pending restore:  none; <copy> is already restored for the pending rollback, which only switches`, the older release may already run on the restored ledger and have written to it: neither command applies the copy again, they only switch and record. Another copy is refused while the older release runs healthy, and accepted while it does not (for example when the restored copy does not let it start).
- **Stopped before changing anything:** `pending rollback: none`, `last change` still names the change before this one (for example `deploy of <newer release>`), `current` is the newer release and `rollback` says `would go back to <older release>`. Run the same command again (a plain rollback would not restore).

A new deploy instead replaces a pending rollback, with its copy. A rollback is refused while a standalone `restore` is unfinished: finish it first. If the restore fails, the service stays stopped: run the command again with the right copy. Restore the key database only if the release notes say its layout changed.
