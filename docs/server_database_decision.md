# Architecture Decision: When AgentGuard Needs a Server Database

## Status
Approved (Story #41 / v1.1 Production Storage)

## Decision
AgentGuard stays on SQLite in WAL mode for a single host. Move to a server
database (PostgreSQL) when any trigger below applies.

Ledger calls made while serving requests run on thread pools (8 writer threads,
4 reader threads), not on the event loop. Writes are serialised with
`BEGIN IMMEDIATE`; reads take no write lock.

## Measured throughput

### Method
`scripts/measure_storage.py NEW_DIRECTORY` runs the product's own `reserve` and
`commit` against temporary databases for 5 seconds per row. A **pair** is one
reserve plus one commit: two write transactions. Each pair uses a new session id.
The old usage rows are spread over 1,000 other sessions. One model call in the
product also records a ledger entry (a third write), and the guard makes extra
status reads, so a request costs more than a pair.

Measured on 2026-11-28 with schema 3 (Story #38): Intel i7-6700 (8 threads),
Linux 7.0, Python 3.11.16, SQLite 3.53.1. One run of each row, on a machine that
was also doing other light work; expect wide variation between runs.

### Disk (ext4)

| Usage rows | Processes | Pairs/s | Write tx/s | Pair median ms | Pair p99 ms | Status read median ms | Failed pairs |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 38 | 76 | 25.9 | 52.3 | 0.7 | 0 |
| 0 | 4 | 87 | 173 | 11.6 | 1341.3 | 0.9 | 0 |
| 10,000 | 1 | 37 | 73 | 27.1 | 62.4 | 1.3 | 0 |
| 10,000 | 4 | 79 | 158 | 12.1 | 1145.2 | 1.7 | 0 |
| 100,000 | 1 | 21 | 42 | 46.1 | 74.1 | 6.1 | 0 |
| 100,000 | 4 | 43 | 86 | 21.7 | 1563.5 | 7.9 | 0 |
| 500,000 | 1 | 10 | 20 | 96.7 | 180.5 | 29.4 | 0 |
| 500,000 | 4 | 13 | 26 | 68.9 | 3402.6 | 29.1 | 1 |

The code before #38, in the same session on the same disk:

| Usage rows | Processes | Pairs/s | Write tx/s | Pair median ms | Pair p99 ms | Status read median ms | Failed pairs |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 41 | 82 | 26.2 | 46.1 | 0.6 | 0 |
| 0 | 4 | 101 | 202 | 9.3 | 236.9 | 0.5 | 0 |
| 10,000 | 1 | 28 | 56 | 33.4 | 51.5 | 2.1 | 0 |
| 10,000 | 4 | 67 | 134 | 13.7 | 1547.1 | 1.7 | 0 |
| 100,000 | 1 | 32 | 64 | 25.5 | 57.9 | 7.7 | 0 |
| 100,000 | 4 | 42 | 84 | 22.1 | 1990.8 | 8.0 | 0 |
| 500,000 | 1 | 11 | 23 | 88.1 | 116.0 | 33.3 | 0 |
| 500,000 | 4 | 13 | 26 | 72.2 | 4503.5 | 33.1 | 2 |

### RAM disk (tmpfs): the cost without disk syncs

| Usage rows | Processes | Pairs/s | Write tx/s | Pair median ms | Pair p99 ms | Status read median ms | Failed pairs |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 545 | 1,090 | 1.8 | 3.0 | 0.8 | 0 |
| 0 | 4 | 601 | 1,202 | 1.6 | 130.7 | 1.1 | 0 |
| 10,000 | 1 | 331 | 661 | 2.7 | 6.4 | 1.5 | 0 |
| 10,000 | 4 | 369 | 737 | 2.5 | 107.5 | 1.3 | 0 |
| 100,000 | 1 | 73 | 147 | 12.5 | 27.6 | 5.8 | 0 |
| 100,000 | 4 | 76 | 152 | 12.4 | 1947.1 | 11.7 | 0 |
| 500,000 | 1 | 18 | 35 | 55.2 | 119.7 | 27.2 | 0 |
| 500,000 | 4 | 19 | 38 | 53.8 | 4088.3 | 29.7 | 0 |

### What the figures show
- On this disk an empty ledger sustained about **75 to 170 write transactions per
  second**. Each commit is synced to disk, so faster or slower storage changes
  this figure.
- **Throughput falls as `usage` grows.** Every status check, including the one
  inside `reserve`'s write transaction, adds up every counted row for the global
  cap (from an index of those rows). At 500,000 rows throughput was 20 to 26
  write transactions per second on disk.
- With 4 processes, waiting is uneven: the 99th percentile on disk was over 1
  second even on a small ledger and 3.4 seconds at 500,000 rows, where 1 pair
  failed on the 5 second `busy_timeout` (a failed call is blocked: fail closed).
- Schema 3 adds conditions, queries and one index to each status check. No clear
  difference from the earlier code shows above the variation between runs.
- Retention is **off by default**. Pruning (`LEDGER_RETENTION_DAYS`, see the
  backup guide) replaces old rows with one summary row per session, client, reset
  state and measured or estimated; it shrinks the table only where those have
  several old rows. Written-off rows are never folded. It runs as many short
  transactions with a pause after each, so calls continue while it does.

Not measured: network or cloud disks, other machines, more than 4 processes, and
a full request through the web server at saturation.

## Triggers for a server database

1. **More than one host or container** must share the caps and ledger. SQLite
   locking needs one local filesystem; network filesystems (NFS, SMB and similar)
   are not supported.
2. **Write load near what was measured.** Plan to move, or to replace the global
   total with a maintained counter, if the sustained need approaches half of the
   measured rate for your disk and row count (on the machine above, about 40 write
   transactions per second on an empty ledger), or if `database is locked` errors
   appear. This margin is a judgement, not a measurement.
3. **High availability** across zones or regions with automatic failover.
4. **Continuous audit export** (change data capture) to external systems.

## Migration boundary
Callers use `SessionBudgetTracker` (`check_budget`, `try_reserve`, `commit`,
`charge_estimated`, `record_unsettled`, `release`, `budget_refusal`, `record`,
`recent_entries`, resets and their `async` forms). A server
database tracker would implement the same methods. Backup, restore, retention and
migration in `core/storage.py` are SQLite specific and would be replaced.
