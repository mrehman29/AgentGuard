# Architecture Decision: When AgentGuard Needs a Server Database

## Status
Approved (Story #41 / v1.1 Production Storage)

## Decision
AgentGuard stays on SQLite in WAL mode for a single host. Move to a server
database (PostgreSQL) when any trigger below applies.

Ledger calls made while serving requests run on thread pools (8 writer threads,
4 reader threads), not on the event loop. Writes are serialised with
`BEGIN IMMEDIATE`, asked for every millisecond until the busy timeout; reads take
no write lock. Since schema 6 (#59) the caps read totals that triggers keep in
`usage_totals`, so the work of a write does not grow with the ledger.

## Measured throughput

### Method
`scripts/measure_storage.py NEW_DIRECTORY` runs the product's own `reserve` and
`commit` against temporary databases for 5 seconds per row. A **pair** is one
reserve plus one commit: two write transactions. Each pair uses a new session id.
The other usage rows are spread over 1,000 other sessions and dated today, so the
daily and monthly caps count them. (Before #59 they were dated 1970: from schema 5
on, such rows are in no budget period, and the script measured an empty ledger.) One model call in the
product also records a ledger entry (a third write), and the guard makes extra
status reads, so a request costs more than a pair.

Measured on 2026-11-28 with schema 3 (Story #38): Intel i7-6700 (8 threads),
Linux 7.0, Python 3.11.16, SQLite 3.53.1. One run of each row, on a machine that
was also doing other light work; expect wide variation between runs.

### Schema 6 (#59), disk (ext4)

Measured on 2026-12-21: Intel i7-6700 (8 threads), Linux 7.0, Python 3.11.16,
SQLite 3.53.1, with rows dated today. One run of each row; the code before #59 was
measured in the same session with the same script.

| Usage rows | Processes | Pairs/s | Write tx/s | Pair median ms | Pair p99 ms | Status read median ms | Failed pairs |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 21 | 42 | 50.4 | 64.7 | 1.8 | 0 |
| 0 | 4 | 49 | 98 | 70.9 | 272.4 | 2.0 | 0 |
| 10,000 | 1 | 21 | 42 | 43.3 | 111.7 | 2.9 | 0 |
| 10,000 | 4 | 49 | 99 | 72.3 | 200.0 | 2.9 | 0 |
| 100,000 | 1 | 22 | 45 | 41.4 | 99.1 | 2.2 | 0 |
| 100,000 | 4 | 47 | 93 | 71.7 | 259.4 | 4.2 | 0 |
| 500,000 | 1 | 23 | 45 | 45.4 | 70.1 | 2.1 | 0 |
| 500,000 | 4 | 45 | 90 | 78.2 | 243.3 | 2.4 | 0 |

The code before #59 (schema 5), same session:

| Usage rows | Processes | Pairs/s | Write tx/s | Pair median ms | Pair p99 ms | Status read median ms | Failed pairs |
|---|---|---|---|---|---|---|---|
| 0 | 1 | 11 | 22 | 46.5 | 954.3 | 1.5 | 0 |
| 0 | 4 | 89 | 178 | 8.9 | 1339.3 | 1.8 | 0 |
| 10,000 | 1 | 29 | 58 | 24.3 | 72.2 | 6.6 | 0 |
| 10,000 | 4 | 50 | 100 | 19.2 | 1955.5 | 2.5 | 0 |
| 100,000 | 1 | 19 | 38 | 49.9 | 88.4 | 12.5 | 0 |
| 100,000 | 4 | 20 | 41 | 48.5 | 3297.9 | 13.6 | 1 |
| 500,000 | 1 | 5 | 10 | 203.5 | 298.5 | 53.9 | 0 |
| 500,000 | 4 | 6 | 12 | 175.6 | 3805.8 | 60.9 | 2 |

**On a small ledger, 4 busy processes trade median speed for a shorter tail.** Two more
interleaved runs of each code agreed with the tables. With 0 and 10,000 rows and 4
processes, the median pair is slower than before #59 (about 70-85 ms against 9-20 ms),
and on the empty ledger throughput is lower (44-49 pairs/s against 55-89). The 99th
percentile fell from 0.6-2.4 s to under 0.3 s. The cause is asking for the lock every
millisecond: writers take turns, where SQLite's back-off let one writer run ahead while
the others slept. The 1-process rows vary between runs.

**What asking every millisecond costs (#92).** Waiting for the lock uses CPU. With a
back-off from 1 to 5 ms instead (a scratch copy of the code; 100,000 rows, 4 processes
that never pause, one run of 30 s each, 2026-12-23, load average about 3):

| Threads a process | CPU s at 1 ms | CPU s, 1 to 5 ms | Pair p99 ms at 1 ms | p99 ms, 1 to 5 ms | max ms at 1 ms | max ms, 1 to 5 ms |
|---|---|---|---|---|---|---|
| 2 | 27.6 | 20.7 | 549 | 654 | 796 | 1,070 |
| 4 | 37.1 | 23.3 | 1,157 | 1,270 | 1,610 | 2,145 |
| 8 | 49.8 | 28.5 | 2,162 | 2,433 | 3,294 | 3,648 |

(CPU of the 4 writer processes together, their own work included.) Backing off saves a
quarter to two fifths of it, but lengthens the slowest calls every time, towards the 5 s
at which a call is blocked. The cost arises only while calls wait, and a process has at
most 8 writer threads, so AgentGuard keeps asking every millisecond.

### Sustained writers at scale (#59)

`scripts/measure_ledger_scale.py NEW_DIRECTORY` fills 500,000 usage rows of the
current month (half of them today) over 50 clients and 1,000 sessions, with
estimated, written-off, cleared and summary rows and 200 expired reservations, as
its docstring describes. It counts the SQLite instructions (VM steps) of each write
transaction at several sizes, then runs 4 processes of 2 threads each that reserve
and commit without pause for 60 s, 3 times; a failed commit is followed by
`record_unsettled`, as the server does. `--repo` runs the same script on another
checkout. Same machine and session as above.

VM steps of one transaction of a busy client's new session:

| Usage rows | reserve before | reserve after | commit before | commit after | charge_estimated after | record_unsettled after |
|---|---|---|---|---|---|---|
| 0 | 23,990 | 22,210 | 12,270 | 11,650 | 11,850 | 11,310 |
| 10,000 | 170,830 | 22,480 | 85,700 | 11,880 | 11,960 | 11,420 |
| 100,000 | 1,492,500 | 22,480 | 746,540 | 11,880 | 11,960 | 11,420 |
| 500,000 | 7,367,280 | 22,480 | 3,683,930 | 11,880 | 11,960 | 11,420 |

Writers without pause at 500,000 rows (each run 60 s):

| Code | Run | Pairs/s | Reserves refused | Commits failed | Calls lost | Pair p50 ms | p99 ms | max ms | Totals drift |
|---|---|---|---|---|---|---|---|---|---|
| before | 1 | 6.4 | 55 | 4 | 4 | 155.9 | 6,598 | 9,869 | n/a |
| before | 2 | 6.5 | 66 | 2 | 2 | 152.7 | 5,089 | 8,693 | n/a |
| before | 3 | 6.3 | 51 | 5 | 2 | 155.7 | 6,805 | 9,624 | n/a |
| after | 1 | 55.4 | 0 | 0 | 0 | 114.9 | 508 | 864 | none |
| after | 2 | 57.7 | 0 | 0 | 0 | 109.5 | 495 | 917 | none |
| after | 3 | 58.1 | 0 | 0 | 0 | 110.1 | 494 | 837 | none |

A call is lost when its commit and the `record_unsettled` after it both fail: its
excess over the reservation, and any model block, are not recorded. After each run
the script also checked that every committed reservation was gone with its usage
row present, and that the totals the caps read equal the direct sums of the rows.

### Schema 3 (Story #38), disk (ext4)

These rows were dated 1970: at schema 3 they still counted for the global cap.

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
- **Before #59, throughput fell as `usage` grew.** Every status check, including
  the one inside `reserve`'s write transaction, added up the rows of the period for
  the global and client caps. At 500,000 rows of the current month, writers without
  pause had reservations refused and calls lost. Since schema 6 the totals are read
  by key, and the figures above do not change with the ledger's size.
- With 4 processes at schema 3, waiting was uneven: the 99th percentile on disk was
  over 1 second even on a small ledger and 3.4 seconds at 500,000 rows, where 1
  pair failed on the 5 second `busy_timeout` (a failed call is blocked: fail
  closed). SQLite's own back-off sleeps up to 100 ms between tries and misses the
  short gaps between writers; since #59 writers ask every millisecond, and the 99th
  percentile at 4 processes stayed under 0.3 s in the schema 6 table.
- Schema 3 adds conditions, queries and one index to each status check. No clear
  difference from the earlier code shows above the variation between runs.
- Retention is **off by default**. Pruning (`LEDGER_RETENTION_DAYS`, see the
  backup guide) replaces old rows with one summary row per session, client, reset
  state and measured or estimated; it shrinks the table only where those have
  several old rows. Written-off rows are never folded. It runs as many short
  transactions with a pause after each, so calls continue while it does.

Not measured: network or cloud disks, other machines, more than 4 processes (8
writer threads), and a full request through the web server at saturation.

## Triggers for a server database

1. **More than one host or container** must share the caps and ledger. SQLite
   locking needs one local filesystem; network filesystems (NFS, SMB and similar)
   are not supported.
2. **Write load near what was measured.** The totals are maintained counters since
   schema 6, so the ledger's size no longer sets the rate; each commit is still
   synced to disk. Plan to move if the sustained need approaches half of the
   measured rate for your disk (on the machine above, 90 to 99 write transactions
   per second with 4 processes), or if `database is locked` errors appear. This
   margin is a judgement, not a measurement.
3. **High availability** across zones or regions with automatic failover.
4. **Continuous audit export** (change data capture) to external systems.

## Migration boundary
Callers use `SessionBudgetTracker` (`check_budget`, `try_reserve`, `commit`,
`charge_estimated`, `record_unsettled`, `release`, `budget_refusal`, `record`,
`recent_entries`, resets and their `async` forms). A server
database tracker would implement the same methods. Backup, restore, retention and
migration in `core/storage.py` are SQLite specific and would be replaced.
