# Changelog

AgentGuard follows [Semantic Versioning](https://semver.org/). The release tag
(`vX.Y.Z`), the `VERSION` file, the heading below and the application image's
`org.opencontainers.image.version` label must agree: `bash scripts/deploy.sh
--check-version vX.Y.Z` checks the first three, and the deploy checks the label.

Every release that changes a database schema states here whether the previous release
can still run on the upgraded data. If it cannot, rolling back means restoring the
pre-upgrade copy and losing what was recorded since: see README.md, "Deployment".

## [Unreleased]

### Added

- `ENV_FILE_PATH`, read only from the process environment, names the settings file to
  read in place of the project `.env`. The file gets the same checks as `.env`, and if
  it does not exist no settings file is read (#65).
- `python -m core.storage check-totals [--repair]` compares the usage totals with the
  usage rows. Exit status 3 means that they differ; `--repair` adds them up again (#92).

### Changed

- The tests and the child processes they start no longer read the project `.env`: they
  read a marker file through `ENV_FILE_PATH`, and a test fails if Python code in the
  test process opens the project file by its path, or if a test directly starts
  Python or a recognized shell (`sh`, `bash`, `dash`, `ksh` or `zsh`) without that
  redirect. Other shells, and programs that a child starts itself, are not checked
  (#65, #93, #90).
- Errors about the settings file say "the settings file" instead of `.env`, which was
  wrong when `ENV_FILE_PATH` named another one. The documentation says which checks that
  file gets, when, and that its directory must be trusted (#90).
- Schema version 6: the ledger keeps its usage totals (by session, by client and day,
  and for the whole ledger by day) in a `usage_totals` table that triggers on `usage`
  update in the same transaction, so a reservation, a commit and a status read no
  longer add up the usage rows. The upgrade adds them up once; a start rebuilds them
  if the table or one of its triggers is missing or altered. Restore refuses a version 6
  backup whose totals disagree with its rows, and says how to recover (#59).
- Every ledger writer asks for the write lock every millisecond instead of relying on
  SQLite's back-off, which misses the short gaps between busy writers: calls up to the
  same 5 s busy timeout, the start's migration up to 30 s, `unblock` and write-off
  `--apply` up to 60 s. Writers now take turns: with 4 processes on a small ledger the
  slowest calls are much faster, but the median reserve and commit is slower (#59).
- Resets and admin resets of a client leave rows already cleared alone (#59).
- Resets and `write-off-estimated --apply` change at most 5,000 usage rows in one
  transaction, so calls get in between; larger ones are no longer atomic. One that stops
  part way keeps what it did and can be run again. A partly failed reset is audited as
  `reset` with outcome `ERROR` and the number of rows cleared (#92).
- The ledger no longer keeps the indexes `usage_counted` and `usage_counted_created`,
  which nothing read, and refuses any change of a usage row's `id`. A version 6 ledger
  from an unreleased build is changed at its first start, which logs one warning and adds
  the totals up again (#92).
- A prune also deletes usage totals that have no rows left (#92).
- `scripts/measure_ledger_scale.py` measures the ledger at scale, and
  `scripts/measure_storage.py` fills rows of the current period: rows dated 1970 were
  outside every budget period and measured an empty ledger (#59).
- The sandbox worker does not start if its own user owns a purged directory, or if it
  keeps another user's entry in one that its user can write to without the sticky bit.
  Paths in its messages are quoted and escaped, so a file name cannot forge a log
  line. The deployment checklist explains the startup refusals (#68).
- Secret redaction covers quoted keys (`"password": "..."`), prefixed and camelCase
  keys (`DB_PASSWORD`, `dbPassword`), quoted `Authorization` keys, and values named by
  their key in `tool_args` and stored audit input. Output such as
  `AWS_SECRET_ACCESS_KEY=...` that was withheld is now returned with the whole value
  redacted (#87).
- A long agent reply is no longer withheld for its size (#87).

### Fixed

- Under the measured load (500,000 usage rows in the current month, 4 processes × 2
  threads writing without pause for 60 s × 3 runs, local ext4), reservations are no
  longer refused and no commit is lost; the time a reservation or commit holds the
  write lock no longer grows with the ledger (#59).
- The MCP library no longer opens a `.env` in the directory the server starts in. No
  `FASTMCP_*` line there had any effect, but a malformed one stopped the start, as did
  a file that was not UTF-8 or could not be read, and a named pipe called `.env` made
  the start hang. AgentGuard's own settings are read as before (#93).
- A model reply whose tool arguments nest more than 100 levels deep is unusable: nothing
  runs, and the agent turn is recorded as `ERROR` at its actual cost. Before, it could be
  recorded as `OK` and end in an internal error, or lose the step's events (#67).
- `restore` installs exactly the copy that it checked: a backup file replaced between the
  check and the copy used to be installed unchecked. A backup refused for its usage totals
  is now recovered with `check-totals --repair` on a copy (#92).
- `restore` gives up after 10 s if another program has the backup file locked, instead of
  waiting for ever (#92).
- A secret cut in two by the 16 KB output limit is no longer returned, or kept in the
  ledger with `AUDIT_STORE_INPUT=1` (#87).
- An output rule no longer takes quadratic time on long runs of spaces (#87).

### Rollback compatibility

- Not compatible: the previous release refuses a version 6 ledger. Roll back with
  `bash scripts/deploy.sh rollback --restore <copy>`, giving the copy named in the
  successful upgrade's log line (`backed up the ledger to ...`): `<db>.v5.bak`, or
  `<db>.v5.bak.<number>` if an earlier failed attempt left the plain name. The spend and
  audit entries recorded since the upgrade are lost. See
  [Rolling back a release](docs/backup_and_restore.md#rolling-back-a-release).

## [0.1.0]

The first packaged release (#45). The date is set when it is tagged.

### Added

- Production application image (`Dockerfile`): pinned Python 3.11 slim base, non-root
  account (UID 10001), read-only code, installs only `requirements-runtime.lock`.
- Docker Compose service (`compose.yaml`) with a persistent data directory, a liveness
  health check, a read-only root filesystem, no capabilities and a loopback-only port.
- `bash scripts/deploy.sh vX.Y.Z` and `bash scripts/deploy.sh rollback`, which record
  the current and previous release, each with its image ID, and wait until the service
  is healthy; `rollback --restore` and `restore`, which restore the ledger under the
  same lock and record each phase, so that a retry never applies a copy again once the
  release may have written to it, and a completed one run again is refused; `hold`, for
  manual maintenance under it; and `status`, which shows the records, the last change
  that completed and the release a rollback would start. Every run of a Compose project
  holds one lock in `/var/lib/agentguard-deploy/<project>`, which must be private to
  the deploying account; a data directory is claimed by one project, by device and inode.
- Hash locks for the application image (`requirements-runtime.lock`) and the sandbox
  image (`sandbox/requirements.lock`), both checked by `ci/check_lock.sh` and audited in
  CI, with the packages installed in both images.

### Changed

- The sandbox image installs its dependencies from the hashed lock, wheels only.

### Rollback compatibility

- No database schema change. A rollback from this release needs no restore.
