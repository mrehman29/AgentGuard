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

### Changed

- The tests and the child processes they start no longer read the project `.env`: they
  read a marker file through `ENV_FILE_PATH`, and a test fails if the project file is
  read or a Python child is started without that redirect (#65).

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
