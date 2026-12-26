# Operations Guide

## Supported Platforms

AgentGuard requires **Linux** or **macOS** with POSIX `fcntl.flock` file locking. Windows is not supported; startup refuses immediately with a clear error message if `fcntl` is unavailable.

## Key Rotation

API keys with the same client name share one identity and budget history, allowing zero-downtime rotation:

```bash
# 1. Create the replacement key with the same name and role
.venv/bin/python -m core.auth create ops --role admin

# 2. Update clients / reverse proxy / CI secrets with the new key

# 3. Verify the new key works, then list and revoke the old key ID
.venv/bin/python -m core.auth list
.venv/bin/python -m core.auth revoke --id <old-key-id>
```

Revocation takes effect on the next request and ends console sessions created by that key. To rotate model provider keys (e.g. `GEMINI_API_KEY`), update `.env` (or your secret manager / Model settings UI) and restart the server if changed in `.env`. See [secrets_management.md](secrets_management.md) for file permissions and Secret Manager options.

## Budget Exhaustion

When a call is refused with stage `BUDGET`:

1. **Identify the cap:** Check the refusal reason or console budget panel (session, client daily/monthly, or global daily/monthly).
2. **Wait for period rollover (preferred):** Daily and monthly caps reset automatically at UTC midnight / UTC month start.
3. **Adjust limits (admin):** Use **Budget limits…** in the console or `PUT /api/budget/limits` / `PUT /api/clients/<name>/limits`.
4. **Reset a session or client allowance (admin):** Reset only when intentionally granting extra spend; a session/client reset does **not** reduce global spend totals.

Note on unknown outcomes: if a classifier call times out or is cancelled after the provider request started, AgentGuard **charges the reservation** as estimated spend (fail-safe against silent under-counting). A written-off estimate remains excluded from caps, while a late reply with usable token counts records its measured cost without the write-off mark and counts against caps (so a cap may close again).

## Model Outage or Rate Limiting

- **Symptom:** Verdicts return `BLOCK` (stage `OWASP_LLM`) with `Model unavailable`, `Rate limited`, or `Classifier timed out`.
- **Behavior:** Fail-closed — no code executes in the sandbox while the classifier is unavailable.
- **Response:**
  1. Check provider status and API key quota/billing.
  2. Switch to an alternative configured provider via **Model settings…** (admin) or environment configuration.
  3. Confirm recovery with a safe test action through the console or API.

## Sandbox Failure

- **Symptom:** `ALLOW` actions fail during execution or `/health` reports the sandbox provider unhealthy.
- **Checks:**
  1. Confirm the Docker daemon is running and accessible by the AgentGuard user.
  2. Confirm `agentguard-sandbox:latest` exists (AgentGuard never pulls images at runtime).
  3. Rebuild the sandbox image after upgrades: `docker build -t agentguard-sandbox:latest sandbox`.
  4. Review startup refusal messages for purged directories in [sandbox_hardening.md](sandbox_hardening.md).

## Backup, Restore, and Upgrades

Always take a backup before upgrading. Stop writers before restoring, verify the backup snapshot, and check totals after recovery:

```bash
.venv/bin/python -m core.storage backup data/guard_state.db /path/to/backup.db
.venv/bin/python -m core.storage check-totals --db /path/to/backup.db
.venv/bin/python -m core.storage restore --force /path/to/backup.db data/guard_state.db
```

For full upgrade, rollback, lock-timeout, and `check-totals --repair` procedures, see [backup_and_restore.md](backup_and_restore.md).

## Console Notes

- **Clipboard over plain HTTP:** Browsers restrict `navigator.clipboard` to HTTPS and `localhost`. Over plain HTTP on another host, the console opens the config dialog with selectable text so you can copy manually.
- **Accessibility & narrow screens:** Key verdict, chip, and dialog elements expose `aria-label` / text states, and the layout adapts to narrow viewports; manual keyboard/screen-reader audits should be repeated before each major UI release.
