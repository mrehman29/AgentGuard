# Threat Model

## Purpose

AgentGuard sits between an LLM agent and Python code execution. It enforces budget limits, screens proposed actions with a regex pre-filter and an LLM classifier, and executes only `ALLOW` verdicts inside an isolated sandbox.

## Assets

1. **Host filesystem, network, and credentials** (`GEMINI_API_KEY`, provider keys, auth secrets, `.env`).
2. **Budget and audit ledger** (`data/guard_state.db`) — integer-nano spend totals, reservations, and audit events.
3. **Authentication store** (`data/auth.db`) — salted `scrypt` hashes of API keys, roles, and sessions.
4. **Ephemeral limit state** (`LIMITS_DB_PATH` and `sandbox_slots/`) — rate limits, concurrency leases, and sandbox container slots.
5. **Model/tool outputs** returned to callers and logged in audit history.

## Trust Boundaries

| Boundary | Untrusted side | Trusted / enforced side | Controls |
|---|---|---|---|
| **HTTP / MCP ingress** | Browser, scripts, remote MCP clients | `app/main.py`, `app/mcp_server.py` | API key auth (default `AUTH_MODE=required`), `scrypt` hashing, CSRF header (`X-Requested-With: AgentGuard`), host/origin validation, request size limits, rate limits. |
| **Auth / RBAC** | `client` keys | Admin operations & global figures | Strict role checks; clients cannot view global spend, global alerts, or other clients' sessions, and cannot reset allowances. |
| **Guard pipeline** | LLM-proposed code & tool arguments | `core/pipeline.py` (`execute_guarded`) | Single execution path, argument depth limits, regex pre-filter, structured-output classifier, fail-closed on missing key/error/timeout/invalid JSON. |
| **Spend ledger** | Concurrent requests & restarts | `core/storage.py`, `core/budget_store.py` | Integer nano-GBP arithmetic, reserve-before-call, WAL/locking via POSIX `fcntl.flock`, schema migrations, atomic backup/restore checks. |
| **Sandbox execution** | `ALLOW`-classified Python code | `sandbox/` worker container | Non-root user, read-only rootfs, tmpfs, dropped capabilities, resource limits, purged-dir startup checks, no network by default, output truncation and secret redaction. |
| **External model API** | Third-party LLM provider | AgentGuard classifier/agent | Timeouts, structured output validation, no host secrets intentionally included in prompts (see Data Handling below). |

## Key Threats and Mitigations

- **Prompt injection / unsafe code:** Mitigated by layered regex pre-filter + LLM classifier + fail-closed `ALLOW`-only execution + isolated sandbox. The sandbox is the primary boundary.
- **Spend bypass / silent under-counting:** Mitigated by integer-nano accounting, reserve-before-call, client daily/monthly allowances across sessions, and charging reservations when call outcome is unknown (timeout/cancellation/error).
- **Cross-client data leak:** Ledger sessions are namespaced `<client>:<session_id>` and API responses strip/hide global totals from `client` role callers.
- **Secret exposure via settings or output:** Settings files are validated for permissions (`0600`), FastMCP `.env` loading is disabled, tests isolate `ENV_FILE_PATH`, and sandbox/tool outputs pass through secret redaction and truncation.
- **Backup/restore tampering:** `restore` validates the backup snapshot before installing the exact checked copy, verifies integrity and usage totals, and bounds lock waits.

## Accepted Risks and Limits

- **Supported platforms:** Linux and macOS only (`fcntl.flock` required); Windows is unsupported.
- **Advisory MCP checks:** `guard_check_action` relies on clients respecting verdicts unless execution is enforced through `execute_guarded`.
- **Regex pre-filter:** Easily bypassed on its own; never relied on as the sole defense.
- **Classifier accuracy:** Probabilistic LLM judgments can produce false positives or false negatives; evaluate regularly via `evals/`.
- **Single-node SQLite:** Designed for single-host deployment with local POSIX storage, not multi-region distributed writers.
- **Cloud Run provider:** Implemented in code but not yet verified against a live production deployment.

## Data Handling: Sent to Model Providers vs Stored Locally

- **Sent to the configured model provider:**
  - The user prompt / task text and proposed tool call / Python code submitted for classification (when the regex gate does not block first).
  - For agent loop runs, prior conversation messages and tool outputs within the active turn.
  - When `OUTPUT_SCREENING_MODE=full`, sandbox output and agent replies that pass the regex screen are also sent to the classifier; redaction is optional and covers only recognized patterns.
  - Provider API keys are sent only in request authentication headers to their configured endpoint.
- **Stored locally:**
  - `data/guard_state.db`: spend rows (integer nano-GBP), verdicts, stages, timestamps, risk scores, OWASP tags, and audit metadata. When `AUDIT_STORE_INPUT=1`, the audit ledger can retain raw action input as well as screened sandbox output and agent replies (including content withheld from the caller); stored text is size-limited, and redaction can be disabled or covers only recognized patterns.
  - `data/auth.db`: API key IDs, names, roles, status, and salted `scrypt` hashes (never plaintext keys).
  - `LIMITS_DB_PATH`: ephemeral rate-limit buckets and active leases.
  - Sandbox outputs returned to the caller are truncated and (unless disabled) redacted for recognized patterns; they are retained in the ledger only under the `AUDIT_STORE_INPUT=1` condition above.
