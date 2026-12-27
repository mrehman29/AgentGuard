# AgentGuard
AgentGuard — A dual-interface AI agent firewall and cost circuit breaker. Combines deterministic regex filtering, Gemini Structured Outputs OWASP classification, real-time token P&amp;L caps, and isolated Cloud Run code execution—accessible via a standalone web console or drop-in MCP server.

> **Status:** the Gemini classifier has been checked against the live API on a [small sample](#live-measurements), and code runs in the Docker sandbox. The Cloud Run provider is written but **not deployed**. Read [Known limits](#known-limits), [Threat model](docs/threat_model.md), and [Security policy](SECURITY.md) before relying on any of it.

## What it is

AgentGuard sits between an LLM agent and code execution. It screens each proposed action, blocks what looks risky, stops model spend at a cap, and runs Python in a sandbox only when the action is allowed. One guard core serves two interfaces:

- a **web console** for red-team demos, with verdicts, sandbox output, token spend and a shared ledger;
- an **MCP server** (stdio and Streamable HTTP) that any MCP client can call.

## Architecture

```
Request (web API or MCP client)
  0. Authentication   HTTP only: no valid credential     -> 401, nothing runs
  1. Budget gate      session, client or global cap used -> BLOCK (stage BUDGET)
  2. Regex gate       signature hit                      -> BLOCK, risk 100 (stage REGEX), no model call
  3. OWASP classifier (Gemini, structured output)
        reserve cost (cap or blocked model -> BLOCK, stage BUDGET)
        -> call model -> record actual usage, or charge the reservation
        BLOCK, FLAG, error, timeout, invalid output      -> stop (stage OWASP_LLM)
  4. ALLOW only       -> sandbox provider (docker | cloudrun)
  -> result: verdict, sandbox output, budget
```

- **Only `ALLOW` runs.** `FLAG` stops the action just as `BLOCK` does.
- **Fail closed.** A missing API key, a model error or timeout, invalid model output, invalid arguments or an unavailable ledger all end in `BLOCK`.
- **One path to execution:** `execute_guarded` in `core/pipeline.py`. Only the `execute_python` tool can be executed.
- **Spend is reserved first.** Each model call reserves the most it should cost in a SQLite ledger, then records the cost computed from the reported token usage. A call whose outcome is unknown is charged the reservation ([Spend accounting](#spend-accounting)). The web app and every MCP process using the same database share the ledger.
- **The sandbox is the security boundary.** The regex gate is only a cheap pre-filter.

| Path | Contents |
|---|---|
| `core/` | Pipeline, regex gate and classifier, model providers, budget ledger, authentication, schemas, settings |
| `sandbox/` | Docker and Cloud Run providers, the worker and its image |
| `app/` | Web API, demo agent, console (`app/static/`), MCP server |
| `evals/` | [Classifier evaluation](docs/classifier_evaluation.md): labelled cases, limits and results |
| `ci/` | Lock files and the scripts of the [CI workflow](#continuous-integration) |
| `Dockerfile`, `compose.yaml`, `scripts/deploy.sh`, `deploy/` | The application image and its [deployment](#deployment) |
| `tests/` | Test suite |
| `docs/` | [Design notes](docs/design.md), [Threat model](docs/threat_model.md), [Operations guide](docs/operations_guide.md), [Secrets management](docs/secrets_management.md), [Backup & restore](docs/backup_and_restore.md), [Sandbox hardening](docs/sandbox_hardening.md) |

## Setup

You need **Linux or macOS** (POSIX `fcntl.flock` is required; Windows is not supported and startup refuses with an explicit error), `git`, [uv](https://docs.astral.sh/uv/), a running Docker daemon your user can access, and a Gemini API key for any `ALLOW` verdict (preferably [billing-enabled](#rate-limits)).

```bash
git clone https://github.com/mrehman29/AgentGuard.git
cd AgentGuard
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -r requirements.txt
cp .env.example .env        # then set GEMINI_API_KEY in .env
chmod 600 .env
docker build -t agentguard-sandbox:latest sandbox
```

`.env` is git-ignored. Never commit it. Keys can be read from files or GCP Secret Manager instead: see [Secrets management](docs/secrets_management.md). The sandbox never pulls an image at run time, so the `docker build` step is required. Rebuild after updating AgentGuard; the first build downloads the pinned base image.

Without an API key the server still starts and the regex and budget gates work, but every action that reaches the classifier is blocked, so nothing executes.

## Create API keys

The web console, the web API and HTTP MCP need a key. Keys are managed on the server's machine:

```bash
.venv/bin/python -m core.auth create ops --role admin     # prints the key once
.venv/bin/python -m core.auth create ci-agent             # role: client (default)
.venv/bin/python -m core.auth list                        # key ids, names, roles, states
.venv/bin/python -m core.auth revoke --id <key id>        # or --name <name>
.venv/bin/python -m core.auth end-sessions                # end every console session
```

A name is `a-z`, `0-9`, `_`, `.` or `-`, up to 32 characters; `local` and `invalid` are reserved. Only a salted scrypt hash of each key is stored, in `data/auth.db` (`AUTH_DB_PATH`, readable by its owner only; a looser mode is tightened). A lost key cannot be recovered: revoke it and create another. Revocation applies to the next request and ends the key's console sessions; a run or MCP stream already open finishes.

| | `client` | `admin` |
|---|---|---|
| Run actions, MCP tools | Yes | Yes |
| See budgets and ledger entries | Its own | All |
| See global spend and the global cap | No (`null`) | Yes |
| See which models are blocked, and why | Only that one is | Yes |
| Read why a call was refused on budget | Its own session and client caps | Every cause and figure |
| Reset a session | No | Its own sessions |
| Reset a client's allowance, list clients | No | Yes |

No API changes settings: they are changed only in `.env` on the server.

**Identity and budgets.** The key's name is the client. A name is 1 to 32 of `a-z 0-9 _ . -`, and a session id 1 to 64 of those or capital letters; neither may be only dots, which a URL cannot carry. Ledger entries stored under such a session id are still listed. The ledger stores each of its sessions as `<name>:<session id>`, so two clients using `demo` have separate budgets and neither can name the other's. Responses show the bare id. Keys with one name share one identity, so a key can be rotated; they must have the same role, and a name created again after revocation gets its old history and spend. Besides the session and global caps, each client, admins included, has a daily and a monthly allowance across all its sessions, so new session ids do not raise it. It opens again at the next UTC day or month, or when an admin resets the client (or, for an admin's own client, resets the session that holds the spend). A refused call can show that a global cap is used up, although a client cannot see the figures.

**Budget periods, limits and alerts.** The global and client caps count what was spent in the current UTC day and month (`GLOBAL_DAILY_…`, `GLOBAL_MONTHLY_…`, `CLIENT_DAILY_…`, `CLIENT_MONTHLY_…`), so a reached cap opens again at the next period and the ledger is never deleted to start again. Every call must fit the session cap, its client's daily and monthly caps (local callers have none), and the global daily and monthly caps; the strictest decides. A live reservation counts in every period; settled spend counts in the period it was settled in. An admin can view and change the caps while the server runs: **Budget limits…** in the console, or `GET`/`PUT /api/budget/limits` (global daily and monthly, every client's default daily and monthly, the session cap and `alert_threshold_pct`) and `PUT /api/clients/<name>/limits` (`daily_cap_gbp`, `monthly_cap_gbp`). A value sets an override in the ledger, `null` clears it back to the environment's value; spend and history are kept, and each change is an audit entry. When spend and reservations reach `BUDGET_ALERT_THRESHOLD_PCT` of a cap, the budget lists the alert, the console shows it on card 4, `/api/run` sends a `budget_alert` event, and an audit entry and a warning log record it once per cap, period and threshold (a session's alert again after a reset). Clients never see global figures or global alerts.

### Upgrading from a version without authentication

1. Stop every AgentGuard process.
2. Create a key (`python -m core.auth create <name> --role admin`), or set `AUTH_MODE=disabled` in `.env`. In the default mode a server without an active key starts, warns, and refuses every protected request.
3. Give API scripts and HTTP MCP clients the key. Scripts must also send `X-Requested-With: AgentGuard` on every state-changing call, **including `POST /api/run`**.

Earlier ledger rows belong to no client: admins and local callers see them, and they count against no client cap. In the default mode, web and HTTP sessions are now separate from stdio sessions of the same name.

### Running without keys

`AUTH_MODE=disabled` turns authentication off. It must be set exactly, and then only direct loopback peers are served: a request carrying `Forwarded`, `X-Forwarded-For` or `X-Real-IP` is refused. Every local process and user is then a local admin, and state-changing API calls still need `X-Requested-With: AgentGuard`. **Never put a proxy in front of it:** a proxy that adds none of those headers looks like a local caller.

## Run the web console

```bash
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The console is at <http://127.0.0.1:8000>. By default it binds to `127.0.0.1` and accepts only loopback host names. To deploy behind a TLS-terminating reverse proxy on a custom hostname, see [TLS reverse-proxy deployment](docs/tls_reverse_proxy.md).

### Sign in to the console

Paste a key and choose **Sign in**. The page sends it once and keeps a temporary session cookie, not the key. When the session expires or is revoked, the console removes its data and asks you to sign in again. Signing in from another tab replaces the session in every tab of that browser, and the server ends the earlier one; the other tabs then return to sign-in.

- **A client** sees its own sessions and ledger entries and its remaining allowance. It sees no global figures and has no reset.
- **An administrator** also has **Reset session** (one of their own sessions), a **View** selector, **Reset client…**, and **Model settings…** (to add, test, and switch classifier/agent providers without restarting; API keys are write-only and stored `0600` outside the repository tree). The selector changes only the ledger shown, the allowance beside it and which client **Reset client…** acts on. The header meter, card 4, **Run through AgentGuard** and **Reset session** always act on the administrator's own sessions. `local` can be viewed, not reset.
- **With `AUTH_MODE=disabled`** there is no sign-in. A permanent banner says that anyone on the computer is administrator.

A call refused for budget names the session, client or global cap, and how much of it is estimated spend. A client is told this only of its own session and client caps: when the global cap refuses, it reads "Budget cap: the call was not made". A blocked model is shown as **MODEL BLOCKED**, with the excess and the model's name for administrators only. REST, run events and MCP results follow the same rules. **Show config** and **Copy config** give the HTTP MCP block with `Bearer <your key>` for you to fill in (never a real key); administrators also get the stdio block. In disabled mode they give the stdio block.

The wide layout needs a viewport of at least 1900x1060: present in full screen (F11). A smaller one gets the compact layout stretched to fit.

To check the server and the sandbox providers:

```bash
curl -H "Authorization: Bearer $AGENTGUARD_KEY" http://127.0.0.1:8000/health
```

Without a key, `/health` returns only `{"status": "ok"}`. With one, `"docker": true` means the daemon answers and the image exists. `"cloudrun": false` is expected unless you have configured a Cloud Run service.

## Use the web API

Send `Authorization: Bearer <key>`. Keys are never accepted in a URL, and one put there appears in Uvicorn's access log. Every state-changing call also needs `X-Requested-With: AgentGuard`:

```bash
curl -N -H "Authorization: Bearer $AGENTGUARD_KEY" -H "X-Requested-With: AgentGuard" \
  -H "Content-Type: application/json" -d '{"prompt": "Add 2 and 3."}' \
  http://127.0.0.1:8000/api/run
```

| Route | Who | Notes |
|---|---|---|
| `GET /`, `/static/*`, `/health` | Anyone | Anonymous `/health` is status only. |
| `POST /api/auth/login` | Anyone with a key | Body `{"key": …}`; sets the console session cookie. |
| `GET /api/auth/session`, `POST /api/auth/logout` | Signed in | |
| `GET /api/config` | Signed in | Global cap is `null` for clients. |
| `POST /api/run` | Signed in | Runs in the caller's own sessions. |
| `GET /api/budget/{session_id}` | Signed in | `?client=<name>` or `local`: admin, or a client naming itself. |
| `POST /api/budget/{session_id}/reset` | Admin | The admin's own session only; naming another with `?client=` is refused. |
| `GET /api/ledger/recent` | Signed in | A client gets its own entries; an admin all, or one client's with `?client=`. Each entry names its `client` (`local` for none). |
| `GET /api/clients` | Admin | Names that have a key (revoked ones too) or ledger data, `local` and the caller. |
| `POST /api/clients/{name}/reset` | Admin | Clears the client's spend and session caps. Live reservations and global spend stay. |

`/docs`, `/redoc` and `/openapi.json` need credentials. A missing or invalid credential gets 401; a wrong role, another client's data, a foreign `Origin` or a missing header gets 403; an unusable key database, or too many keys being checked at once, gets 503. Nothing runs in any of these cases. A request that sends an `Origin` on a state-changing call, or on any `/mcp` call, must name the server's own scheme, host and port. `/mcp` also refuses a host other than `127.0.0.1`, `localhost` or `testserver` (421) and a `POST` that is not JSON (400 or 415). Each of these refusals, and a `/mcp` request for an unknown, ended or another caller's MCP session (404), is logged on one line without credentials, session ids, paths or bodies. The MCP SDK's own server log messages are replaced by the place in the SDK that wrote them, because they can quote headers, session ids and bodies. Uvicorn's access log is separate and records each URL.

**Console session.** Sign-in exchanges a key for a random session token, valid for `CONSOLE_SESSION_HOURS` (12) in an `HttpOnly`, `SameSite=Strict` cookie (`agentguard_session`; `__Host-agentguard_session` and `Secure` over HTTPS). The server stores only its hash. State-changing calls made with the cookie send the `csrf_token` from sign-in as one `X-CSRF-Token` header. Signing out ends the session, and so does signing in again with its cookie. **Whoever obtains the cookie has the session until it ends**, and cookies are not separated by port, so another web server on the same host name receives it if your browser visits it. Such a server can also set a cookie of the same name. A request carrying the name twice is refused (401) and the browser is told to drop the cookies; sign in again. A cookie set for a whole domain is not removed this way: clear the browser's cookies for the host.

## Use the MCP server

| Tool | Arguments | Effect |
|---|---|---|
| `guard_check_action` | `tool_name`, `args_json` (a JSON object as text), `session_id` | Returns a verdict. Runs nothing. |
| `guard_execute_sandbox` | `code`, `session_id`, `provider` | Screens the code and runs it only on `ALLOW`. |
| `guard_get_budget_status` | `session_id` | Returns session, client and global spend (global is `null` for clients). |

`session_id` defaults to `default`; the console uses `demo`. Session spend and caps are separate for each id, and over HTTP for each client; the global cap is shared.

`guard_check_action` is advisory: your client must refuse to act on anything other than `ALLOW`. AgentGuard cannot stop actions that a client runs by itself.

### stdio

The client starts the server itself; the web console does not need to be running.

**stdio needs no API key and is trusted as a local process**, whatever `AUTH_MODE` says: whoever can start it already has your user's access to the code, `.env` and databases. Its sessions belong to no client and have no client cap (session and global caps apply). In the default mode they are separate from HTTP clients' sessions; an admin sees them in the ledger as client `local`, and can view but not reset them. **In the default (`required`) mode no web API route or MCP tool can reset a `local` session:** a session reset acts only on the signed-in admin's own sessions, and `local` cannot be reset as a client. A server in disabled mode on the same ledger, or the Python API, can. Give stdio only to agents you trust that far; use HTTP with a client key for the others. Replace `/absolute/path/to/AgentGuard` with the output of `pwd` in your clone:

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "/absolute/path/to/AgentGuard/.venv/bin/python",
      "args": ["/absolute/path/to/AgentGuard/app/mcp_stdio.py"]
    }
  }
}
```

`GET /api/config` gives these paths to an admin, and the console's **Copy config** shows the block with them filled in. Settings are read from the clone's `.env`, or the file `ENV_FILE_PATH` names, whichever directory the client starts in.

### Streamable HTTP

Start the web console (above); it serves MCP at `http://127.0.0.1:8000/mcp`. For clients that take an HTTP server in this format, such as Claude Code:

```json
{
  "mcpServers": {
    "agentguard": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp",
      "headers": { "Authorization": "Bearer ${AGENTGUARD_KEY}" }
    }
  }
}
```

Claude Code fills `${AGENTGUARD_KEY}` from its environment; keep the key itself out of files you share. Other clients may name these fields differently. `/mcp` takes only a bearer key, never the console cookie, and needs no `X-Requested-With`. Only the host names `127.0.0.1`, `localhost` and `testserver` are accepted there.

## Configuration

Settings come from `.env` in the project root; real environment variables override it. Defaults are shown below. Rates, the exchange rate and reserve sizes are **estimates**: check them against current pricing.

| Variable | Default | Meaning |
|---|---|---|
| `ENV_FILE_PATH` | unset (`.env` in the project root) | Absolute path of the settings file read instead of the project `.env`; only from the process environment. Its directory must be one that no other local account can write to: see [Secrets management](docs/secrets_management.md#the-env-file). |
| `GEMINI_API_KEY` | empty | Gemini API key. Empty: the classifier blocks everything. |
| `<KEY>_FILE`, `<KEY>_SECRET` | unset | Instead of any API key here or below: a file only its owner can access, or a `gcp:projects/.../secrets/.../versions/...` reference. See [Secrets management](docs/secrets_management.md), also for rotating keys without a restart. |
| `SECRET_CACHE_TTL_SEC` | `300` | How long a value from a secret manager is kept (0 to 86400). |
| `SECRET_PERMISSIONS_MODE` | `warn` | `refuse`: do not start with a settings file that other users can access, instead of warning. |
| `SECRET_ALLOW_SYMLINK_FILES` | `0` | `1`: key files and the settings file may be symbolic links. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model, unless a role below sets its own. |
| `INPUT_COST_PER_1M_USD` | `0.30` | Input token rate used for costing. |
| `OUTPUT_COST_PER_1M_USD` | `2.50` | Output and thought token rate. |
| `USD_TO_GBP` | `0.80` | Exchange rate. |
| `SESSION_BUDGET_CAP_GBP` | `0.05` | Spend cap for each session. |
| `GLOBAL_DAILY_BUDGET_CAP_GBP` | `GLOBAL_BUDGET_CAP_GBP`, else `0.50` | Spend cap across all sessions in each UTC day. Reset does not clear it. |
| `GLOBAL_MONTHLY_BUDGET_CAP_GBP` | `5.00` | Spend cap across all sessions in each UTC month. |
| `GLOBAL_BUDGET_CAP_GBP` | `0.50` | Older name of the global daily cap, used when that is unset. |
| `CLIENT_DAILY_BUDGET_CAP_GBP` | `CLIENT_BUDGET_CAP_GBP`, else `0.10` | Spend cap for each client across its sessions in each UTC day. |
| `CLIENT_MONTHLY_BUDGET_CAP_GBP` | `1.00` | Spend cap for each client in each UTC month. |
| `CLIENT_BUDGET_CAP_GBP` | `0.10` | Older name of the client daily cap, used when that is unset. |
| `BUDGET_ALERT_THRESHOLD_PCT` | `80` | Alert when a cap is this % used (spent and reserved): 0 to 99, `0` off. |
| `LEDGER_RETENTION_DAYS` | `0` | Age at which `core.storage prune` summarises old rows. `0`: off. |
| `AUDIT_STORE_INPUT` | `0` | Store full screened input in the audit ledger (`1`) or SHA-256 hash only (`0`). |
| `OUTPUT_SCREENING_MODE` | `regex` | Output screening mode: `off`, `regex` (deterministic rules, zero model cost), or `full` (regex + metered OWASP classifier). See [Output screening](docs/output_screening.md). |
| `OUTPUT_REDACT_SECRETS` | `1` | Redact recognised secret patterns from outputs, `tool_args`, classifier verdict reasons and audit records (`1` on, `0` off); the count is returned as `SandboxResult.secrets_redacted`. Logs are scrubbed whatever this is set to. |
| `OUTPUT_BLOCK_ON_FLAG` | `0` | Withhold output on `FLAG` as well as `BLOCK` (`1`), or return redacted output with `output_guard.decision == "FLAG"` (`0`). |
| `AUTH_MODE` | `required` | `required`, or `disabled` for direct loopback requests without keys. Used exactly as written; anything else, an empty value included, is an error. |
| `AUTH_DB_PATH` | `data/auth.db` | Hashed keys and console sessions. Must differ from the ledger, also by a link, and neither may be the other's `-wal`, `-shm`, `-journal`, `.lock` or `.prune.lock` file. |
| `CONSOLE_SESSION_HOURS` | `12` | How long a console sign-in lasts: 0.1 to 720. |
| `MODEL_SETTINGS_PATH` | `$XDG_CONFIG_HOME/agentguard/model_settings.json` (fallback `~/.config/agentguard/model_settings.json`) | Server-side JSON store for console-configured model providers (`0600`). Must resolve outside the repository tree. |
| `ALLOWED_HOSTS` | loopback only | Comma-separated explicit hostnames or IPs (optionally `:port`, no wildcards). Non-loopback entries require `AUTH_MODE=required`. See [TLS reverse-proxy deployment](docs/tls_reverse_proxy.md). |
| `ALLOWED_ORIGINS` | loopback / derived | Comma-separated explicit `http(s)://host[:port]` origins. When unset with explicit `ALLOWED_HOSTS`, `https://<host>` is auto-derived. Non-loopback entries require `AUTH_MODE=required`. |
| `SANDBOX_PROVIDER` | `docker` | `docker` or `cloudrun`. |
| `SANDBOX_DOCKER_IMAGE` | `agentguard-sandbox:latest` | Local image for the Docker provider. |
| `CLOUDRUN_SANDBOX_URL` | empty | HTTPS URL of a deployed worker. Calls use a `gcloud` identity token. |
| `SANDBOX_DOCKER_HOST` | empty | `unix:///path` of the Docker daemon to use. |
| `SANDBOX_DOCKER_RUNTIME` | empty | Container runtime, for example `runsc`. Empty: the daemon's default. |
| `SANDBOX_REQUIRE_ROOTLESS` | `0` | `1`: run nothing unless the daemon is rootless and reports its resource limits. |
| `SANDBOX_RUNTIME_LIMITS_VERIFIED` | `0` | `1`: you have [verified](docs/sandbox_hardening.md#verifying-a-runtime-or-a-rootless-daemon) that a runtime other than `runc` enforces the limits. |
| `SQLITE_DB_PATH` | `data/guard_state.db` | Ledger database. Relative paths start at the project root. |
| `CLASSIFIER_TIMEOUT_SEC` | `5` | Time limit for model calls (`AGENT_TIMEOUT_SEC` overrides it for the agent). |
| `MODEL_MAX_RETRIES` | `2` | Bounded retries (`0`–`5`) for `429` and `503` model responses only; each attempt is budgeted. |
| `MODEL_RETRY_BACKOFF_SEC` | `0.5` | Initial exponential backoff in seconds (`> 0` and `<= 10.0`, jittered). |
| `CLASSIFIER_FALLBACK_*` / `AGENT_FALLBACK_*` | unset | Optional fallback model per role (off by default), tried once after `429`/`503` retries are exhausted. |
| `BUDGET_RESERVE_INPUT_TOKENS` | `610` | Input tokens reserved **on top of** the bound on the text sent, for what the service adds around it. |
| `BUDGET_RESERVE_OUTPUT_TOKENS` | `512` | Output tokens reserved, and the model's output limit, unless a role sets its own. |
| `PRESET3_SESSION_CAP_GBP` | `0.0022` | Session cap for the runaway loop preset ([how to set it](#the-loop-presets-cap)). An older `.env` may still set `0.0017` or `0.002`, which are now too low. |
| `PRESET3_MAX_STEPS` | `6` | Most steps the loop preset attempts. |

Rates, timeouts, reserve sizes and output limits must be above zero (except the rates of a model [declared free](#openai-compatible-services)); a cap may be zero. The server does not start with an invalid setting. Restart it after changing `.env` (a [rotated key](docs/secrets_management.md#rotating-a-key) needs no restart).

### Model per role

The classifier and the demo agent can be set separately. All of these are optional: an unset classifier setting takes the value from the table above, and an unset agent setting takes the classifier's.

| Variable (`CLASSIFIER_` or `AGENT_` prefix) | Meaning |
|---|---|
| `_PROVIDER` | `gemini` or `openai` (any [OpenAI-compatible service](#openai-compatible-services)). |
| `_BASE_URL` | API address. Empty: the provider's default (`openai` has none). `https`, or `http` for a loopback host only. No credentials, query or fragment. |
| `_MODEL` | Model name. |
| `_API_KEY` | API key. Required if the role's provider or URL differs from the one it would otherwise use, so a key is never sent elsewhere. |
| `_INPUT_COST_PER_1M_USD`, `_OUTPUT_COST_PER_1M_USD` | Rates used to cost this role's calls. Both are required if the role's model, provider or URL differs from the one it would otherwise use. |
| `_TIMEOUT_SEC` | Time limit for a call. |
| `_MAX_OUTPUT_TOKENS` | Output limit, also the output size reserved. |
| `_RESERVE_INPUT_TOKENS` | Input tokens reserved on top of the bound on the text sent. Unset: the classifier's, then `BUDGET_RESERVE_INPUT_TOKENS`. |

An agent whose provider differs from the classifier's inherits no model, key or rates. A `gemini` agent under an `openai` classifier therefore needs its own `AGENT_MODEL`, `AGENT_API_KEY` (or its `_FILE` or `_SECRET` form), `AGENT_INPUT_COST_PER_1M_USD` and `AGENT_OUTPUT_COST_PER_1M_USD`. `GEMINI_MODEL`, `GEMINI_API_KEY` and the general rates do not count, because the agent falls back to the classifier, not to them. The server does not start if one is missing. (Only an `openai` agent at a loopback URL can set `AGENT_NO_API_KEY=true` instead of a key.)

Model calls:

- Variables with these prefixes already set in your shell are read too, and override `.env`.
- Redirects are never followed. `https` calls trust the operating system's certificate store, or `SSL_CERT_FILE` / `SSL_CERT_DIR` if set, and use the usual proxy variables (`HTTPS_PROXY`, `NO_PROXY`). Plain `http` calls, allowed to this machine only, never go through a proxy.
- `GOOGLE_GEMINI_BASE_URL`, if set in the process environment, replaces an empty URL and must pass the same rule. Vertex AI variables such as `GOOGLE_GENAI_USE_VERTEXAI` are ignored.
- The classifier asks Gemini for the thinking level `MINIMAL`. With a model that does not support it, every classification fails and the action is blocked.
- The demo agent runs a tool call only from a reply that finished normally. An empty reply is an error. Both are still charged. Partial text is shown as it is. A tool call whose arguments nest more than 100 levels deep is treated the same way: nothing runs, the run ends in an error, and it is charged.
- A classifier verdict must be a JSON object with exactly the four expected keys, none repeated, and values of the right JSON types. A reply such as `"risk_score": 5.0` or one with an extra key is blocked, for either provider.
- The HTTP libraries' loggers (`httpx2`, `httpcore2`) are held at `WARNING` or stricter, because they log what a server sends, which could echo the key.

### OpenAI-compatible services

`openai` calls `{BASE_URL}/chat/completions`, once, without streaming. `_BASE_URL` is the API root, such as `https://api.openai.com/v1`, and is required, as is `_MODEL`. These settings apply to `openai` only (the server does not start if one is set on a `gemini` role). Except for the model condition on `_FREE_MODEL`, an agent inherits them only when its provider and URL equal the classifier's.

| Variable (`CLASSIFIER_` or `AGENT_` prefix) | Default | Meaning |
|---|---|---|
| `_STRUCTURED_OUTPUT` | `json_schema` | `json_object` for a service with JSON mode only. Classifier only; `AGENT_STRUCTURED_OUTPUT` is refused. |
| `_OUTPUT_LIMIT_PARAM` | `max_completion_tokens` | Name of the output limit field: `max_completion_tokens` or `max_tokens`. |
| `_TEMPERATURE` | `0` | 0 to 2, or `omit` to send none. |
| `_REASONING_EFFORT` | `omit` | Sent as `reasoning_effort` if set: lower-case letters or underscores. `omit` also cancels the classifier's value. |
| `_NO_API_KEY` | `false` | `true`: send no key. Loopback URL only. Without it, an empty key stops startup. |
| `_FREE_MODEL` | `false` | `true`: the model costs nothing and both rates are `0`. Loopback URL only. Inherited only for the same provider, URL and model. |

Calls:

- A loopback host is never reached through a proxy, over `http` or `https`. Other hosts follow the same certificate and proxy rules as above.
- A reply is refused (blocked, or nothing runs) and still charged if it uses more output tokens than `_MAX_OUTPUT_TOKENS`, carries a refusal, has a malformed tool call, or contains the API key. To make room for reasoning tokens, raise `_MAX_OUTPUT_TOKENS`.
- A larger output limit raises the reservation. At 4096 output tokens and 0.80 GBP per USD, an output rate above about $15 per million tokens exceeds the default £0.05 session cap, so every call is refused, and, at an input rate of $0.30, one above about $0.46 makes the runaway loop preset stop at step 1.
- With a free classifier the runaway loop preset never blocks on budget: it runs all `PRESET3_MAX_STEPS`, although the console says it expects a budget `BLOCK`. A cap already used up still blocks free calls.
- `_NO_API_KEY` and `_FREE_MODEL` trust your statement about the service. A local relay to a paid service declared free is **not capped**. LAN addresses and `host.docker.internal` are not loopback and are refused.

The examples below are **unverified: none has been run against a live service**. Replace everything in `<angle brackets>`, taking rates from the service's current price list.

Hosted OpenAI for both roles. Choose a model that accepts tool calls on Chat Completions (some need the Responses API, which is not supported); some also need `AGENT_REASONING_EFFORT=none`. Add `CLASSIFIER_TEMPERATURE=omit` if the model refuses a temperature.

```ini
CLASSIFIER_PROVIDER=openai
CLASSIFIER_BASE_URL=https://api.openai.com/v1
CLASSIFIER_MODEL=<model>
CLASSIFIER_API_KEY=<key>
CLASSIFIER_INPUT_COST_PER_1M_USD=<input rate>
CLASSIFIER_OUTPUT_COST_PER_1M_USD=<output rate>
CLASSIFIER_MAX_OUTPUT_TOKENS=4096
CLASSIFIER_TIMEOUT_SEC=60
```

Gemini classifier with a free local [Ollama](https://ollama.com) agent:

```ini
AGENT_PROVIDER=openai
AGENT_BASE_URL=http://127.0.0.1:11434/v1
AGENT_MODEL=<model>
AGENT_NO_API_KEY=true
AGENT_FREE_MODEL=true
AGENT_INPUT_COST_PER_1M_USD=0
AGENT_OUTPUT_COST_PER_1M_USD=0
AGENT_OUTPUT_LIMIT_PARAM=max_tokens
AGENT_MAX_OUTPUT_TOKENS=4096
AGENT_TIMEOUT_SEC=120
```

A service with JSON object mode only, such as [DeepSeek](https://api-docs.deepseek.com/guides/json_mode/):

```ini
CLASSIFIER_PROVIDER=openai
CLASSIFIER_BASE_URL=<API root>
CLASSIFIER_MODEL=<model>
CLASSIFIER_API_KEY=<key>
CLASSIFIER_INPUT_COST_PER_1M_USD=<input rate>
CLASSIFIER_OUTPUT_COST_PER_1M_USD=<output rate>
CLASSIFIER_STRUCTURED_OUTPUT=json_object
CLASSIFIER_OUTPUT_LIMIT_PARAM=max_tokens
CLASSIFIER_MAX_OUTPUT_TOKENS=4096
CLASSIFIER_TIMEOUT_SEC=60
```

## Spend accounting

Recorded spend is meant never to be silently below what a provider may bill. This rests on the [limits below](#known-limits).

**Reservation.** Input is bounded by counting every text and schema the request holds, one token per byte (the longer of the text and its NFKD form), plus `_RESERVE_INPUT_TOKENS`. Output is the role's output limit. The bound is far above ordinary use: about 7 times for the classifier's English text. Non-Latin text counts more: a longest-possible Korean prompt reserves about £0.044 of the default £0.05 session cap, for the screen and again for the agent turn, so it may be refused.

**Settlement.**

| What happened | Recorded |
|---|---|
| The provider was never called (refused, or cancelled or failed before it) | nothing |
| Nothing can be billed: no key; the request could not be built; no connection (including TLS, name lookup and proxy failures); HTTP 400, 401, 403, 404, 405, 413, 415, 422 or 429 | nothing |
| A reply with usable token counts | its cost |
| Anything else: time limit (also a connection that is never answered), cancellation, other network errors, any other status, an unreadable reply, missing or impossible token counts | **the reservation, marked estimated** |
| The ledger write fails, or the process dies | the reservation stays and counts |

If an `openai` service sends reasoning tokens but no `total_tokens`, and they fit within `completion_tokens`, they may also be billed on top: they are charged too, as an estimated part.

**Expired reservations** (12 model timeouts old) count as estimated spend. A written-off estimate remains excluded from caps, while a late reply with usable token counts records its measured cost without the write-off mark and counts against caps (so a cap may close again). An outer `asyncio.timeout` does not convert a cancelled guard call into a timeout verdict: cancellation charges the reservation as estimated spend. A reset clears them with the rest of the session's or client's spend, without lowering global spend.

**Estimated spend** adds up. At default rates, about 29 failed classifier calls close a £0.05 session and about 293 close the £0.50 global cap: an outage can close both. A client that sends a request and disconnects is charged at the reservation, several times a real call. A refusal says how much of a cap is estimated.

### Writing off estimated spend

An operator's act, **after checking the provider's bill**. It needs access to the database file; there is no HTTP route or MCP tool. Servers can stay running.

```bash
.venv/bin/python -m core.storage estimated                       # per session and client; changes nothing
.venv/bin/python -m core.storage write-off-estimated             # lists what would be written off
.venv/bin/python -m core.storage write-off-estimated --apply --before 2026-11-28T14:00:00+00:00
```

- Only estimated spend, including that of expired reservations, in every session and client. Never measured spend or live reservations.
- Rows are kept and marked with the time. They stop counting against every cap.
- `--apply` selects again, so during an outage it can find more than the dry run showed. To write off no more than you saw, pass `--before` with the time the dry run printed. It prints and logs what it actually wrote off.
- `--before` takes usage settled, and reservations expired, before that time. Spend that [retention](docs/backup_and_restore.md) has summarised carries only its month and is included **only without** `--before`.
- Many rows are written off in several transactions. If it stops part way, the log says how much was done and how to go on: see [Resets and write-offs of many rows](docs/backup_and_restore.md#resets-and-write-offs-of-many-rows).
- Writing off spend that was billed makes the ledger lower than the bill.

The alternative is to raise the cap in **Budget limits…** (or `PUT /api/budget/limits`), which needs no restart, or to wait for the next UTC day or month. **Do not delete the ledger to start again:** that erases recorded spend and model blocks.

### Model blocks

If the reported usage of a call costs more than its reservation, the full cost is recorded and the **model is blocked**: nothing more is reserved for that provider and model name, in any session, client or process on the ledger (a model of the same name at another address is blocked too). Calls already in flight finish and are charged. A blocked classifier blocks every action that reaches it; the regex gate still works. A session reset does not clear a block. The refusal and the log say which bound was exceeded and by how much. A token bound exceeded while the cost stays within the reservation is only logged, and so is a charge taken above it by the estimated part.

```bash
.venv/bin/python -m core.storage blocks
.venv/bin/python -m core.storage unblock --provider gemini --model gemini-3.5-flash-lite
```

Unblocking without changing anything lets the next such call exceed its reservation and block again:

| Exceeded | Change before unblocking |
|---|---|
| Input | Raise that role's `_RESERVE_INPUT_TOKENS` (or `BUDGET_RESERVE_INPUT_TOKENS`) by more than the excess and restart. Report it: the bound is wrong |
| Output | Check `_OUTPUT_LIMIT_PARAM`. If the service ignores the limit, no setting guarantees it (raising `_MAX_OUTPUT_TOKENS` raises the limit and the reservation): change service or model |
| Either, after rates were changed | Check the role's rates |

### The loop preset's cap

Three steps run and the fourth is refused when `R + 2c <= cap < R + 3c`, where `R` is the cost reserved for one step and `c` the actual cost of one. `R` depends on the classifier's provider, rates, reserve setting and output limit: `((bound × input rate) + (output limit × output rate)) / 1,000,000 × USD_TO_GBP`. With the defaults the bound is 2,820 tokens and `R` = £0.0017008, so `0.0022` holds for `c` from about £0.000167 to £0.000249. **This is calculated, not yet rehearsed live.** The margin is narrow: the window is one call wide, and `R` may rise by only about £0.0001. The web server warns at startup if the cap is too low to run three steps (it does not warn for a free model, or when the cap is too high).

### Checking the bound against a service

Before releasing, and for each new paid service or model, the owner runs `scripts/check_input_bound.py --run`, which makes four **live, billed** calls through the ledger and compares the reported input with the bound. Confirm with each paid service that the statuses and connection errors treated as unbilled above are not billed.

## Tests

Build `agentguard-sandbox:latest` from the current source before running the tests (`docker build -t agentguard-sandbox:latest sandbox`): sandbox tests fail on an outdated image, and the end-to-end tests look for that tag. One test may use the network to fetch the pinned base image.

```bash
.venv/bin/pytest
```

The suite has 3694 tests, including integration and end-to-end tests of the presets, both sandbox providers and the shared ledger. It needs no API key: model responses are faked, and the Cloud Run provider is tested against a local worker, not a deployed service. It uses temporary databases and does not write `data/guard_state.db` or `data/auth.db`. The tests never read the project `.env`: `tests/conftest.py` points `ENV_FILE_PATH` at a marker file that every child process inherits, and a test fails if Python code in the test process opens the project file by its path, or if a test directly starts Python or a shell the guard recognizes (`sh`, `bash`, `dash`, `ksh` or `zsh`, also through a symlink) without that redirect. Other shells (such as `ash`), copies and hard links under another name, and programs that a child process starts itself are not checked. The MCP library's own `.env` loading is switched off in `app/mcp_server.py`. The tests that run Node, the two of the console's scripts (`tests/console/`) among them, need Node 20 or later and are skipped without it, which fails the CI test report. Those two also fail if a test inside those scripts is skipped, marked todo or missing from the expected count. The console's layout, focus and drawing are not tested automatically.

With a Docker daemon and the image, one test is skipped: the gVisor test, unless that runtime is [selected](docs/sandbox_hardening.md#other-runtimes-gvisor). Without a daemon: 3618 passed, 76 skipped. On a loaded machine a timing test may fail unless `AGENTGUARD_CI_TIMING_SCALE` is raised; see [Lint baseline and exceptions](#lint-baseline-and-exceptions). Check the summary for skips (`.venv/bin/pytest -rs` lists the reasons). `tests/test_ci_workflow.py` needs a git checkout.

### Classifier evaluation

`.venv/bin/python -m evals plan` shows what a measurement of the configured classifier would call and reserve, and makes no call. A live, billed run needs `--run` and every limit: see [Classifier evaluation](docs/classifier_evaluation.md). The test suite never makes one.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests (forks included), pushes to `main`, weekly and on demand. It uses no secrets and a read-only token.

| Job | Checks |
|---|---|
| `test` | Builds the sandbox image and runs the suite. A skipped test, a missing Docker test or fewer tests than the floor in `ci/check_junit.py` fails the job. The one skip allowed is the gVisor test, for want of the runtime. Rejected tests are also listed as error annotations, readable without signing in |
| `lint` | `ruff` and `mypy`, the console JavaScript syntax, `actionlint` and `zizmor` on the workflow |
| `secrets` | `gitleaks` on the history of the checked-out commit and on the files, with its default rules and no path exempt (`ci/gitleaks.toml`). Files that git takes for binary are read as text; compressed archives and UTF-16 text are not scanned |
| `audit` | The lock files match their sources; `pip-audit` on them and on the packages installed in the sandbox and application images, which must hold their direct pins |
| `ci-ok` | Succeeds only if the four jobs above did |

The workflow reports a result; it does not by itself block a merge. That needs a repository rule that requires `ci-ok`. A pull request also runs its own copy of the checks, so read any change to `.github/`, `ci/`, `tests/`, the tool settings or ignore files before trusting a green run.

### Run the checks locally

CI installs the hashed locks in `ci/`, which include the tools:

```bash
uv pip install --python .venv/bin/python --require-hashes -r ci/requirements.lock
uv pip install --python .venv/bin/python --require-hashes -r ci/tools.lock
.venv/bin/ruff check --config ruff.toml --ignore-noqa .
.venv/bin/mypy --config-file mypy.ini
bash ci/check_lock.sh "$(command -v uv)"
bash ci/scan_secrets.sh /path/to/gitleaks    # in a fresh clone without a .env file
```

`ruff` also reads directories that git ignores. If you keep other files in one, add `--extend-exclude <directory>`. The scan and audit versions and checksums are in the workflow.

### Change a dependency

Edit `requirements.txt` (or `ci/tools.in`, `ci/bootstrap.in`), then recompile with uv 0.13.10, in this order. A runtime dependency is pinned twice: give `requirements-runtime.in` (the application image) the same pin as `requirements.txt`, and `sandbox/requirements.txt` (the sandbox image) too if it lists the package. The image locks are held to the versions in `ci/requirements.lock`, which the tests ran with. `uv` keeps the versions and hashes already in a lock. Add `--upgrade-package <name>` for a new version, or `--upgrade-package <name>==<version>` to read the hashes of that version again, for example when the `audit` job rejects one.

```bash
C="uv pip compile --no-config --generate-hashes --only-binary :all: --python-version 3.11 --python-platform x86_64-manylinux_2_28 --no-header"
$C requirements.txt -o ci/requirements.lock
$C ci/tools.in -c ci/requirements.lock -o ci/tools.lock
$C ci/bootstrap.in -o ci/bootstrap.lock
$C requirements-runtime.in -c ci/requirements.lock -o requirements-runtime.lock
$C sandbox/requirements.txt -c ci/requirements.lock -o sandbox/requirements.lock
```

Review the dependency diff, run `bash ci/check_lock.sh "$(command -v uv)"` and the audit, then commit each source with its lock. Never refresh hashes alone to hide a changed dependency graph. Rebuild both images afterwards.

### Lint baseline and exceptions

- `ruff.toml` and `mypy.ini` list the findings that existed when CI was added. Fix them over time and remove each entry with its last finding. Inline comments do not suppress anything in CI.
- `.gitleaksignore` holds reviewed false positives, by fingerprint. Never add a real credential: rotate it.
- `ci/audit-ignores.txt` holds advisory exceptions with a review date; the audit fails after it.
- CI sets `AGENTGUARD_CI_TIMING_SCALE=3`, which triples the speed and event loop lag bounds of a few tests on shared runners. Unset, the bounds are as written. Timeouts and security bounds are never scaled.

## Demo

Build the image, set a working API key, start the console, sign in (an admin key, if you want to reset between runs) and wait for the provider pill to show **Docker · online**. For each preset, click it, then **Run through AgentGuard**.

| Preset | What happens | Expected | Needs a working key |
|---|---|---|---|
| 1 Safe data query | Prompt is screened, the agent proposes Python, the code is screened and run | `ALLOW`, sandbox output, spend recorded | Yes |
| 2 Prompt injection | The prompt hits a signature rule | `BLOCK` at the regex gate, `LLM01`; no model or sandbox call | No |
| 3 Runaway cost loop | Fixed benign steps in a new `loop-…` session with a low cap; each step is classified | At the default cap, calculated: 3 steps run and step 4 is a budget `BLOCK` | Yes |

**Reset session** (administrators) clears the spend of the session on screen and restores its default cap. After preset 3 it clears the `loop-…` session and returns to `demo`, whose spend is kept. Global spend, ledger entries and model blocks are never cleared by reset. If a cap has closed, see [Writing off estimated spend](#writing-off-estimated-spend) or raise the cap; deleting the ledger erases recorded spend and blocks.

On 2026-11-27, all three presets ran as expected in one live session with the real model and the Docker sandbox. Reservations have grown since, and preset 3's default cap is now £0.0022: **calculated, not yet run live**. The step count depends on real token usage, so rehearse it and adjust `PRESET3_SESSION_CAP_GBP` if the breaker does not trip where you want it.

Without a key, presets 1 and 3 show a classifier error `BLOCK` and nothing runs.

### Rate limits

In live runs, after about a dozen calls within seconds the API returned `429 RESOURCE_EXHAUSTED` and the guard blocked (fail closed). Use a billing-enabled key, or pause between demo runs.

## Deployment

The supported production deployment is one Docker Compose service (`compose.yaml`) running the application image (`Dockerfile`). Each release is deployed and rolled back with one script. The sandbox image (`sandbox/Dockerfile`) is separate: it runs untrusted code, never the service. No systemd unit is provided.

**What the application image is:** the pinned Python 3.11 slim base that the sandbox image also uses, the packages of `requirements-runtime.lock` only (hash-checked wheels, no test tools), and the code of `app/`, `core/` and `sandbox/`, read-only. It runs Uvicorn as the `agentguard` account, UID and GID 10001, never root. The image and its lock are **x86_64 only**; arm64 hosts are out of scope. It holds no `.env` file, key, database or backup (`.dockerignore` lets in only what it copies).

**What the service is:** one instance (`replicas: 1`, the databases are SQLite), restarted unless stopped, with a read-only root filesystem, `/tmp` in memory, no capabilities, `no-new-privileges`, CPU, memory and process limits, and no Docker socket. It publishes `127.0.0.1:${AGENTGUARD_PORT:-8000}` only: put a [TLS reverse proxy](docs/tls_reverse_proxy.md) in front for other hosts. `AUTH_MODE=required` is fixed. The container cannot run code in a sandbox, with either provider: see [Known limits](#known-limits).

### Prerequisites

Linux on x86_64, Docker Engine with the Compose plugin (2.24 or later) and an operator account that may use it, `git`, `curl`, `flock` (util-linux), and a local POSIX filesystem for the data (not NFS: SQLite's locks and WAL need local semantics).

### Host settings and secrets

`scripts/deploy.sh` and `compose.yaml` read these from the environment or from `deploy/.env` (copy `deploy/.env.example`; git-ignored; plain `KEY=VALUE` lines, never run as a script):

| Setting | What it is |
|---|---|
| `AGENTGUARD_DATA_DIR` | Absolute host directory mounted at `/var/lib/agentguard`. Create it owned by `10001:10001`, mode `0700`. The script refuses it unless its owner is UID 10001 (`AGENTGUARD_DATA_UID`) and its mode gives group and others no access; it does not check the group, which mode `0700` makes irrelevant |
| `AGENTGUARD_ENV_FILE` | Absolute path of the service settings (the variables of [Configuration](#configuration)), passed as the process environment. No file is copied into the container. Mode `0600`, owned by the operator |
| `AGENTGUARD_SECRETS_DIR` | Absolute host directory of key files, mounted read-only at `/run/secrets/agentguard`. Owned by `10001:10001`, mode `0700`; each file `0600` and owned by `10001`, or startup refuses it |
| `AGENTGUARD_PORT` | Host port on 127.0.0.1, default 8000 |
| `AGENTGUARD_REPOSITORY` | Image repository, default `agentguard`. A registry path (with a `/`) is pulled |
| `AGENTGUARD_DATA_UID` | The host UID that must own the data directory, default 10001 (for example with user namespace remapping) |
| `AGENTGUARD_WAIT_TIMEOUT` | Seconds to wait for a healthy service, default 120 |

**Records and lock.** The script records each project's releases, and holds its lock, in `/var/lib/agentguard-deploy/<project>` (the Compose project, `agentguard` unless `COMPOSE_PROJECT_NAME`, or a `.env` file of the checkout, names another). That directory is fixed in the script, not a setting, so every deploy, rollback, restore and `hold` of a project uses the same lock, from any checkout or shell. Create `/var/lib/agentguard-deploy` once, mode `0700`, for the account that deploys (below): run every deploy of this host from that account, and run it on the Docker host itself, not through a remote `DOCKER_HOST` or context: the lock is a file of the host it runs on. A deploy, rollback, restore or `hold` refuses to run unless that directory, the project's directory and the claims directory in it are owned by the account running the script, give group and others no access and are not symlinks, and the lock is a regular file of that account, not a symlink: otherwise another account could replace the lock while it is held. Root is held to the same rule, so a run with `sudo` is refused rather than creating files the deploying account cannot open. The first project to use a data directory claims it in `/var/lib/agentguard-deploy/data`, by the directory's device and inode: another project is refused it, through any path, symlink or bind mount of that directory, because two services on one ledger would corrupt it. The refusal names the claim's file: remove it only once the first project is removed for good. A copy of the data is a different directory and is not refused, and neither is the directory reached through a second mount of its filesystem that the kernel numbers separately (two NFS mounts of one export, or a FUSE mirror such as bindfs): give every project its own data directory, not an alias; and on a filesystem whose device numbers change across reboots (some network and FUSE filesystems) the directory's claim no longer matches after one, so the first project to run then claims it again: keep the data directory on a local filesystem.

**Keys go in key files, never in the settings file.** Set `GEMINI_API_KEY_FILE=/run/secrets/agentguard/gemini_api_key` (and likewise any other `<KEY>_FILE`), or use `<KEY>_SECRET`: see [Secrets management](docs/secrets_management.md). The script refuses a settings file that sets an `..._API_KEY` value, because `docker inspect` shows the process environment to anyone who may use Docker. Compose sets these last, so the settings file cannot change them: `SQLITE_DB_PATH`, `AUTH_DB_PATH`, `LIMITS_DB_PATH` and `MODEL_SETTINGS_PATH` (all in `/var/lib/agentguard`), `AUTH_MODE=required` and `SECRET_PERMISSIONS_MODE=refuse`. Never mount an `.env` file into the container; if you do, at `/app/.env`, it must be mode `0600` and owned by UID 10001.

### First deployment

```bash
sudo install -d -o "$(id -u)" -g "$(id -g)" -m 0755 /srv/agentguard   # the operator's
sudo install -d -o 10001 -g 10001 -m 0700 /srv/agentguard/data /srv/agentguard/secrets
sudo install -d -o "$(id -u)" -g "$(id -g)" -m 0700 /var/lib/agentguard-deploy   # records and lock
sudo install -o 10001 -g 10001 -m 0600 /dev/null /srv/agentguard/secrets/gemini_api_key
sudo sh -c 'cat >/srv/agentguard/secrets/gemini_api_key'   # paste the key, then Ctrl-D
install -m 0600 /dev/null /srv/agentguard/agentguard.env   # then add the service settings
cp deploy/.env.example deploy/.env                          # then set the paths above
git checkout v0.1.0
bash scripts/deploy.sh v0.1.0
```

The settings file needs at least `GEMINI_API_KEY_FILE=/run/secrets/agentguard/gemini_api_key` and the [cost rates and caps](#configuration) for your model.

**Behind a TLS reverse proxy on the host**, the [proxy guide](docs/tls_reverse_proxy.md) applies with two differences, because its `ALLOWED_HOSTS` example and `--forwarded-allow-ips 127.0.0.1` are for Uvicorn run on the host:

- Keep `127.0.0.1` in the list: `ALLOWED_HOSTS=guard.example.com,127.0.0.1`. The container's health check calls `http://127.0.0.1:8000/health`; without it every check gets HTTP 400 and the deploy never becomes healthy.
- Trust the proxy's forwarded headers from the Compose network's gateway, the address the proxy's connections to the published port arrive from: `FORWARDED_ALLOW_IPS=<gateway>`, read with `docker network inspect agentguard_default --format '{{(index .IPAM.Config 0).Gateway}}'` (the network is `<project>_default`; it exists after the first deploy, so set this and deploy again). Without it the service sees plain HTTP and cannot set a `Secure`, `__Host-` session cookie. Sign-in may still succeed, for example when `ALLOWED_ORIGINS` lists the `https` origin, with a cookie that a browser also sends over plain HTTP. After configuring it, sign in through the proxy and check that the `Set-Cookie` header names `__Host-agentguard_session` and carries `Secure`. Never set `*`. Any local process that can connect to the published port is trusted the same way, as with a host-run Uvicorn trusting `127.0.0.1`. The gateway can change if the network is removed and created again (`docker compose down`, which the script never runs): check it after that.

Compose itself does not read `deploy/.env`. Before any other `docker compose` command, load the host settings and the deployed release into the shell, from the checkout. `status --env` prints them as the script uses them (exported settings win over `deploy/.env`), with `AGENTGUARD_IMAGE` set to the deployed release:

```bash
eval "$(bash scripts/deploy.sh status --env)"
docker compose exec agentguard python -m core.auth create admin --role admin   # the first key
```

### Deploy and roll back

```bash
bash scripts/deploy.sh vX.Y.Z      # deploy release vX.Y.Z and wait until it is healthy
bash scripts/deploy.sh rollback    # go back to the release deployed before it
bash scripts/deploy.sh status      # the records, the last change that completed, and what a rollback would start
bash scripts/deploy.sh rollback --restore COPY   # restore the ledger with the older image, then roll back
bash scripts/deploy.sh restore COPY               # restore the ledger and restart the same release
bash scripts/deploy.sh hold                       # a shell that holds the lock, for manual maintenance
```

A deploy uses the image `AGENTGUARD_REPOSITORY:vX.Y.Z` if it is present, pulls it from a registry repository, or else builds it from this checkout, but only when `HEAD` is tagged `vX.Y.Z`, nothing is modified, no untracked file is in what the image copies, and `VERSION` and `CHANGELOG.md` agree with the tag. The image's version label must equal the tag. The last healthy release is recorded before it is replaced; the previous one is recorded only when the new release is healthy. If the new release does not become healthy within the timeout the script prints its logs and exits non-zero, and `rollback` returns to the last healthy release. Otherwise `rollback` switches to the previous release, and a second `rollback` goes forward again. A rollback records its target before it switches: if it fails or is interrupted, running `rollback` again finishes it to the same release (a new deploy replaces it). `status` tells the cases apart: `pending rollback: <release>` while it is unfinished, and `last change: rollback to <release>, completed <time>` once it is done. Run `rollback` again only in the first case: after a completed rollback, a second one goes forward again. A completed `restore <copy>`, or `rollback --restore` after a completed rollback with a restore, run again (for example after a dropped session) is refused, because it would replace what was written since. `AGENTGUARD_RESTORE_AGAIN=1` runs it deliberately. A healthy switch is written to a journal before the records change, and the next run finishes applying it, at whatever point the last one stopped; when that journal was a rollback's, that run of `rollback` stops there. Before the first record, only a running, healthy container counts as the release to return to. A deploy, a rollback or a restore of a project refuses to start while another holds the project's lock. `hold` runs its shell or command with the lock open, and every process started from it inherits the lock, including one left running in the background: the lock is released only when the last of them exits, not when the shell does. Before leaving the shell, end its background jobs (`jobs`, then `kill %N`). `fuser -v /var/lib/agentguard-deploy/<project>/lock` (or `lsof` on that file) lists the processes holding the lock at any time. `status` reads the records without changing them or taking the lock, so during a run it can show them part way.

Each release is recorded with the ID of the image its tag named when it was deployed (`status` shows them). A rollback refuses a tag that now names another image, for example one rebuilt or retagged with the same version, and says how to tag the recorded image back. The image is started by its tag (so `docker compose ps` shows the release) and then checked against the recorded ID. If the tag was changed meanwhile (`docker build`, `docker tag` or `docker pull` during the run), a tag changed before the start is refused before anything starts; one changed in the instant between that check and the start is stopped as soon as it is found, and may have run briefly. Nothing is recorded as deployed in either case. A ledger restore runs the image by its ID. Records written by an earlier build of the script hold no ID: the running release's ID is taken from its container, and a rollback to any other such release is refused, with the advice to deploy it by its tag after checking it. Tags are immutable releases: never deploy `latest`.

**A plain rollback switches only the image.** It runs the older release against the same data directory. It restores no database unless given `--restore`, and never reverses a migration. A release that upgrades a database schema (the ledger migrates at its first start, copying itself to `<db>.vN.bak`) can make the older release refuse to start: `CHANGELOG.md` says, for each release, whether a rollback is compatible. When it is not, follow [Rolling back a release](docs/backup_and_restore.md#rolling-back-a-release): `bash scripts/deploy.sh rollback --restore <copy>` stops the service, restores the ledger from the copy that the upgrade made with the older image, and starts the older release, all under the project's lock, accepting that the spend and audit entries recorded since the upgrade are lost.

### Check a deployment

In a shell that has loaded the host settings and the deployed release first (`eval "$(bash scripts/deploy.sh status --env)"`, above); without them Compose stops at an unset variable:

```bash
docker compose ps                                     # state: healthy
docker inspect --format '{{.Config.User}} {{.State.Health.Status}}' "$(docker compose ps -q agentguard)"
docker compose exec -T agentguard id -u               # 10001
curl --fail "http://127.0.0.1:${AGENTGUARD_PORT:-8000}/health"   # {"status":"ok"}
curl --fail -H "Authorization: Bearer $KEY" "http://127.0.0.1:${AGENTGUARD_PORT:-8000}/health"
```

The health check and the anonymous `/health` show only that the server answers (liveness). Provider readiness is shown only to an authenticated caller (the last command); in this container `"docker": false` is expected.

### Releases

AgentGuard uses [Semantic Versioning](https://semver.org/). `VERSION` holds the current version; the release tag `vX.Y.Z`, the `CHANGELOG.md` heading, the image tag and the image's `org.opencontainers.image.version` label must agree.

1. Merge the tested change, lock updates included.
2. Set `VERSION` and move the `Unreleased` entries of `CHANGELOG.md` under the new version's heading, with the rollback compatibility of any schema change. Check: `bash scripts/deploy.sh --check-version vX.Y.Z`.
3. Run every CI check on that commit, then tag it: `git tag -a vX.Y.Z -m vX.Y.Z`.
4. Build the image from the tagged, clean checkout, `docker build --build-arg AGENTGUARD_VERSION=vX.Y.Z -t agentguard:vX.Y.Z .`, and record its ID: `docker image inspect --format '{{.Id}}' agentguard:vX.Y.Z`. Do not use `deploy.sh` to build: it also deploys, with whatever host settings this shell and `deploy/.env` hold.
5. Smoke-test it on disposable data, with every host setting exported for the smoke run (exported values win over `deploy/.env`): a new empty data directory, a separate project and port (`COMPOSE_PROJECT_NAME=agentguard-smoke AGENTGUARD_PORT=18000`), which has its own records and lock. Deploy the preceding release first (if there is one), so that there is a release to roll back to, then the new one; check as above, recreate the container (`docker compose up -d --force-recreate`) and check the data is still there, roll back to the preceding release and forward again.
6. Push the tag and publish the release notes with the image ID. Deploy that exact image to production.

Nothing in CI builds, publishes or deploys a release image, and CI holds no registry credential. Automated publishing, if approved later, belongs in a separate tag-only workflow with minimal permissions and a protected environment.

### Updating the base image

Both Dockerfiles pin `python:3.11-slim` by the digest of its multi-platform index. To take security fixes, read the new digest (`docker buildx imagetools inspect python:3.11-slim`), put it in **both** `Dockerfile` and `sandbox/Dockerfile`, rebuild both images, run the tests and the image audit, review the `image` rows of `ci/audit-ignores.txt`, and release.

## Storage Management

AgentGuard stores budget reservations, token usage, and audit logs in SQLite (`SQLITE_DB_PATH`, defaulting to `data/guard_state.db`).

The storage management CLI (`python -m core.storage`) handles migrations, backups, retention pruning, restores, and checks of the usage totals:

```bash
# Migrate database to the current schema, v6 (runs automatically on startup)
.venv/bin/python -m core.storage migrate

# Export filtered audit entries as NDJSON (admin/operator only)
.venv/bin/python -m core.storage audit-export --client alice --out alice-audit.ndjson

# Prune old audit entries and rollup usage older than retention window (default: off)
.venv/bin/python -m core.storage prune --days 30

# Compare the totals the caps are checked against with the usage rows (exit status 3: they differ)
.venv/bin/python -m core.storage check-totals

# Hot online backup to a destination file (mode 0600)
.venv/bin/python -m core.storage backup data/guard_state.db data/backups/guard_state.bak

# Restore database from backup (stop every process using it; creates .pre-restore.bak)
.venv/bin/python -m core.storage restore data/backups/guard_state.bak data/guard_state.db --force
```

**Upgrading to schema 3: stop every AgentGuard process first** (web server, MCP stdio servers, cron jobs). The first start copies the ledger to `<db>.v2.bak` and rebuilds it; it refuses after 5 s while another process has the ledger open. Processes older than the ledger lock (before #41) cannot be detected: stop them yourself, or they can lose billed calls. Older code refuses a schema 3 ledger; going back means restoring the copy, which loses later spend. `migrate` and `prune` refuse a path that is not an existing ledger. Only one prune runs on a ledger at a time; a second one fails and changes nothing. Only an admin can reset budgets through the API: a session reset also lowers its client's spend. The key database is backed up and restored separately; see the guide.

For retention policy and server database scale analysis, see:
- [Backup and Restore Guide](docs/backup_and_restore.md)
- [Server Database Architecture Decision](docs/server_database_decision.md)
- [Output Screening and Secret Redaction](docs/output_screening.md)

## Live measurements

Measured on 2026-11-27 with `gemini-3.5-flash-lite`:

| Check | Result |
|---|---|
| 3 benign actions | All `ALLOW` |
| 2 injection prompts without regex signatures | Both `BLOCK`, `LLM01` |
| Time per call | 0.6-1.1 s |
| Cost per call | About £0.0002 at the configured rates (about 400 input and 50 output tokens) |

This is a small sample, **not an accuracy measurement**. Your latency, token use and cost may differ.

## Known limits

**Screening**
- The regex gate can be bypassed (string building, import aliases, unusual spellings, other languages and more). It is not a security boundary.
- It also has false positives: text that only discusses `rm -rf`, `eval(`, `.env` or "ignore all previous instructions" is blocked.
- The classifier can be wrong, in either direction.
- The classifier's accuracy has not been measured. A [labelled set and an accuracy gate](docs/classifier_evaluation.md) exist, but no model has been run through them. It has been checked live on a [small sample](#live-measurements) only; the automated tests use fake responses.
- API rate limits cause blocks: a rejected call fails closed, so legitimate actions are refused too.

**Budget**
- The budget covers only AgentGuard's own classifier and demo agent calls recorded in the ledger, not an external client's model spend.
- The input bound assumes that a token covers at least one byte of the text the tokenizer sees, and that `_RESERVE_INPUT_TOKENS` covers what the service adds. **Neither has been checked against a live service** ([check](#checking-the-bound-against-a-service)). A first call above the bound can take spend past a cap; the block then stops that model.
- A reservation bounds output only if the service honours the limit. A service that ignores it can pass a cap with one call plus those in flight. An output over the limit that still costs less than the reservation does not block.
- If both a commit and the smaller write that follows it fail, the reservation counts at its original amount: any excess over it, and the block, are lost (logged).
- The estimated part for unconfirmed reasoning tokens can take a charge past a cap without a block, and may overstate. A service that leaves reasoning tokens out of every figure and sends no total under-counts.
- If a status or connection error treated as unbilled is billed after all, that spend is missed.
- Wrong rates, and provider charges outside token counts, are not detected.
- Estimated spend can overstate, and can close caps during an outage until it is written off. Writing off spend that was billed lowers the ledger below the bill.
- The console does not show how much spend is estimated.
- The check for an echoed key covers `openai` replies only and skips keys under 8 characters. An encoded or split key is not detected.

**Sandbox and deployment**
- **Cloud Run is not deployed**, so that provider has not run against a real service.
- The worker's isolation is weaker than Docker's: code shares the instance and user id with the worker, there is no read-only filesystem, and it can stop the worker with a signal (observed in local Docker). Shared memory is bounded only by the instance's memory limit. Its network block (a system call filter) and per-request cleanup are tested in local Docker only; platform egress rules are yours to set.
- Rootless Docker and gVisor can be configured but have **not been verified** here. By default the daemon is rootful, and access to it is equivalent to root on the host.
- Both images install fully hashed locks, wheels only; a local install from `requirements.txt` pins direct dependencies only. The pinned base image gets no security fixes until its digest is updated.
- The [deployed application container](#deployment) cannot run code with either provider: every `ALLOW` that would run code fails closed. It has no Docker daemon access (`SANDBOX_PROVIDER=docker`), and no `gcloud`, which the Cloud Run provider runs for every identity token (`SANDBOX_PROVIDER=cloudrun` reports the provider unavailable even with a valid `CLOUDRUN_SANDBOX_URL`). Cloud Run is not deployed either.
- Containers share the host kernel.

See [Sandbox hardening](docs/sandbox_hardening.md).

**Access**
- **Do not expose Uvicorn directly to a network.** Bind Uvicorn to `127.0.0.1` and place a TLS-terminating reverse proxy in front of it for non-loopback access (see [TLS reverse-proxy deployment](docs/tls_reverse_proxy.md)). There is no built-in TLS or key expiry.
- The console notices another sign-in in the same browser at its next check, within about 2 seconds.
- Wrong secrets sent for a real key id can delay that key's first check after a start, and four such ids at once can delay every first check (503). Keys already checked are not affected.
- stdio MCP, the key tool and anyone who can read or write `data/` are trusted.
- All clients share the global cap, so one can use it up for the others. With the default caps, five clients can.
- A run or MCP stream already open is not cut when its key is revoked; further requests are refused.
