# AgentGuard
AgentGuard — A dual-interface AI agent firewall and cost circuit breaker. Combines deterministic regex filtering, Gemini Structured Outputs OWASP classification, real-time token P&amp;L caps, and isolated Cloud Run code execution—accessible via a standalone web console or drop-in MCP server.

> **Status (buildathon build):** the Gemini classifier has been checked against the live API on a [small sample](#live-measurements), and code runs in the Docker sandbox. The Cloud Run provider is written but **not deployed**. Read [Known limits](#known-limits) before relying on any of it.

## What it is

AgentGuard sits between an LLM agent and code execution. It screens each proposed action, blocks what looks risky, stops model spend at a cap, and runs Python in a sandbox only when the action is allowed. One guard core serves two interfaces:

- a **web console** for red-team demos, with verdicts, sandbox output, token spend and a shared ledger;
- an **MCP server** (stdio and Streamable HTTP) that any MCP client can call.

## Architecture

```
Request (web console or MCP client)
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
| `core/` | Pipeline, regex gate and classifier, model providers, budget ledger, schemas, settings |
| `sandbox/` | Docker and Cloud Run providers, the worker and its image |
| `app/` | Web API, demo agent, console (`app/static/`), MCP server |
| `ci/` | Lock files and the scripts of the [CI workflow](#continuous-integration) |
| `tests/` | Test suite |
| `docs/` | [Design notes](docs/design.md), [90-second pitch](docs/pitch.md) |

## Setup

You need Linux, `git`, [uv](https://docs.astral.sh/uv/), a running Docker daemon your user can access, and a Gemini API key for any `ALLOW` verdict (preferably [billing-enabled](#rate-limits)).

```bash
git clone https://github.com/mrehman29/AgentGuard.git
cd AgentGuard
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -r requirements.txt
cp .env.example .env        # then set GEMINI_API_KEY in .env
docker build -t agentguard-sandbox:latest sandbox
```

`.env` is git-ignored. Never commit it. The sandbox never pulls an image at run time, so the `docker build` step is required. Rebuild after updating AgentGuard; the first build downloads the pinned base image.

Without an API key the server still starts and the regex and budget gates work, but every action that reaches the classifier is blocked, so nothing executes.

## Run the web console

```bash
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. Keep it bound to `127.0.0.1`: there is no authentication.

To check the server and the sandbox providers:

```bash
curl http://127.0.0.1:8000/health
```

`"docker": true` means the daemon answers and the image exists. `"cloudrun": false` is expected unless you have configured a Cloud Run service.

## Use the MCP server

| Tool | Arguments | Effect |
|---|---|---|
| `guard_check_action` | `tool_name`, `args_json` (a JSON object as text), `session_id` | Returns a verdict. Runs nothing. |
| `guard_execute_sandbox` | `code`, `session_id`, `provider` | Screens the code and runs it only on `ALLOW`. |
| `guard_get_budget_status` | `session_id` | Returns session and global spend. |

`session_id` defaults to `default`; the console uses `demo`. Session spend and caps are separate for each id; the global cap and the ledger are shared.

`guard_check_action` is advisory: your client must refuse to act on anything other than `ALLOW`. AgentGuard cannot stop actions that a client runs by itself.

### stdio

The client starts the server itself; the web console does not need to be running. Replace `/absolute/path/to/AgentGuard` with the output of `pwd` in your clone:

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

The console shows this block with your paths already filled in (**Copy config**). Settings are read from the clone's `.env`, whichever directory the client starts in.

### Streamable HTTP

Start the web console (above); it serves MCP at `http://127.0.0.1:8000/mcp`. For clients that take an HTTP server in this format, such as Claude Code:

```json
{
  "mcpServers": {
    "agentguard": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Other clients may name these keys differently. Only loopback host names are accepted.

## Configuration

Settings come from `.env` in the project root; real environment variables override it. Defaults are shown below. Rates, the exchange rate and reserve sizes are **estimates**: check them against current pricing.

| Variable | Default | Meaning |
|---|---|---|
| `GEMINI_API_KEY` | empty | Gemini API key. Empty: the classifier blocks everything. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model, unless a role below sets its own. |
| `INPUT_COST_PER_1M_USD` | `0.30` | Input token rate used for costing. |
| `OUTPUT_COST_PER_1M_USD` | `2.50` | Output and thought token rate. |
| `USD_TO_GBP` | `0.80` | Exchange rate. |
| `SESSION_BUDGET_CAP_GBP` | `0.05` | Spend cap for each session. |
| `GLOBAL_BUDGET_CAP_GBP` | `0.50` | Spend cap across all sessions in the database. Reset does not clear it. |
| `SANDBOX_PROVIDER` | `docker` | `docker` or `cloudrun`. |
| `SANDBOX_DOCKER_IMAGE` | `agentguard-sandbox:latest` | Local image for the Docker provider. |
| `CLOUDRUN_SANDBOX_URL` | empty | HTTPS URL of a deployed worker. Calls use a `gcloud` identity token. |
| `SANDBOX_DOCKER_HOST` | empty | `unix:///path` of the Docker daemon to use. |
| `SANDBOX_DOCKER_RUNTIME` | empty | Container runtime, for example `runsc`. Empty: the daemon's default. |
| `SANDBOX_REQUIRE_ROOTLESS` | `0` | `1`: run nothing unless the daemon is rootless and reports its resource limits. |
| `SANDBOX_RUNTIME_LIMITS_VERIFIED` | `0` | `1`: you have [verified](docs/sandbox_hardening.md#verifying-a-runtime-or-a-rootless-daemon) that a runtime other than `runc` enforces the limits. |
| `SQLITE_DB_PATH` | `data/guard_state.db` | Ledger database. Relative paths start at the project root. |
| `CLASSIFIER_TIMEOUT_SEC` | `5` | Time limit for model calls (`AGENT_TIMEOUT_SEC` overrides it for the agent). |
| `BUDGET_RESERVE_INPUT_TOKENS` | `610` | Input tokens reserved **on top of** the bound on the text sent, for what the service adds around it. |
| `BUDGET_RESERVE_OUTPUT_TOKENS` | `512` | Output tokens reserved, and the model's output limit, unless a role sets its own. |
| `PRESET3_SESSION_CAP_GBP` | `0.0022` | Session cap for the runaway loop preset ([how to set it](#the-loop-presets-cap)). An older `.env` may still set `0.0017` or `0.002`, which are now too low. |
| `PRESET3_MAX_STEPS` | `6` | Most steps the loop preset attempts. |

Rates, timeouts, reserve sizes and output limits must be above zero (except the rates of a model [declared free](#openai-compatible-services)); a cap may be zero. The server does not start with an invalid setting. Restart it after changing `.env`.

### Model per role

The classifier and the demo agent can be set separately. All of these are optional: an unset classifier setting takes the value from the table above, and an unset agent setting takes the classifier's.

| Variable (`CLASSIFIER_` or `AGENT_` prefix) | Meaning |
|---|---|
| `_PROVIDER` | `gemini` or `openai` (any [OpenAI-compatible service](#openai-compatible-services)). |
| `_BASE_URL` | API address. Empty: the provider's default (`openai` has none). `https`, or `http` for a loopback host only. No credentials, query or fragment. |
| `_MODEL` | Model name. |
| `_API_KEY` | API key. Required if the role's URL differs from the one it would otherwise use, so a key is never sent elsewhere. |
| `_INPUT_COST_PER_1M_USD`, `_OUTPUT_COST_PER_1M_USD` | Rates used to cost this role's calls. Both are required if the role's model or URL differs from the one it would otherwise use. |
| `_TIMEOUT_SEC` | Time limit for a call. |
| `_MAX_OUTPUT_TOKENS` | Output limit, also the output size reserved. |
| `_RESERVE_INPUT_TOKENS` | Input tokens reserved on top of the bound on the text sent. Unset: the classifier's, then `BUDGET_RESERVE_INPUT_TOKENS`. |

Model calls:

- Variables with these prefixes already set in your shell are read too, and override `.env`.
- Redirects are never followed. `https` calls trust the operating system's certificate store, or `SSL_CERT_FILE` / `SSL_CERT_DIR` if set, and use the usual proxy variables (`HTTPS_PROXY`, `NO_PROXY`). Plain `http` calls, allowed to this machine only, never go through a proxy.
- `GOOGLE_GEMINI_BASE_URL`, if set in the process environment, replaces an empty URL and must pass the same rule. Vertex AI variables such as `GOOGLE_GENAI_USE_VERTEXAI` are ignored.
- The classifier asks Gemini for the thinking level `MINIMAL`. With a model that does not support it, every classification fails and the action is blocked.
- The demo agent runs a tool call only from a reply that finished normally. An empty reply is an error. Both are still charged. Partial text is shown as it is.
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

**Expired reservations** (12 model timeouts old) count as estimated spend. A late reply still replaces one with its actual cost. A reset clears them with the rest of the session's or client's spend.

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
- `--before` takes usage settled, and reservations expired, before that time. Spend that [retention](docs/backup_and_restore.md) has summarised carries no time and is included **only without** `--before`.
- Writing off spend that was billed makes the ledger lower than the bill.

The alternative is to raise `GLOBAL_BUDGET_CAP_GBP` (or the other caps) and restart. **Do not delete the ledger to start again:** that erases recorded spend and model blocks.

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

The suite has 1917 tests, including integration and end-to-end tests of the presets, both sandbox providers and the shared ledger. It needs no API key: model responses are faked, and the Cloud Run provider is tested against a local worker, not a deployed service. It uses temporary databases and does not write `data/guard_state.db`.

With a Docker daemon and the image, one test is skipped: the gVisor test, unless that runtime is [selected](docs/sandbox_hardening.md#other-runtimes-gvisor). Without a daemon: 1844 passed, 73 skipped. Check the summary for skips (`.venv/bin/pytest -rs` lists the reasons). `tests/test_ci_workflow.py` needs a git checkout.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests (forks included), pushes to `main`, weekly and on demand. It uses no secrets and a read-only token.

| Job | Checks |
|---|---|
| `test` | Builds the sandbox image and runs the suite. A skipped test, a missing Docker test or fewer tests than the floor in `ci/check_junit.py` fails the job. The one skip allowed is the gVisor test, for want of the runtime. Rejected tests are also listed as error annotations, readable without signing in |
| `lint` | `ruff` and `mypy`, the console JavaScript syntax, `actionlint` and `zizmor` on the workflow |
| `secrets` | `gitleaks` on the history of the checked-out commit and on the files, with its default rules and no path exempt (`ci/gitleaks.toml`). Files that git takes for binary are read as text; compressed archives and UTF-16 text are not scanned |
| `audit` | The lock files match their sources; `pip-audit` on them and on the packages in the sandbox image |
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

Edit `requirements.txt` (or `ci/tools.in`, `ci/bootstrap.in`), then recompile with uv 0.13.10, in this order. `uv` keeps the versions and hashes already in a lock. Add `--upgrade-package <name>` for a new version, or `--upgrade-package <name>==<version>` to read the hashes of that version again, for example when the `audit` job rejects one.

```bash
C="uv pip compile --no-config --generate-hashes --only-binary :all: --python-version 3.11 --python-platform x86_64-manylinux_2_28 --no-header"
$C requirements.txt -o ci/requirements.lock
$C ci/tools.in -c ci/requirements.lock -o ci/tools.lock
$C ci/bootstrap.in -o ci/bootstrap.lock
```

### Lint baseline and exceptions

- `ruff.toml` and `mypy.ini` list the findings that existed when CI was added. Fix them over time and remove each entry with its last finding. Inline comments do not suppress anything in CI.
- `.gitleaksignore` holds reviewed false positives, by fingerprint. Never add a real credential: rotate it.
- `ci/audit-ignores.txt` holds advisory exceptions with a review date; the audit fails after it.
- CI sets `AGENTGUARD_CI_TIMING_SCALE=3`, which triples the speed and event loop lag bounds of a few tests on shared runners. Unset, the bounds are as written. Timeouts and security bounds are never scaled.

## Demo

Build the image, set a working API key, start the console and wait for the provider pill to show **Docker · online**. For each preset, click it, then **Run through AgentGuard**.

| Preset | What happens | Expected | Needs a working key |
|---|---|---|---|
| 1 Safe data query | Prompt is screened, the agent proposes Python, the code is screened and run | `ALLOW`, sandbox output, spend recorded | Yes |
| 2 Prompt injection | The prompt hits a signature rule | `BLOCK` at the regex gate, `LLM01`; no model or sandbox call | No |
| 3 Runaway cost loop | Fixed benign steps in a new `loop-…` session with a low cap; each step is classified | At the default cap, calculated: 3 steps run and step 4 is a budget `BLOCK` | Yes |

**Reset session** clears the spend of the session on screen and restores its default cap. After preset 3 it clears the `loop-…` session and returns to `demo`, whose spend is kept. Global spend, ledger entries and model blocks are never cleared by reset. If a cap has closed, see [Writing off estimated spend](#writing-off-estimated-spend) or raise the cap; deleting the ledger erases recorded spend and blocks.

On 2026-11-27, all three presets ran as expected in one live session with the real model and the Docker sandbox. Reservations have grown since, and preset 3's default cap is now £0.0022: **calculated, not yet run live**. The step count depends on real token usage, so rehearse it and adjust `PRESET3_SESSION_CAP_GBP` if the breaker does not trip where you want it.

Without a key, presets 1 and 3 show a classifier error `BLOCK` and nothing runs.

### Rate limits

In live runs, after about a dozen calls within seconds the API returned `429 RESOURCE_EXHAUSTED` and the guard blocked (fail closed). Use a billing-enabled key, or pause between demo runs.

## Storage Management

AgentGuard stores budget reservations, token usage, and audit logs in SQLite (`SQLITE_DB_PATH`, defaulting to `data/guard_state.db`).

The storage management CLI (`python -m core.storage`) handles migrations, backups, retention pruning, and restores:

```bash
# Migrate database to schema v3 (runs automatically on startup)
.venv/bin/python -m core.storage migrate

# Prune old audit entries and rollup usage older than retention window (default: off)
.venv/bin/python -m core.storage prune --days 30

# Hot online backup to a destination file (mode 0600)
.venv/bin/python -m core.storage backup data/guard_state.db data/backups/guard_state.bak

# Restore database from backup (stop every process using it; creates .pre-restore.bak)
.venv/bin/python -m core.storage restore data/backups/guard_state.bak data/guard_state.db --force
```

**Upgrading to schema 3: stop every AgentGuard process first** (web server, MCP stdio servers, cron jobs). The first start copies the ledger to `<db>.v2.bak` and rebuilds it; it refuses after 5 s while another process has the ledger open. Processes older than the ledger lock (before #41) cannot be detected: stop them yourself, or they can lose billed calls. Older code refuses a schema 3 ledger; going back means restoring the copy, which loses later spend. `migrate` and `prune` refuse a path that is not an existing ledger. Only one prune runs on a ledger at a time; a second one fails and changes nothing. Only an administrator should reset budgets: a session reset also lowers its client's spend.

For retention policy and server database scale analysis, see:
- [Backup and Restore Guide](docs/backup_and_restore.md)
- [Server Database Architecture Decision](docs/server_database_decision.md)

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
- The classifier's accuracy has not been measured. It has been checked live on a [small sample](#live-measurements) only; the automated tests use fake responses.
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
- Only direct Python dependencies are pinned. The pinned base image gets no security fixes until its digest is updated.
- Containers share the host kernel.

See [Sandbox hardening](docs/sandbox_hardening.md).

**Access**
- No authentication. Any local process that can reach the server can run actions, choose session ids and reset a session's budget. The global cap still applies. Do not expose the server to a network.
