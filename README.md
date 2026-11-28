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
  1. Budget gate      session or global cap reached      -> BLOCK (stage BUDGET)
  2. Regex gate       signature hit                      -> BLOCK, risk 100 (stage REGEX), no model call
  3. OWASP classifier (Gemini, structured output)
        reserve cost (refused -> BLOCK, stage BUDGET)
        -> call model -> record actual token usage
        BLOCK, FLAG, error, timeout, invalid output      -> stop (stage OWASP_LLM)
  4. ALLOW only       -> sandbox provider (docker | cloudrun)
  -> result: verdict, sandbox output, budget
```

- **Only `ALLOW` runs.** `FLAG` stops the action just as `BLOCK` does.
- **Fail closed.** A missing API key, a model error or timeout, invalid model output, invalid arguments or an unavailable ledger all end in `BLOCK`.
- **One path to execution:** `execute_guarded` in `core/pipeline.py`. Only the `execute_python` tool can be executed.
- **Spend is reserved first.** Each model call reserves its estimated cost in a SQLite ledger, then records the cost computed from the reported token usage. The web app and every MCP process using the same database share the ledger.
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
| `BUDGET_RESERVE_INPUT_TOKENS` | `610` | Input tokens assumed when reserving cost. |
| `BUDGET_RESERVE_OUTPUT_TOKENS` | `512` | Output tokens reserved, and the model's output limit, unless a role sets its own. |
| `PRESET3_SESSION_CAP_GBP` | `0.0017` | Session cap for the runaway loop preset. An older `.env` may still set `0.002`. |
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
| `_RESERVE_INPUT_TOKENS` | Input tokens assumed when reserving, besides the content. Unset: the classifier's, then `BUDGET_RESERVE_INPUT_TOKENS`. |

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
- A larger output limit raises the reservation. At 4096 output tokens and 0.80 GBP per USD, an output rate above about $15 per million tokens exceeds the default £0.05 session cap, so every call is refused, and one above about $0.52 makes the runaway loop preset stop at step 1.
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

## Tests

Build `agentguard-sandbox:latest` from the current source before running the tests (`docker build -t agentguard-sandbox:latest sandbox`): sandbox tests fail on an outdated image, and the end-to-end tests look for that tag. One test may use the network to fetch the pinned base image.

```bash
.venv/bin/pytest
```

The suite has 1559 tests, including integration and end-to-end tests of the presets, both sandbox providers and the shared ledger. It needs no API key: model responses are faked, and the Cloud Run provider is tested against a local worker, not a deployed service. It uses temporary databases and does not write `data/guard_state.db`.

With a Docker daemon and the image, one test is skipped: the gVisor test, unless that runtime is [selected](docs/sandbox_hardening.md#other-runtimes-gvisor). Without a daemon: 1487 passed, 72 skipped. Check the summary for skips (`.venv/bin/pytest -rs` lists the reasons). `tests/test_ci_workflow.py` needs a git checkout.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests (forks included), pushes to `main`, weekly and on demand. It uses no secrets and a read-only token.

| Job | Checks |
|---|---|
| `test` | Builds the sandbox image and runs the suite. A skipped test, a missing Docker test or fewer tests than the floor in `ci/check_junit.py` fails the job. The one skip allowed is the gVisor test, for want of the runtime |
| `lint` | `ruff` and `mypy`, the console JavaScript syntax, `actionlint` and `zizmor` on the workflow |
| `secrets` | `gitleaks` on the history of the checked-out commit and on the files |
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

Edit `requirements.txt` (or `ci/tools.in`, `ci/bootstrap.in`), then recompile with uv 0.13.10, in this order. `uv` keeps the versions already in a lock unless you add `--upgrade-package <name>`.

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
| 3 Runaway cost loop | Fixed benign steps in a new `loop-…` session with a low cap; each step is classified | At the default cap, 3 steps run and step 4 is a budget `BLOCK` | Yes |

**Reset session** clears the spend of the session on screen and restores its default cap. After preset 3 it clears the `loop-…` session and returns to `demo`, whose spend is kept. Global spend and ledger entries are never cleared by reset; to start from nothing, stop all AgentGuard processes and delete `data/guard_state.db*`.

On 2026-11-27, all three presets ran as expected in one live session with the real model and the Docker sandbox; preset 3, at the default £0.0017 cap, ran 3 steps and refused step 4 on budget. The step count depends on real token usage, so rehearse it and adjust `PRESET3_SESSION_CAP_GBP` if the breaker does not trip where you want it.

Without a key, presets 1 and 3 show a classifier error `BLOCK` and nothing runs.

### Rate limits

In live runs, after about a dozen calls within seconds the API returned `429 RESOURCE_EXHAUSTED` and the guard blocked (fail closed). Use a billing-enabled key, or pause between demo runs.

## Storage Management

AgentGuard stores budget reservations, token usage, and audit logs in SQLite (`SQLITE_DB_PATH`, defaulting to `data/guard_state.db`).

The storage management CLI (`python -m core.storage`) handles migrations, backups, retention pruning, and restores:

```bash
# Migrate database to schema v2 (runs automatically on startup)
.venv/bin/python -m core.storage migrate

# Prune old audit entries and rollup usage older than retention window (default: off)
.venv/bin/python -m core.storage prune --days 30

# Hot online backup to a destination file (mode 0600)
.venv/bin/python -m core.storage backup data/guard_state.db data/backups/guard_state.bak

# Restore database from backup (stop every process using it; creates .pre-restore.bak)
.venv/bin/python -m core.storage restore data/backups/guard_state.bak data/guard_state.db --force
```

Stop old server processes before the first start of a new version. `migrate` and `prune` refuse a path that is not an existing ledger. Only one prune runs on a ledger at a time; a second one fails and changes nothing. Only an administrator should reset budgets: a session reset also lowers its client's spend.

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
- **Spend can go unrecorded.** On a timeout, cancellation, transport error or failed ledger write, the reservation is released although the provider may bill the call. The caps limit recorded spend only.
- Reservations are estimates. A call that uses more input than reserved can take spend past a cap.
- A reservation bounds output only if the service honours the limit. An `openai` reply over the limit is charged and refused, but that first call can already pass a cap, and later calls can repeat it while spend is under the cap.
- A successful (`200`) reply with missing or invalid token usage is released uncharged, although the service may bill it.
- If an `openai` service leaves reasoning tokens out of `completion_tokens` and sends no `total_tokens`, they can be under-counted. A warning is logged.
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
