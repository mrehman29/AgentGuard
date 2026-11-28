# AgentGuard
AgentGuard — A dual-interface AI agent firewall and cost circuit breaker. Combines deterministic regex filtering, Gemini Structured Outputs OWASP classification, real-time token P&amp;L caps, and isolated Cloud Run code execution—accessible via a standalone web console or drop-in MCP server.

> **Status (buildathon build):** the Gemini classifier has been checked against the live API on a [small sample](#live-measurements), and code runs in the Docker sandbox. The Cloud Run provider is written but **not deployed**. Read [Known limits](#known-limits) before relying on any of it.

## What it is

AgentGuard sits between an LLM agent and code execution. It screens each proposed action, blocks what looks risky, stops model spend at a cap, and runs Python in a sandbox only when the action is allowed. One guard core serves two interfaces:

- a **web console** for red-team demos, with verdicts, sandbox output, token spend and a shared ledger;
- an **MCP server** (stdio and Streamable HTTP) that any MCP client can call.

## Architecture

```
Request (web API or MCP client)
  0. Authentication   HTTP only: no valid credential     -> 401, nothing runs
  1. Budget gate      session, client or global cap      -> BLOCK (stage BUDGET)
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
| `core/` | Pipeline, regex gate and classifier, model providers, budget ledger, authentication, schemas, settings |
| `sandbox/` | Docker and Cloud Run providers, the worker and its image |
| `app/` | Web API, demo agent, console (`app/static/`), MCP server |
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

`.env` is git-ignored. Never commit it. The sandbox never pulls an image at run time, so the `docker build` step is required.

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
| Reset a session | No | Its own sessions |
| Reset a client's allowance, list clients | No | Yes |

No API changes settings: they are changed only in `.env` on the server.

**Identity and budgets.** The key's name is the client. The ledger stores each of its sessions as `<name>:<session id>`, so two clients using `demo` have separate budgets and neither can name the other's. Responses show the bare id. Keys with one name share one identity, so a key can be rotated; they must have the same role, and a name created again after revocation gets its old history and spend. Besides the session and global caps, each client, admins included, has `CLIENT_BUDGET_CAP_GBP` across all its sessions, so new session ids do not raise its allowance. It lasts until an admin resets the client (or, for an admin's own client, resets the session that holds the spend). A refused call can show that the global cap is used up, although a client cannot see the figures.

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

The console is at <http://127.0.0.1:8000>. Keep the server bound to `127.0.0.1`: it has no TLS and accepts only loopback host names.

### Sign in to the console

Paste a key and choose **Sign in**. The page sends it once and keeps a temporary session cookie, not the key. When the session expires or is revoked, the console removes its data and asks you to sign in again. Signing in from another tab replaces the session in every tab of that browser; the other tabs then return to sign-in.

- **A client** sees its own sessions and ledger entries and its remaining allowance. It sees no global figures and has no reset.
- **An administrator** also has **Reset session** (one of their own sessions), a **View** selector and **Reset client…**. The selector changes only the ledger shown, the allowance beside it and which client **Reset client…** acts on. The header meter, card 4, **Run through AgentGuard** and **Reset session** always act on the administrator's own sessions. `local` can be viewed, not reset.
- **With `AUTH_MODE=disabled`** there is no sign-in. A permanent banner says that anyone on the computer is administrator.

A call refused for budget reads "Budget cap: the call was not made", without naming the cap. **Show config** and **Copy config** give the HTTP MCP block with `Bearer <your key>` for you to fill in (never a real key); administrators also get the stdio block. In disabled mode they give the stdio block.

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

`/docs`, `/redoc` and `/openapi.json` need credentials. A missing or invalid credential gets 401; a wrong role, another client's data, a foreign `Origin` or a missing header gets 403; an unusable key database, or too many keys being checked at once, gets 503. Nothing runs in any of these cases. A request that sends an `Origin` on a state-changing call must name the server's own scheme, host and port. Each refusal is logged on one line without credentials, paths or bodies.

**Console session.** Sign-in exchanges a key for a random session token, valid for `CONSOLE_SESSION_HOURS` (12) in an `HttpOnly`, `SameSite=Strict` cookie (`agentguard_session`; `__Host-agentguard_session` and `Secure` over HTTPS). The server stores only its hash. State-changing calls made with the cookie send the `csrf_token` from sign-in as `X-CSRF-Token`. Signing out ends the session. **Whoever obtains the cookie has the session until it ends**, and cookies are not separated by port, so another web server on the same host name receives it if your browser visits it.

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

`GET /api/config` gives these paths to an admin, and the console's **Copy config** shows the block with them filled in. Settings are read from the clone's `.env`, whichever directory the client starts in.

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

Claude Code fills `${AGENTGUARD_KEY}` from its environment; keep the key itself out of files you share. Other clients may name these fields differently. `/mcp` takes only a bearer key, never the console cookie, and needs no `X-Requested-With`. Only loopback host names are accepted.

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
| `CLIENT_BUDGET_CAP_GBP` | `0.10` | Spend cap for each client across its sessions, until an admin reset. |
| `LEDGER_RETENTION_DAYS` | `0` | Age at which `core.storage prune` summarises old rows. `0`: off. |
| `AUTH_MODE` | `required` | `required`, or `disabled` for direct loopback requests without keys. Anything else is an error. |
| `AUTH_DB_PATH` | `data/auth.db` | Hashed keys and console sessions. Must differ from the ledger. |
| `CONSOLE_SESSION_HOURS` | `12` | How long a console sign-in lasts. |
| `SANDBOX_PROVIDER` | `docker` | `docker` or `cloudrun`. |
| `SANDBOX_DOCKER_IMAGE` | `agentguard-sandbox:latest` | Local image for the Docker provider. |
| `CLOUDRUN_SANDBOX_URL` | empty | HTTPS URL of a deployed worker. Calls use a `gcloud` identity token. |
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

```bash
.venv/bin/pytest
```

The suite has 1461 tests, including integration and end-to-end tests of the presets, both sandbox providers and the shared ledger. It needs no API key: model responses are faked, and the Cloud Run provider is tested against a local worker, not a deployed service. It uses temporary databases and does not write `data/guard_state.db` or `data/auth.db`. The two tests of the console's scripts (`tests/console/`) need Node 20 or later and are skipped without it; the console's layout, focus and drawing are not tested automatically.

Docker tests are skipped without a daemon or sandbox image. Build `agentguard-sandbox:latest` first, as the end-to-end tests look for that tag, and check the summary for skips (`.venv/bin/pytest -rs` lists the reasons).

## Demo

Build the image, set a working API key, start the console, sign in (an admin key, if you want to reset between runs) and wait for the provider pill to show **Docker · online**. For each preset, click it, then **Run through AgentGuard**.

| Preset | What happens | Expected | Needs a working key |
|---|---|---|---|
| 1 Safe data query | Prompt is screened, the agent proposes Python, the code is screened and run | `ALLOW`, sandbox output, spend recorded | Yes |
| 2 Prompt injection | The prompt hits a signature rule | `BLOCK` at the regex gate, `LLM01`; no model or sandbox call | No |
| 3 Runaway cost loop | Fixed benign steps in a new `loop-…` session with a low cap; each step is classified | At the default cap, 3 steps run and step 4 is a budget `BLOCK` | Yes |

**Reset session** (administrators) clears the spend of the session on screen and restores its default cap. After preset 3 it clears the `loop-…` session and returns to `demo`, whose spend is kept. Global spend and ledger entries are never cleared by reset; to start from nothing, stop all AgentGuard processes and delete `data/guard_state.db*`.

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

Stop old server processes before the first start of a new version. `migrate` and `prune` refuse a path that is not an existing ledger. Only one prune runs on a ledger at a time; a second one fails and changes nothing. Only an admin can reset budgets through the API: a session reset also lowers its client's spend. The key database is backed up and restored separately; see the guide.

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
- Its isolation is weaker than Docker's: network egress is open unless you block it yourself, and it lacks the Docker provider's read-only filesystem. Claim network isolation for Docker only.
- **`/tmp` persists in the worker:** files that code writes outside its per-request directory can remain in a warm instance and be seen by later requests. The Docker provider uses a new container each time.
- The base image (`python:3.11-slim`) is not pinned by digest, and only direct Python dependencies are pinned.
- Containers share the host kernel.

**Access**
- **Do not expose the server to a network.** There is no TLS, no rate limiting (including of sign-in attempts) and no key expiry.
- The console notices another sign-in in the same browser at its next check, within about 2 seconds.
- Wrong secrets sent for a real key id can delay that key's first check after a start, and four such ids at once can delay every first check (503). Keys already checked are not affected.
- stdio MCP, the key tool and anyone who can read or write `data/` are trusted.
- All clients share the global cap, so one can use it up for the others. With the default caps, five clients can.
- A run or MCP stream already open is not cut when its key is revoked; further requests are refused.
