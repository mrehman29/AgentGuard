# Output Screening and Secret Redaction

AgentGuard screens untrusted outputs (`SandboxResult.stdout`, `SandboxResult.stderr`, and `agent_reply` model text replies) and redacts secret patterns across outputs, echoed `tool_args`, the SQLite audit ledger, and application logs.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `OUTPUT_SCREENING_MODE` | `regex` | `off`: skip regex and classifier output screening (`output_guard` is `None`). `regex`: run deterministic output signature rules with zero model cost. `full`: run regex rules followed by the metered OWASP classifier (`OUTPUT_SYSTEM_INSTRUCTION`). |
| `OUTPUT_REDACT_SECRETS` | `1` | `1`: redact recognised secret patterns in sandbox output, `agent_reply`, echoed `tool_args`, classifier verdict `reason`s (`guard`, `output_guard`), and audit `input_text`/`reason`. `0`: disable that redaction. Logs are always scrubbed, independently of this switch (see below). |
| `OUTPUT_BLOCK_ON_FLAG` | `0` | `0`: `FLAG` verdicts return redacted output with `output_guard.decision == "FLAG"`. `1`: `FLAG` withholds output just like `BLOCK`. |

## Secret Redaction Catalog (`core/redaction.py`)

Matches are replaced with `[REDACTED:<kind>]`, retaining zero characters of the matched secret. Token patterns end at the end of the whole token rather than at a word boundary, so a key ending in `-` is removed completely (a Google key has a fixed length and ends after its 39 characters), and placeholders are never matched again:

- **AgentGuard tokens:** `ag_<12hex>_...`, `ags_...` (`agentguard_token`)
- **Cloud & AI provider keys:** Google/Gemini (`google_api_key`), OpenAI (`openai_key`), Anthropic (`anthropic_key`), AWS Access Key ID (`aws_access_key`), GitHub PAT/OAuth (`github_token`), Slack (`slack_token`), Stripe (`stripe_key`), HuggingFace (`huggingface_token`)
- **Private keys:** PEM `BEGIN ... PRIVATE KEY` blocks (`pem_private_key`)
- **Tokens & headers:** JWTs (`jwt`), `Authorization: Bearer/Basic ...` headers (`auth_header`), URLs with embedded `user:pass@` credentials (`url_credentials`), and generic `api_key`/`secret`/`token`/`password` assignments (`credential`)

Redaction runs **before** sending output to the external classifier (`"full"` mode), **before** slicing `input_text` at `MAX_INPUT_CHARS` or `reason` at `MAX_REASON_CHARS` in `core/audit.py` (while `input_sha256` hashes the original text), and **before** returning results to callers. A classifier's verdict `reason` is redacted too, for the input `guard` and the `output_guard` alike, because the classifier reads untrusted text and can quote a secret; if that redaction fails, the reason is replaced with `Classifier reason withheld: secret redaction failed.` `SandboxResult.secrets_redacted` reports how many secrets were replaced in `stdout` and `stderr` (`0` when none were, or when `OUTPUT_REDACT_SECRETS=0`). At startup (`app/main.py` lifespan, `app/mcp_stdio.py`), `install_log_redaction()` attaches `SecretRedactingFilter` to handlers on the root and Uvicorn loggers (adding a filtered `StreamHandler` to the root logger when it has no handlers, as under default `uvicorn app.main:app`) to scrub formatted log messages and `exc_info` tracebacks. This log scrubbing is installed unconditionally: `OUTPUT_REDACT_SECRETS=0` does not turn it off.

## Metering and Fail-Closed Behaviour

- `"regex"` and `"off"` modes make zero model calls (`cost_gbp=0.0`). In `"regex"` mode, only non-`ALLOW` (`BLOCK`/`FLAG`/error) verdicts write an output-screen ledger entry so zero-cost passes do not add ledger noise.
- `"full"` mode reserves and settles model spend via `guard_core._classify(..., system_instruction=OUTPUT_SYSTEM_INSTRUCTION)` and records a separate ledger entry (`"output screen"` or `"reply screen"`).
- Any failure during redaction or screening (invalid config, budget exhaustion, classifier timeout/429/503/`ModelError`/invalid JSON, `SettlementFailed`, ledger write failure, or unexpected exception) fails closed: output is withheld (`stdout=""`, `stderr=""`, or `agent_reply` withheld with `step_finished`) and `output_guard` reports `BLOCK`.

## Limits of the Check

1. **Regex coverage & evasion:** Deterministic regex rules (`_OUTPUT_RULES`) and secret patterns (`_PATTERNS`) catch known signatures and formats. Novel phrasing, obfuscation, or split/multi-line encodings can bypass `"regex"` mode; use `OUTPUT_SCREENING_MODE=full` for semantic LLM classification.
2. **No de-obfuscation:** AgentGuard does not decode base64, hex, gzip, or encrypted payloads before redacting or screening.
3. **Buffered, not streaming:** Redaction and screening operate on buffered sandbox output (up to `MAX_OUTPUT_CHARS = 16,384` per stream; combined screening bound `2 * MAX_OUTPUT_CHARS + 1024 = 33,792` chars) and complete `agent_reply` strings, not token-by-token streams.
4. **Expansion clamping:** Replacing a short secret with a longer `[REDACTED:<kind>]` tag can push a stream past `MAX_OUTPUT_CHARS`; streams are clamped to `MAX_OUTPUT_CHARS` with `truncated=True`.
5. **Echoed `tool_args`:** When `OUTPUT_REDACT_SECRETS=1`, `tool_args` returned in `step_started` and `PipelineStepResult.tool_args` (including the `agent_prompt` screening step and proposed tool steps) are redacted recursively across string keys and values, while guard evaluation and `input_sha256` still use the original request.
6. **In-process logging scope:** `SecretRedactingFilter` scrubs Python `logging` records handled by the root and Uvicorn handlers configured at startup (including records from `core.*`/`app.*` child loggers that pass the child logger's effective level and propagate to the root handlers, and `exc_info` tracebacks); it does not cover handlers attached dynamically after `install_log_redaction()`, direct `sys.stdout`/`sys.stderr` writes, or external container daemons and log shippers.
7. **Classifier accuracy:** In `"full"` mode, semantic detection depends on the configured classifier model and shares the limitations documented in [Classifier evaluation](classifier_evaluation.md).
8. **Classifier explanations:** In opt-in `"full"` mode, the classifier's explanation (the verdict `reason` in `guard`/`output_guard`) can quote flagged content that the secret-pattern redactor does not recognise, such as personal data. Reason redaction covers recognised secrets only, and fails closed for them (a redaction failure replaces the reason). A `BLOCK` still withholds the payload itself: `stdout`, `stderr` or the `agent_reply` text.
9. **Audit input bound:** Before a stored audit input (`AUDIT_STORE_INPUT=1`) is redacted, its strings are cut to `REDACT_BOUND_CHARS = 2 * MAX_INPUT_CHARS` characters in total (`input_truncated=True`), so an oversized, rejected argument cannot drive unbounded redaction work. String values (and keys) are redacted before they are serialized to JSON. The string the bound falls in keeps only what precedes its last whitespace before the bound, and none of a private key that the redactor would not recognise whole (by its own grammar: an END line of another kind, such as `END PUBLIC KEY`, does not end a private key): the unfinished token at the cut is dropped, never kept as a fragment (a string with no whitespace before the bound is dropped whole). No secret value the patterns recognise but a private key holds whitespace, so each one kept is whole and is redacted as it would be uncut. `input_sha256` always hashes the full original input.
10. **Second destinations and late refusals (configurable deployments):** With `AUDIT_STORE_INPUT=1` (off by default, set by the operator), the ledger also keeps a redacted copy of the screened output (sandbox output and `agent_reply` text): text the secret patterns do not recognise is kept in SQLite even when output screening returns `BLOCK` and withholds it from the caller. The record is readable only within the operator's and that client's scope. Separately, the spend tracker settles an output check after the output was produced, so a refusal at that stage (a failed settlement or an exhausted budget) withholds output that already exists: it is not evidence that the operation it came from did not run.
