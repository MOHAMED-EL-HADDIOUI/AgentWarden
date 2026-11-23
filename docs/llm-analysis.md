# LLM analysis layer

Optional, flag-gated, advisory. Default is **off** (`llm.enabled: false`).

## Contract (FR-19..FR-23)

1. Runs only when `llm.enabled` is true or `warden scan --llm` is passed.
2. Sends only redacted, truncated config text (never raw evidence quotes/secrets).
3. Requires strict JSON: `[{rule_id, severity, evidence_quote, rationale, confidence}]`.
   Code fences are tolerated; anything unparseable is dropped with a warning.
4. Every finding must cite a quote that exists in the input, use a known `AW-*`
   rule ID, and is marked `source: llm`.
5. Severity is capped by `llm.max_severity` (default `MEDIUM`) — LLM output alone
   cannot produce a HIGH/CRITICAL gate failure.
6. LLM findings are merged on top of static findings; dedup is by fingerprint.
   The layer never removes static findings and never crashes the scan.

## Governance (B5)

`TokenBudget` enforces:

- `max_calls` (default 20) and `max_total_tokens` (default 50k)
- circuit breaker after `failure_threshold` (default 3) consecutive failures
- any limit hit ⇒ degrade to static-only, reason recorded in the report

Per-scan stderr line: `llm: calls=… tokens=… findings=… dropped=… degraded=…`.

## Prompt versions

Templates live in `prompts/<template>/<version>.md`. The SHA-256 of the exact
template used is recorded as `prompt_hash` in the analysis report. Override the
lookup root with `WARDEN_PROMPT_DIR`.

## Configuration

```yaml
llm:
  enabled: false
  base_url: ${OLLAMA_BASE_URL:-http://localhost:11434}
  model: qwen3
  api_key_env: OPENAI_API_KEY   # hosted mode; never inline the key
  timeout_seconds: 30
  max_tokens: 1024
  max_concurrency: 2
  max_calls: 20
  max_total_tokens: 50000
  failure_threshold: 3
  max_input_chars: 8000
  max_severity: MEDIUM
  prompt_version: v1
```

## Measuring it

`warden llm-eval --cases evals/tool-poisoning.jsonl` runs a small labeled corpus
through the configured provider and reports precision/recall (exit 1 below
`--threshold`, default 0.8 recall). This is a regression signal, not proof of
broad detection efficacy.
