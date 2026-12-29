# Bring Your Own Model (BYOM)

RemMap ships an opt-in Bring-Your-Own-Model module that pairs deterministic security scanning with any OpenAI-compatible chat endpoint — including local runtimes such as Ollama, LM Studio, llama.cpp, and vLLM, or a remote endpoint configured with your own API key.

The module is **off by default**. Nothing leaves your machine unless you explicitly pass `--llm` (or call `remmap.embed.assist_findings` / the `assist_findings` MCP tool). Deterministic RemMap findings remain the source of truth; model output is strictly advisory unless you opt in to suppression or patch application.

## Quick start

```bash
# Advisory triage using a local Ollama model
remmap scan . --llm triage --llm-provider ollama --llm-model qwen3-coder:30b

# Plain-language explanations and suggested unified diffs (output only)
remmap scan . --llm explain --llm-provider lmstudio --llm-model qwen3-coder:30b

# Deeper read-only investigation with bounded allow-listed repo tools
remmap scan . --llm expand --llm-provider ollama --llm-model qwen3-coder:30b

# Combine modes and emit SARIF 2.1.0 with advisory annotations
remmap scan . --llm triage,explain --llm-provider ollama --llm-model qwen3-coder:30b --format sarif -o remmap.sarif
```

The core `remmap` package uses Python's standard library HTTP stack with zero extra runtime dependencies. If your packaging workflow expects an extra, `pip install 'remmap[llm]'` is also supported.

## Provider presets and configuration

Configure the endpoint with CLI flags or the `[llm]` table in `.remmap.toml`:

| Preset (`--llm-provider`) | Default `base_url` | Default `api_key_env` |
|---|---|---|
| `ollama` | `http://127.0.0.1:11434/v1` | *(none)* |
| `lmstudio` | `http://127.0.0.1:1234/v1` | *(none)* |
| `llamacpp` | `http://127.0.0.1:8080/v1` | *(none)* |
| `vllm` | `http://127.0.0.1:8000/v1` | `VLLM_API_KEY` |
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `custom` | *(set `base_url`)* | *(optional)* |

Example `.remmap.toml`:

```toml
[llm]
provider = "ollama"
model = "qwen3-coder:30b"
# For remote endpoints, specify an environment variable NAME — never a literal key:
# provider = "openai"
# api_key_env = "OPENAI_API_KEY"
max_findings = 50
max_snippet_lines = 40
max_tokens = 1536
timeout = 60
expand_max_rounds = 3
expand_max_files = 8
expand_max_chars = 24000
```

### Privacy and credential rules
- **No literal keys:** API keys are read only from the environment variable named by `api_key_env` / `--llm-api-key-env`. RemMap rejects literal keys in `.remmap.toml` and scrubs any secret from error output.
- **Remote endpoint notice:** When `base_url` does not resolve to localhost or a private/Tailscale network address, RemMap prints a clear notice on `stderr` that bounded code snippets will leave the machine.

## Modes

### 1. Triage (`--llm triage`)
For each finding (up to `max_findings`), RemMap sends the rule metadata, finding details, and a bounded line-numbered code snippet. The model returns strict JSON:

```json
{
  "verdict": "likely_true",
  "confidence": 0.91,
  "reason": "Line 18 interpolates github.event.pull_request.title directly into a shell run block.",
  "cited_lines": [18]
}
```

- Verdicts are `likely_true`, `likely_noise`, or `unsure`.
- Invalid JSON triggers up to 2 corrective retries, then falls back cleanly to `unsure` (`fallback: true`).
- **Advisory by default:** deterministic findings are never dropped or downgraded. Passing `--llm-suppress-noise` moves `likely_noise` findings into `suppressed_by_model` (preserved in JSON, terminal output, and SARIF `suppressions`), and RemMap never suppresses a finding whose snippet triggered prompt-injection signals.

### 2. Explain and fix (`--llm explain`)
Generates a plain-language explanation and a minimal unified diff patch per finding. Default behavior is output-only. Passing `--llm-apply-fixes` applies clean unified diffs strictly inside the repository root (rejecting path traversal, symlink escapes, context mismatches, or snippets with prompt-injection signals).

### 3. Expand (`--llm expand`)
Opt-in deeper investigation around top findings using a fixed, read-only, allow-listed set of four internal tools:

1. `read_file_range(path, start_line, end_line)`
2. `search_repo(query, glob_pattern?, max_matches?)`
3. `find_references(symbol, max_matches?)`
4. `run_rule(rule_or_scanner, path)`

There are no shell, network, or write tools. Every path is resolved through `Path.resolve()` and confined inside the scanned repository root (rejecting `..` and escaping symlinks). Rounds, files, and total characters are capped. Any tool request outside the allow-list is rejected and recorded in `llm_summary.disallowed_tool_requests`.

Expand outputs **Model Suggestions** (`model_suggestions` in JSON/SARIF), clearly separated from deterministic `findings`. RemMap re-checks every cited `file:line` against the repository and drops unverified citations.

## Prompt-injection defenses
Scanned repositories are treated as untrusted data:
- Every snippet and tool result is wrapped in a per-request random delimiter (`<<<REMMAP_UNTRUSTED_..._<hex>>>>`).
- Invisible, bidi, and zero-width Unicode characters are detected and stripped before reaching the model.
- RemMap's own runtime hardening detectors plus triage-override patterns flag suspected prompt-injection text in both the prompt and finding metadata (`injection_signals`).
- Findings whose snippets contain prompt-injection signals cannot be suppressed by `--llm-suppress-noise` or auto-patched by `--llm-apply-fixes`.

## Programmatic surfaces

- **Embed API (`remmap.embed`):** `assist_findings(result, repo_root, modes="triage", provider="ollama", model="qwen3-coder:30b")` annotates an existing `ScanResult` in place (`EMBED_API_VERSION = "1.0"`).
- **MCP server (`remmap mcp`):** exposes the opt-in `assist_findings` tool accepting `path`, `mode`, `provider`, `base_url`, `model`, `api_key_env`, and `max_findings`.
- **JSON & SARIF 2.1.0:**
  - Finding-level advisory data appears under `finding.metadata.llm_triage` / `llm_explain` (JSON) and `result.properties.llm_triage` / `llm_explain` (SARIF).
  - Run-level summaries and expand suggestions appear under `llm_summary` and `model_suggestions` (JSON) and `run.properties.llm_summary` / `model_suggestions` (SARIF).
  - Opt-in suppressions appear under `suppressed_by_model` (JSON) and SARIF `result.suppressions`.

## Evaluation and recommended models

Evaluated on 50 hand-labeled findings (32 true findings, 18 noise) across 5 public open-source AI/MCP repositories using local OpenAI-compatible inference:

| Model | Overall agreement | Decisive agreement | True as true | Noise as noise | True called noise | JSON fallbacks | Time (50 findings) |
|---|---|---|---|---|---|---|---|
| `qwen3-coder:30b` | 41/50 (82.0%) | 41/50 (82.0%) | 25/32 | 16/18 | 7 | 0 | 54.4 s |
| `qwen3.8:27b` *(reasoning)* | 36/50 (72.0%) | 36/37 (97.3%) | 24/32 | 12/18 | 1 | 13 *(at 512 tok)* | 661.3 s |

**Guidance:**
- **Fast local triage & patches:** `qwen3-coder:30b` (or comparable 30B+ code models) delivers reliable JSON formatting and fast turnaround (~1 s/finding). Keep triage advisory by default because code models can occasionally downplay container or policy findings.
- **High-precision reasoning models:** `qwen3.8:27b` achieved 97.3% agreement when it completed its JSON output (only 1 true finding misclassified), but reasoning models spend tokens inside `<think>` blocks — set `max_tokens = 2048` or higher in `.remmap.toml` to avoid truncation fallbacks.
- **Small 4B–8B models:** not recommended for security triage or patch generation; they produce higher JSON fallback rates and weaker code-context reasoning.
