# RemMap

**Unified AI, MCP, Agentic, ML Model & Snowflake Security CLI.**

Zero runtime dependencies (Python 3.10+ stdlib only). Native **SARIF 2.1.0**, **OCSF 1.3.0 Security Finding** (`class_uid: 2001`), and **OWASP Agentic Top 10 (`ASI01`–`ASI10`) / OWASP MCP Top 10 (`MCP01`–`MCP10`)** tagging across every subcommand.

## Quick Start

```bash
# Install from PyPI (or run ephemerally with uvx)
pip install remmap
# or
uvx remmap scan .

# Run via Docker (multi-arch linux/amd64, linux/arm64)
docker run --rm -v "$PWD:/workspace" ghcr.io/remmapai/remmap scan /workspace
```

## Unified Subcommands

| Command | Scope | Rules |
| :--- | :--- | :--- |
| `remmap scan <path>` | Auto-detect and run all applicable scanners in one pass | All 94 rules |
| `remmap snowflake <path>` | Snowflake SQL/DDL, Terraform, Cortex, Managed MCP, RSS & `ACCOUNT_USAGE` posture | `SNW001`–`SNW028` (28) |
| `remmap mcp <path>` | MCP configs, OAuth/PKCE, Origin/CORS, SSRF, tool poisoning & rug-pull checks | `MCP001`–`MCP012` (12) |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules` prompt-injection & exfil | `SKL001`–`SKL010` (10) |
| `remmap model <path>` | Magic-byte checks, pickle opcodes, SafeTensors, GGUF, ONNX, Keras & HF configs | `MDL001`–`MDL010` (10) |
| `remmap trace <path>` | Agent execution traces & OTLP spans (injection, PII, secrets, loops, SSRF) | `TRC001`–`TRC008` (8) |
| `remmap api <path>` | OpenAPI / Swagger auth, query-key leaks, webhooks & SSRF parameters | `API001`–`API008` (8) |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS & network configs | `INF001`–`INF010` (10) |
| `remmap site <url>` | Public domain/URL security headers & agent discovery with strict SSRF blocking | `SIT001`–`SIT008` (8) |
| `remmap rules` | List all built-in rules with OWASP Agentic, OWASP MCP & CWE mappings | — |

## Output Formats & CI Gating

Every scanner supports `--format text|json|jsonl|sarif|ocsf` and `--fail-on critical|high|medium|low|none`:

```bash
# SARIF 2.1.0 for GitHub Code Scanning
remmap scan . --format sarif --fail-on high --output remmap.sarif

# OCSF 1.3.0 Security Finding JSONL for Snowflake Security Data Lake / SIEM
remmap snowflake ./snowflake-infra --format ocsf --output findings.ocsf.jsonl
```

## GitHub Action

Drop one workflow step into any repository:

```yaml
- name: RemMap Security Scan
  uses: remmapai/remmap@v1
  with:
    target: "."
    subcommand: "scan"
    format: "sarif"
    fail-on: "high"
    upload-sarif: "true"
```

## Snowflake Security Data Lake Pack

Ready-to-run Snowflake SQL templates in [`integrations/snowflake/`](integrations/snowflake/README.md):
- `01_schema.sql` — `REMMAP_OCSF_FINDINGS` table (projected columns + `VARIANT`, clustered)
- `02_ingest_snowpipe.sql` — `FILE FORMAT`, `STAGE`, `COPY INTO`, and Snowpipe auto-ingest
- `03_posture_views.sql` — Severity, OWASP Agentic Top 10, and OWASP MCP Top 10 rollup views
- `04_trust_center_queries.sql` — Trust Center-compatible SQL detection queries

## Pre-commit

```yaml
repos:
  - repo: https://github.com/remmapai/remmap
    rev: v0.1.0
    hooks:
      - id: remmap-scan
```

## License

MIT — [remmap.com](https://remmap.com)
