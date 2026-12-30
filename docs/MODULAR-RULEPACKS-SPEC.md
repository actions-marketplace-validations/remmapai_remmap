# Modular Rulepacks, Plugin SDK, and Dynamic Rule Sync Specification

Version: `1.0` (introduced in `remmap 0.23.0`)

RemMap supports three composable extension layers with zero additional runtime dependencies:

1. **Modular Custom Rulepacks** (`remmap-pack.yaml` + declarative YAML rules + fixture tests)
2. **Dynamic Rule Feeds** (`remmap rules sync` / `remmap rules pull` with digest verification and offline cache fallback)
3. **Python Scanner Plugins** (explicit opt-in via `importlib.metadata.entry_points(group="remmap.scanners")`)

---

## 1. Custom Rulepack Manifest (`remmap-pack.yaml`)

A rulepack is a self-contained directory containing a `remmap-pack.yaml` manifest, one or more declarative YAML rule files, and optional fixture tests.

```yaml
name: acme-agent-policy
version: 1.0.0
description: Organization-specific MCP and agent configuration guardrails
min_remmap_version: 0.23.0
license: MIT
tags:
  - mcp
  - internal-policy
rules:
  - rules/*.yaml
tests:
  - tests/*
```

### Schema Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | Yes | Pack identifier matching `^[a-z0-9][a-z0-9._-]{0,63}$`. |
| `version` | string | Yes | Semantic version string (e.g. `1.0.0`). |
| `description` | string | No | Short human-readable summary of the pack. |
| `min_remmap_version` | string | No | Minimum compatible `remmap` version (e.g. `0.23.0`). |
| `rules` | list[string] | No | Relative glob patterns for YAML rule files (default: `["rules/*.yaml", "rules/*.yml"]`). |
| `tests` | list[string] | No | Relative glob patterns for fixture tests (default: `["tests/*"]`). |
| `tags` | list[string] | No | Categorization labels for discovery and filtering. |
| `license` | string | No | SPDX license identifier (e.g. `MIT`, `Apache-2.0`). |

### Validation Guarantees

- All rule files referenced by `rules` must resolve inside the pack root directory (no `..` traversal, no absolute paths, no symlinks escaping the pack root).
- All rules are strictly declarative YAML validated through RemMap's ReDoS-safe rule validator (`remmap.yaml_rules`).
- Duplicate rule IDs across files within a pack are rejected.

---

## 2. Dynamic Rule Feed Manifest (`manifest.json`)

Remote rule feeds publish a JSON manifest (default: `https://remmap.com/rules/manifest.json`). The schema is designed to be **crypto-agile** so post-quantum digital signatures (such as NIST ML-DSA and SLH-DSA) and additional hash algorithms can be rolled out without a breaking schema change.

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-30T00:00:00Z",
  "packs": [
    {
      "name": "mcp-zero-day",
      "version": "2026.12.30",
      "url": "https://remmap.com/rules/packs/mcp-zero-day-2026.12.30.tar.gz",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "digests": {
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha512": "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "sha3_512": "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
      },
      "rule_count": 12,
      "description": "Rapid-response declarative rules for newly disclosed MCP advisories",
      "signatures": [
        {
          "alg": "ml-dsa-65",
          "key_id": "remmap-rules-pqc-2026",
          "sig": "<base64-signature>"
        }
      ]
    }
  ]
}
```

### Manifest Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer | Yes | Currently `1`. |
| `updated_at` | string | Yes | ISO-8601 UTC timestamp of feed generation. |
| `packs` | list[object] | Yes | Published rulepack entries. |
| `packs[].name` | string | Yes | Pack name (`^[a-z0-9][a-z0-9._-]{0,63}$`). |
| `packs[].version` | string | Yes | Pack version string. |
| `packs[].url` | string | Yes | HTTPS URL to a `.yaml`, `.yml`, `.tar.gz`, `.tgz`, or `.zip` pack artifact. |
| `packs[].sha256` | string | Yes | Required baseline SHA-256 hex digest (64 lowercase hex characters) of the downloaded artifact. |
| `packs[].digests` | object | No | Optional extensible algorithm-to-hex digest map (e.g. `sha256`, `sha512`, `sha3_512`). Any supported algorithm present is verified alongside `sha256`; unknown future algorithms are preserved without failing. |
| `packs[].rule_count` | integer | No | Declared number of rules in the pack. |
| `packs[].description` | string | No | Short description of the pack. |
| `packs[].signatures` | list[object] | No | Optional crypto-agile detached signature objects (`{ "alg", "key_id", "sig" }`) reserved for NIST PQC (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128f`, etc.) and classical/hybrid verification. |

---

## 3. Security and Trust Model

Dynamic rule synchronization is designed for safe use in developer workstations and CI/CD pipelines:

1. **HTTPS-only remote fetches:** Plain HTTP, `file://`, and URLs containing embedded credentials are rejected.
2. **SSRF and internal-network protection:** Remote hostnames are resolved before connection and blocked if they target loopback, private RFC 1918/ULA, link-local, multicast, reserved, CGNAT (`100.64.0.0/10`), or cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
3. **Mandatory cryptographic integrity before activation:** Every downloaded artifact is verified against its expected `sha256` digest (plus any supported algorithms in `digests`, such as `sha512` and `sha3_512`) **before** extraction or cache activation. Digest mismatches abort immediately without modifying existing cached packs.
4. **Strictly declarative YAML rules only:** Fetched packs can never execute remote code. Archive extraction rejects path traversal (`..`), absolute paths, symlinks/hardlinks/device entries, and executable or script files (`.py`, `.sh`, `.js`, `.exe`, etc.). Every rule file is validated by `remmap.yaml_rules` before atomic activation.
5. **Atomic cache activation:** Verified packs are staged in a temporary directory inside the cache root (`~/.cache/remmap/rules` or `$REMMAP_RULES_CACHE`), validated, swapped into `<cache>/<pack>/<version>/`, and indexed via an atomic `index.json` replacement.
6. **Offline and CI resilience:** Passing `--offline` or `--no-network` guarantees zero outbound network calls and serves previously verified cached packs. When the network is unreachable during `remmap rules sync`, RemMap falls back to verified cached packs with a clear notice instead of breaking CI.
7. **Crypto-agile PQC readiness:** The manifest `digests` map and `signatures` array preserve algorithm identifiers and key IDs so NIST ML-DSA / SLH-DSA signature verification can be enforced in future releases without changing the manifest format.

---

## 4. `.remmap.toml` Composition Schema

Teams can compose rulepacks, rule enable/disable lists, severity overrides, per-rule path suppressions, and opt-in plugins in `.remmap.toml`:

```toml
[rules]
packs = [
  "./security/acme-pack",
  "mcp-zero-day",
]
enable = ["CUSTOM-001"]
disable = ["INFO001", "MCP017"]
plugins = ["acme-custom-scanner"]

[rules.severity_overrides]
MCP002 = "critical"
CUSTOM-001 = "high"

[rules.suppress_paths]
CUSTOM-001 = ["tests/**", "examples/**"]
MCP002 = ["docs/samples/*.json"]
```

### Precedence

- `packs`: Local paths resolve relative to the `.remmap.toml` directory; bare names resolve from the local synced rulepack cache. CLI `--rulepack` flags are additive.
- `disable`: Merged with `[scan].ignore_rules` and `--ignore-rule`. Any rule ID listed in `enable` takes precedence over `disable`.
- `severity_overrides`: Rewrites matching finding severities (`critical`, `high`, `medium`, `low`, `info`) prior to `--fail-on` evaluation and records `metadata.original_severity`.
- `suppress_paths`: Suppresses findings for a specific rule ID only when the finding target matches one of its glob patterns.
- `plugins`: Explicitly opts in to named Python `remmap.scanners` entry-point plugins.

---

## 5. Python Scanner Plugin SDK

For checks that require custom AST analysis or domain-specific parsers beyond declarative YAML, packages may register entry points under the `remmap.scanners` group:

```toml
# In the plugin package's pyproject.toml
[project.entry-points."remmap.scanners"]
acme-scanner = "acme_remmap_plugin:AcmeScannerPlugin"
```

### Plugin Protocol (`remmap.plugins.ScannerPlugin`)

```python
from pathlib import Path
from remmap.models import Finding
from remmap.plugins import BaseScannerPlugin

class AcmeScannerPlugin(BaseScannerPlugin):
    name = "acme-scanner"
    version = "0.1.0"
    description = "Custom internal config analyzer"

    def scan(
        self,
        target: Path,
        *,
        text: str | None = None,
        filename: str | None = None,
    ) -> list[Finding]:
        ...
```

### Safety and Isolation

- **Explicit opt-in only:** Installed plugins never run silently. They execute only when named in `.remmap.toml` `[rules].plugins` or explicitly enabled via `--enable-plugins`.
- **Error isolation:** Plugin load or execution errors are caught, reported cleanly, and never crash the core RemMap scan pipeline.
- **Discovery:** Run `remmap plugins list` or `remmap rules list-packs --plugins` to inspect installed entry points.

---

## 6. Rulepack Test Harness (`remmap rules test`)

`remmap rules test <pack_or_dir>` verifies custom rules against positive and negative fixtures in two supported formats:

### Inline Fixture Annotations

Place comment markers on the line directly preceding the target line (or inline at the end of the target line):

- `# ruleid: MY-001` (or `// ruleid: MY-001`): asserts `MY-001` fires on that line.
- `# ok: MY-001` (or `// ok: MY-001`): asserts `MY-001` does **not** fire on that line.

### Declarative Test-Case YAML

Place YAML files containing a top-level `test_cases` list under `tests/`:

```yaml
test_cases:
  - name: flags insecure plain-http webhook
    filename: config.yaml
    content: |
      webhook_url: http://internal.example.com/hook
    expect_rules:
      - CUSTOM-001
    expect_absent:
      - CUSTOM-002
```

Exit codes: `0` when all tests pass, `1` when any assertion fails, `2` when the pack or test path is invalid.
