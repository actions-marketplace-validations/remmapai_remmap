# Dependency & Package Supply-Chain Security Module (`deps`)

The `deps` flagship module (`DEP001`–`DEP016`) audits package manifests, lockfiles, and package-manager registry configurations across **npm/Node**, **Python**, **Rust**, and **Go** with zero external dependencies.

All static supply-chain checks run offline by default. Opt-in `--live` mode performs passive, read-only HTTPS batch lookups against the public [OSV.dev](https://osv.dev) advisory API (`https://api.osv.dev/v1/querybatch`) with strict SSRF protection blocking private, loopback, link-local, metadata, and CGNAT addresses.

## Supported Files

- **npm / Node.js**: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `.npmrc`
- **Python**: `requirements.txt`, `requirements-*.txt`, `*-requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, `setup.py`, `pip.conf`, `pip.ini`, `uv.toml`
- **Rust**: `Cargo.toml`, `Cargo.lock`
- **Go**: `go.mod`, `go.sum`

## CLI Usage

```bash
# Run offline dependency & supply-chain audit
remmap deps .

# Enable opt-in passive OSV.dev CVE/GHSA lookup
remmap deps . --live

# Emit SARIF 2.1.0 or OCSF 1.3.0 Security Findings for CI / SIEM ingestion
remmap deps . -f sarif -o remmap-deps.sarif --fail-on high
remmap deps . -f ocsf -o remmap-deps-ocsf.jsonl

# Select or exclude the module during unified scans
remmap scan . --modules deps
remmap scan . --profile enterprise
remmap scan . --disable-modules deps
```

## MCP Tool (`audit_deps`)

When running `remmap mcp`, coding agents can invoke `audit_deps`:

```json
{
  "name": "audit_deps",
  "arguments": {
    "path": ".",
    "live": false,
    "min_severity": "medium"
  }
}
```

## Rule Catalog (`DEP001`–`DEP016`)

| Rule | Severity | Check |
| :--- | :--- | :--- |
| `DEP001` | CRITICAL | Dangerous package lifecycle install scripts (`package.json` hooks or `setup.py` shell/network/encoded execution) |
| `DEP002` | HIGH | Dependency confusion / unscoped private registry fallback (`--extra-index-url`, unscoped `.npmrc` registry with auth, non-explicit `uv` index) |
| `DEP003` | MEDIUM | Unpinned or floating dependency versions (`*`, `latest`, unbounded `>=`, bare unpinned entries) |
| `DEP004` | HIGH | Insecure plaintext `http://` dependency or registry URL |
| `DEP005` | HIGH | Unpinned mutable VCS / Git dependency lacking a 40-character commit SHA |
| `DEP006` | MEDIUM | Missing cryptographic integrity hash in lockfile or mixed hash mode in requirements |
| `DEP007` | MEDIUM | Weak cryptographic integrity digest (`sha1` / `md5`) in lockfile |
| `DEP008` | MEDIUM | Missing lockfile alongside a manifest declaring runtime dependencies |
| `DEP009` | HIGH | Suspected typosquatting or slopsquatting package name (edit-distance 1 from popular PyPI/npm/AI/MCP packages) |
| `DEP010` | HIGH | TLS certificate verification disabled (`strict-ssl=false` or `--trusted-host`) |
| `DEP011` | HIGH | Unverified remote archive URL outside official registries or `file:..` path traversal |
| `DEP012` | LOW | Legacy `package-lock.json` (`lockfileVersion < 2`) or manifest-lockfile drift |
| `DEP013` | HIGH | AI / MCP / ML or core HTTP/crypto dependency pinned below known-safe security floor |
| `DEP014` | CRITICAL | Hardcoded registry tokens or `user:pass@` URL credentials (always output as `[REDACTED]`) |
| `DEP015` | CRITICAL | Known Critical/High CVE or GHSA advisory via opt-in `--live` OSV.dev lookup |
| `DEP016` | MEDIUM | Known Medium/Low CVE or GHSA advisory via opt-in `--live` OSV.dev lookup |

## Safety Guarantees

- **Offline by default**: No outbound network requests unless `--live` (CLI) or `"live": true` (MCP) is explicitly passed.
- **Read-only & SSRF-protected**: `--live` only sends read-only HTTPS requests to public endpoints; loopback, RFC 1918, link-local metadata (`169.254.169.254`), and CGNAT (`100.64.0.0/10`) targets and redirects are rejected.
- **Mandatory secret redaction**: Credentials detected by `DEP014` are replaced with `[REDACTED]` before findings are created or serialized to text, JSON, SARIF, or OCSF.
