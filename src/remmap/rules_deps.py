"""Dependency & Package Supply-Chain Security (SCA) Rules (DEP001 - DEP016)."""

from __future__ import annotations

from remmap.models import RuleMetadata, Severity

_DEPS_RULE_LIST: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="DEP001",
        scanner="deps",
        title="Dangerous Package Lifecycle Install Script",
        description=(
            "A package manifest (package.json preinstall/install/postinstall/prepare or setup.py) "
            "executes shell, network, or obfuscated commands at install time — a primary supply-chain "
            "malware execution vector."
        ),
        severity=Severity.CRITICAL,
        remediation=(
            "Remove network, shell, or encoded payloads from install lifecycle hooks; run npm/pnpm "
            "with --ignore-scripts in CI and migrate Python packages to declarative pyproject.toml builds."
        ),
        cwe=("CWE-506", "CWE-78"),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP002",
        scanner="deps",
        title="Dependency Confusion / Unscoped Private Registry Fallback",
        description=(
            "Package manager configuration mixes a private index with public registry fallback "
            "(such as pip --extra-index-url, unscoped .npmrc registry with auth, or non-explicit uv index), "
            "enabling public namespace-hijack dependency confusion attacks."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Use --index-url pointing to a single internal proxy/mirror instead of --extra-index-url, "
            "scope private npm registries with @org:registry=, and set explicit = true on private uv indexes."
        ),
        cwe=("CWE-427",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP003",
        scanner="deps",
        title="Unpinned or Floating Dependency Version",
        description=(
            "A package manifest declares a wildcard (*, latest, next, x), unbounded >=, or completely "
            "unpinned dependency version, breaking reproducible builds and exposing CI/runtime to "
            "silent upstream takeover."
        ),
        severity=Severity.MEDIUM,
        remediation=(
            "Pin explicit versions or bounded ranges in manifests and commit a verified lockfile "
            "(package-lock.json, uv.lock, poetry.lock, Cargo.lock, go.sum)."
        ),
        cwe=("CWE-1357",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP004",
        scanner="deps",
        title="Insecure Plaintext HTTP Dependency or Registry URL",
        description=(
            "A package manifest, lockfile, or registry configuration fetches dependencies over plaintext "
            "http:// instead of https://, permitting on-path package tampering."
        ),
        severity=Severity.HIGH,
        remediation="Replace all non-localhost http:// registry and package URLs with https://.",
        cwe=("CWE-319", "CWE-494"),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP005",
        scanner="deps",
        title="Unpinned Mutable VCS / Git Dependency",
        description=(
            "A dependency is fetched directly from a Git or VCS URL without pinning an immutable "
            "40-character commit SHA, allowing silent code substitution via mutable branches or tags."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Pin Git dependencies to a full 40-character commit SHA (e.g., git+https://...@<40-hex-sha>) "
            "or publish versioned artifacts to a signed registry."
        ),
        cwe=("CWE-829", "CWE-494"),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP006",
        scanner="deps",
        title="Missing Cryptographic Integrity Hash in Lockfile",
        description=(
            "A resolved external dependency in a lockfile lacks a cryptographic integrity digest "
            "(integrity / checksum / --hash), preventing verification against artifact tampering."
        ),
        severity=Severity.MEDIUM,
        remediation=(
            "Regenerate the lockfile with integrity hashing enabled (npm ci / uv lock / cargo generate-lockfile / "
            "pip-compile --generate-hashes) so every resolved artifact carries a SHA-256 or SHA-512 digest."
        ),
        cwe=("CWE-354",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP007",
        scanner="deps",
        title="Weak Cryptographic Integrity Algorithm in Lockfile",
        description=(
            "A lockfile verifies package integrity using a deprecated weak digest (SHA-1 or MD5) "
            "instead of SHA-256 or SHA-512."
        ),
        severity=Severity.MEDIUM,
        remediation="Upgrade the package manager and regenerate the lockfile using sha256 or sha512 integrity digests.",
        cwe=("CWE-328",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP008",
        scanner="deps",
        title="Missing Lockfile for Package Manifest",
        description=(
            "A package manifest declares runtime dependencies without a corresponding lockfile in the "
            "project directory, making builds non-deterministic and vulnerable to transitive drift."
        ),
        severity=Severity.MEDIUM,
        remediation=(
            "Generate and commit a lockfile alongside the manifest (package-lock.json, pnpm-lock.yaml, "
            "yarn.lock, uv.lock, poetry.lock, Cargo.lock, or go.sum)."
        ),
        cwe=("CWE-1357",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP009",
        scanner="deps",
        title="Suspected Typosquatting or Slopsquatting Package Name",
        description=(
            "A declared dependency name is within edit-distance 1 of a popular PyPI, npm, or AI/MCP "
            "package, indicating a potential typosquatting or LLM-hallucinated slopsquatting package."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Verify the exact official package name, publisher, and repository URL before installing; "
            "replace misspelled or hallucinated package names immediately."
        ),
        cwe=("CWE-506",),
        owasp_agentic=("ASI04",),
        owasp_mcp=("MCP03",),
    ),
    RuleMetadata(
        rule_id="DEP010",
        scanner="deps",
        title="TLS Verification Disabled in Package Manager Config",
        description=(
            "Package manager configuration disables TLS certificate validation (strict-ssl=false in .npmrc "
            "or --trusted-host in pip config/requirements), allowing MITM package injection."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Remove strict-ssl=false and --trusted-host directives; configure a proper CA bundle "
            "(cafile / PIP_CERT) for internal proxies instead."
        ),
        cwe=("CWE-295",),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP011",
        scanner="deps",
        title="Unverified Remote Tarball or Path-Traversal Dependency",
        description=(
            "A manifest pulls a direct archive URL (.tgz, .tar.gz, .whl, .zip) from outside an official "
            "package registry without integrity verification, or uses a parent-directory file:../.. traversal."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Host packages in a verified registry with lockfile integrity hashes and avoid parent-directory "
            "file: path traversals outside the repository workspace."
        ),
        cwe=("CWE-494", "CWE-22"),
        owasp_agentic=("ASI04",),
    ),
    RuleMetadata(
        rule_id="DEP012",
        scanner="deps",
        title="Legacy Lockfile Format or Manifest-Lockfile Drift",
        description=(
            "package-lock.json uses a legacy lockfileVersion (<2) or omits direct dependencies declared "
            "in package.json, weakening dependency graph integrity."
        ),
        severity=Severity.LOW,
        remediation="Regenerate package-lock.json with npm v7+ (lockfileVersion >= 2) and enforce npm ci in CI.",
        cwe=("CWE-1357",),
    ),
    RuleMetadata(
        rule_id="DEP013",
        scanner="deps",
        title="AI / MCP / ML Dependency Pinned Below Known-Safe Security Floor",
        description=(
            "A core AI, MCP, ML, or HTTP/crypto dependency is pinned to a legacy version line with "
            "publicly documented high-severity RCE, SSRF, or deserialization vulnerabilities."
        ),
        severity=Severity.HIGH,
        remediation="Upgrade the affected dependency to a currently maintained, patched release line and re-lock.",
        cwe=("CWE-1395",),
        owasp_agentic=("ASI04",),
        owasp_mcp=("MCP03",),
    ),
    RuleMetadata(
        rule_id="DEP014",
        scanner="deps",
        title="Embedded Credentials in Registry Config or Dependency URL",
        description=(
            "Literal authentication tokens or user:password credentials are hardcoded in a package "
            "manager config or dependency URL. Secret values are redacted in output."
        ),
        severity=Severity.CRITICAL,
        remediation=(
            "Rotate the exposed token/password immediately and reference credentials via environment "
            "variables (e.g., _authToken=${NPM_TOKEN}) or OIDC trusted publishing."
        ),
        cwe=("CWE-798",),
        owasp_agentic=("ASI03",),
    ),
    RuleMetadata(
        rule_id="DEP015",
        scanner="deps",
        title="Known Critical/High Vulnerability (OSV.dev Live Advisory)",
        description=(
            "Opt-in passive OSV.dev advisory lookup matched a Critical or High severity CVE/GHSA "
            "affecting a resolved dependency version."
        ),
        severity=Severity.CRITICAL,
        remediation="Upgrade the dependency to a fixed version listed in the OSV/GHSA advisory and regenerate the lockfile.",
        cwe=("CWE-1395",),
        owasp_agentic=("ASI04",),
        owasp_mcp=("MCP03",),
    ),
    RuleMetadata(
        rule_id="DEP016",
        scanner="deps",
        title="Known Medium/Low Vulnerability (OSV.dev Live Advisory)",
        description=(
            "Opt-in passive OSV.dev advisory lookup matched a Medium, Low, or unrated CVE/GHSA "
            "affecting a resolved dependency version."
        ),
        severity=Severity.MEDIUM,
        remediation="Plan an upgrade to the patched version listed in the OSV/GHSA advisory.",
        cwe=("CWE-1395",),
        owasp_agentic=("ASI04",),
    ),
)

DEPS_RULES: dict[str, RuleMetadata] = {rule.rule_id: rule for rule in _DEPS_RULE_LIST}
