"""Rule catalog and finding model for remmap-mcp-auth-audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITIES = ("error", "warning", "info")
SEVERITY_RANK = {"error": 3, "warning": 2, "info": 1}

RULES: dict[str, dict[str, str]] = {
    "AUTH000": {
        "severity": "error",
        "category": "input",
        "title": "Rejected or malformed input",
        "help": "Input could not be read, parsed as valid JSON/YAML/TOML/ENV/JWT, or was blocked by SSRF target validation.",
    },
    "AUTH001": {
        "severity": "error",
        "category": "protected-resource",
        "title": "Missing required Protected Resource Metadata fields",
        "help": "RFC 9728 Protected Resource Metadata for MCP servers must declare a valid 'resource' URI and a non-empty 'authorization_servers' list.",
    },
    "AUTH002": {
        "severity": "error",
        "category": "protected-resource",
        "title": "Non-HTTPS URI in Protected Resource Metadata",
        "help": "RFC 9728 and MCP Authorization require HTTPS for 'resource', 'authorization_servers', and 'jwks_uri' endpoints.",
    },
    "AUTH003": {
        "severity": "warning",
        "category": "scopes",
        "title": "Overbroad or wildcard OAuth scope",
        "help": "Replace wildcard or catch-all scopes (such as '*', 'all', 'admin:*', or 'mcp:*') with least-privilege, action-specific scopes.",
    },
    "AUTH004": {
        "severity": "error",
        "category": "transport",
        "title": "Insecure bearer token transport permitted",
        "help": "OAuth 2.1 prohibits passing bearer tokens in URI query parameters and discourages form-encoded bodies. Restrict 'bearer_methods_supported' to ['header'].",
    },
    "AUTH005": {
        "severity": "error",
        "category": "oauth-as",
        "title": "Missing PKCE S256 or insecure plain challenge method",
        "help": "OAuth 2.1 and MCP Authorization require PKCE with 'S256'. Advertise 'S256' in 'code_challenge_methods_supported' and remove 'plain'.",
    },
    "AUTH006": {
        "severity": "error",
        "category": "oauth-as",
        "title": "Deprecated OAuth grant or response type enabled",
        "help": "OAuth 2.1 removes the Implicit ('implicit', response_type 'token') and Resource Owner Password Credentials ('password') flows. Use Authorization Code with PKCE or Client Credentials.",
    },
    "AUTH007": {
        "severity": "error",
        "category": "oauth-as",
        "title": "Non-HTTPS Authorization Server endpoint",
        "help": "RFC 8414 and OAuth 2.1 require HTTPS for 'issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri', and auxiliary endpoints.",
    },
    "AUTH008": {
        "severity": "error",
        "category": "oauth-as",
        "title": "Missing core Authorization Server Metadata fields",
        "help": "RFC 8414 Authorization Server Metadata must declare 'issuer', 'authorization_endpoint', 'token_endpoint', and 'jwks_uri'.",
    },
    "AUTH009": {
        "severity": "info",
        "category": "oauth-as",
        "title": "Unrestricted Dynamic Client Registration endpoint advertised",
        "help": "Advertising 'registration_endpoint' without client authentication or initial access token policy allows unauthenticated client creation. Require authenticated DCR or use Client ID Metadata Documents.",
    },
    "AUTH010": {
        "severity": "error",
        "category": "jwt",
        "title": "Unsafe JWT algorithm or header injection vector",
        "help": "Reject JWTs with missing 'alg', 'alg: none', or untrusted key-loading headers ('jku', 'x5u', embedded 'jwk'). Note: offline structural inspection does not verify cryptographic signatures.",
    },
    "AUTH011": {
        "severity": "warning",
        "category": "jwt",
        "title": "Symmetric HMAC algorithm in multi-party OAuth/MCP JWT",
        "help": "HS256/HS384/HS512 require sharing a symmetric secret between authorization server and resource server. Prefer asymmetric signing (RS256, ES256, or EdDSA) with pinned JWKS.",
    },
    "AUTH012": {
        "severity": "error",
        "category": "jwt",
        "title": "Missing or invalid core JWT claims",
        "help": "MCP access tokens must include valid 'iss', non-wildcard 'aud', 'sub', and 'exp' with a bounded lifetime (at most 24 hours).",
    },
    "AUTH013": {
        "severity": "warning",
        "category": "jwt",
        "title": "Secret-like claim found in JWT payload",
        "help": "JWT payloads are base64url-encoded, not encrypted. Never place passwords, API keys, private keys, or client secrets inside JWT claims.",
    },
    "AUTH014": {
        "severity": "error",
        "category": "jwks",
        "title": "CRITICAL: Private or symmetric key material exposed in public JWKS",
        "help": "Public JWKS documents (RFC 7517) must never contain private or symmetric key parameters ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'). Rotate compromised keys immediately.",
    },
    "AUTH015": {
        "severity": "warning",
        "category": "jwks",
        "title": "JWKS key hygiene defect",
        "help": "Every JWK in a public JWKS should have a unique 'kid', explicit 'use' or 'key_ops', a non-deprecated asymmetric 'alg', and RSA modulus >= 2048 bits.",
    },
    "AUTH016": {
        "severity": "error",
        "category": "server-config",
        "title": "MCP or A2A authentication disabled or bypassed",
        "help": "Enable authentication on all network-exposed MCP and A2A endpoints. Remove 'auth: false', 'require_auth: false', 'allow_unauthenticated: true', or 'auth_mode: none'.",
    },
    "AUTH017": {
        "severity": "error",
        "category": "server-config",
        "title": "Hardcoded static bearer token, API key, or secret in configuration",
        "help": "Remove hardcoded tokens, API keys, or client secrets from configuration files. Use short-lived OAuth 2.1 tokens or inject secrets from a secure secret manager via environment references.",
    },
    "AUTH018": {
        "severity": "error",
        "category": "server-config",
        "title": "Server auth transport, CORS, or token validation weakness",
        "help": "Enforce issuer ('iss'), audience ('aud'), and JWKS validation; disallow wildcard CORS ('*') with credentials enabled; and never accept access tokens in URL query parameters.",
    },
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    message: str
    line: int | None = None
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }
        if self.line is not None:
            out["line"] = self.line
        rem = self.remediation or RULES.get(self.rule_id, {}).get("help")
        if rem:
            out["remediation"] = rem
        return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.path,
            f.line or 0,
            f.rule_id,
            f.message,
        ),
    )


def rules_list() -> list[dict[str, str]]:
    return [
        {
            "rule_id": rid,
            "severity": meta["severity"],
            "category": meta["category"],
            "title": meta["title"],
            "help": meta["help"],
        }
        for rid, meta in RULES.items()
    ]


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK.get(fail_on, 3)
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
