"""Core MCP HTTP & gateway header auditing, X-Mesh-Mcp-Tool validation, and sanitization."""

from __future__ import annotations

import http.client
import json
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from . import __version__
from .ssrf import SSRFBlockedError, validate_public_url

TOOL_HEADER_NAMES = frozenset({"x-mesh-mcp-tool", "x-mcp-tool"})
SAFE_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
PROTOCOL_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(:\d{1,5})?$|^\[[0-9A-Fa-f:]+\](:\d{1,5})?$")
PREDICTABLE_SESSION_IDS = frozenset({
    "test", "session", "default", "admin", "mcp", "1234", "123456",
    "12345678", "1234567890", "0000000000000000", "aaaaaaaaaaaaaaaa",
})


@dataclass
class Finding:
    rule_id: str
    severity: str  # "error" | "warning" | "info"
    message: str
    header: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "header": self.header,
            "remediation": self.remediation,
        }


@dataclass
class AuditResult:
    target: str
    mode: str  # "live-url" | "snapshot"
    findings: list[Finding] = field(default_factory=list)
    sanitized_headers: list[tuple[str, str]] = field(default_factory=list)
    sanitize_actions: list[str] = field(default_factory=list)
    http_status: int | None = None
    resolved_ips: list[str] = field(default_factory=list)
    observed_headers: dict[str, list[str]] = field(default_factory=dict)

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    def status(self, *, strict: bool = False) -> str:
        if self.errors > 0 or (strict and self.warnings > 0):
            return "fail"
        if self.warnings > 0:
            return "pass-with-warnings"
        return "pass"

    def to_dict(self, *, strict: bool = False, include_sanitized: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "remmap-xmcp-header-guard",
            "version": __version__,
            "target": self.target,
            "mode": self.mode,
            "status": self.status(strict=strict),
            "summary": {
                "errors": self.errors,
                "warnings": self.warnings,
                "total_findings": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.http_status is not None:
            payload["http_status"] = self.http_status
        if self.resolved_ips:
            payload["resolved_ips"] = self.resolved_ips
        if include_sanitized or self.sanitize_actions:
            payload["sanitized_headers"] = [
                {"name": k, "value": v} for k, v in self.sanitized_headers
            ]
            payload["sanitize_actions"] = list(self.sanitize_actions)
        return payload


def _normalize_header_pairs(raw: Any) -> list[tuple[str, str]]:
    """Normalize dict or list-of-pairs into list[(name, value)] preserving duplicates."""
    pairs: list[tuple[str, str]] = []
    if raw is None:
        return pairs
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, list):
                for item in v:
                    pairs.append((str(k), str(item)))
            else:
                pairs.append((str(k), str(v)))
    elif isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                pairs.append((str(entry[0]), str(entry[1])))
            elif isinstance(entry, dict) and "name" in entry and "value" in entry:
                pairs.append((str(entry["name"]), str(entry["value"])))
    return pairs


def _group_headers(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for k, v in pairs:
        grouped.setdefault(k.strip().lower(), []).append(v)
    return grouped


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _strip_control_chars(value: str) -> str:
    return "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()


def sanitize_request_headers(
    pairs: list[tuple[str, str]],
    allowed_tools: set[str] | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Sanitize MCP request headers: strip control chars and drop spoofed/duplicate tool headers."""
    sanitized: list[tuple[str, str]] = []
    actions: list[str] = []
    seen_tool_header = False

    for name, value in pairs:
        clean_name = _strip_control_chars(name)
        lower_name = clean_name.lower()
        clean_val = _strip_control_chars(value)
        if clean_val != value.strip():
            actions.append(f"stripped control characters from header '{clean_name}'")

        if lower_name in TOOL_HEADER_NAMES:
            if seen_tool_header:
                actions.append(f"dropped duplicate tool header '{clean_name}: {clean_val}'")
                continue
            if not SAFE_TOOL_NAME_RE.match(clean_val):
                actions.append(f"dropped unsafe tool header '{clean_name}' (invalid characters)")
                continue
            if allowed_tools is not None and clean_val not in allowed_tools:
                actions.append(f"dropped unauthorized tool header '{clean_name}: {clean_val}'")
                continue
            seen_tool_header = True
            sanitized.append((clean_name, clean_val))
        else:
            sanitized.append((clean_name, clean_val))

    return sanitized, actions


def _audit_tool_headers(
    req_pairs: list[tuple[str, str]],
    allowed_tools: set[str] | None,
    body: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    tool_entries = [(k, v) for k, v in req_pairs if k.strip().lower() in TOOL_HEADER_NAMES]
    if not tool_entries:
        return

    if len(tool_entries) > 1:
        findings.append(Finding(
            rule_id="XMCP002",
            severity="error",
            header=tool_entries[0][0],
            message=f"Duplicate tool routing headers detected ({len(tool_entries)} entries); gateways may disagree on which header wins.",
            remediation="Strip duplicate X-Mesh-Mcp-Tool / X-MCP-Tool headers at the edge and enforce a single validated value.",
        ))

    seen_valid_values: list[str] = []
    for name, raw_val in tool_entries:
        if _has_control_chars(raw_val) or not SAFE_TOOL_NAME_RE.match(raw_val.strip()):
            findings.append(Finding(
                rule_id="XMCP001",
                severity="error",
                header=name,
                message=f"Header '{name}' contains unsafe or control characters (injection/spoofing risk).",
                remediation="Reject requests with non-conforming tool header values matching ^[A-Za-z0-9._:/-]{1,128}$.",
            ))
            continue

        val = raw_val.strip()
        seen_valid_values.append(val)

        if allowed_tools is not None:
            if val not in allowed_tools:
                findings.append(Finding(
                    rule_id="XMCP003",
                    severity="error",
                    header=name,
                    message=f"Header '{name}: {val}' is not in allowed_tools ({len(allowed_tools)} permitted).",
                    remediation="Validate X-Mesh-Mcp-Tool against the server's explicit allowed_tools list or strip untrusted client headers.",
                ))
        else:
            findings.append(Finding(
                rule_id="XMCP005",
                severity="warning",
                header=name,
                message=f"Header '{name}: {val}' present without an allowed_tools allowlist configured.",
                remediation="Pass --allowed-tools to enforce an allowlist, or strip client-supplied X-Mesh-Mcp-Tool headers at the gateway.",
            ))

    if isinstance(body, dict) and body.get("method") == "tools/call":
        params = body.get("params")
        if isinstance(params, dict) and isinstance(params.get("name"), str):
            body_tool = params["name"]
            for val in seen_valid_values:
                if val != body_tool:
                    findings.append(Finding(
                        rule_id="XMCP004",
                        severity="error",
                        header=tool_entries[0][0],
                        message=f"Tool header '{val}' mismatches JSON-RPC tools/call params.name '{body_tool}' (spoofing bypass).",
                        remediation="Derive routing/RBAC decisions from the parsed JSON-RPC body rather than client-supplied X-Mesh-Mcp-Tool headers.",
                    ))


def _audit_request_origin_host_protocol(
    req_grouped: dict[str, list[str]],
    config: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    if "host" in req_grouped:
        hosts = req_grouped["host"]
        if len(hosts) > 1:
            findings.append(Finding(
                rule_id="XMCP009",
                severity="error",
                header="Host",
                message="Multiple Host headers present in request (DNS-rebinding / host-header smuggling risk).",
                remediation="Reject requests with duplicate Host headers.",
            ))
        for h in hosts:
            h_clean = h.strip()
            if not h_clean or h_clean == "*" or not VALID_HOST_RE.match(h_clean):
                findings.append(Finding(
                    rule_id="XMCP009",
                    severity="error",
                    header="Host",
                    message=f"Invalid or wildcard Host header '{h_clean}'.",
                    remediation="Validate Host against an explicit allowlist of server hostnames.",
                ))

    if "mcp-protocol-version" in req_grouped:
        for ver in req_grouped["mcp-protocol-version"]:
            if not PROTOCOL_VERSION_RE.match(ver.strip()):
                findings.append(Finding(
                    rule_id="XMCP015",
                    severity="warning",
                    header="MCP-Protocol-Version",
                    message=f"Invalid MCP-Protocol-Version header '{ver.strip()}' (expected YYYY-MM-DD).",
                    remediation="Send and validate an ISO date MCP protocol version such as 2025-03-26.",
                ))

    if isinstance(config, dict):
        if config.get("origin_validation") is False:
            findings.append(Finding(
                rule_id="XMCP008",
                severity="error",
                header="Origin",
                message="Configuration disables Origin header validation (DNS-rebinding / CSRF exposure).",
                remediation="Enable strict Origin allowlist validation on MCP HTTP/SSE endpoints.",
            ))
        allowed_origins = config.get("allowed_origins")
        allow_creds = bool(config.get("allow_credentials"))
        if isinstance(allowed_origins, list) and "*" in allowed_origins and allow_creds:
            findings.append(Finding(
                rule_id="XMCP008",
                severity="error",
                header="Origin",
                message="Configuration combines wildcard allowed_origins ('*') with allow_credentials=true.",
                remediation="Replace '*' with explicit trusted origins when credentials are enabled.",
            ))
        allowed_hosts = config.get("allowed_hosts")
        if isinstance(allowed_hosts, list) and ("*" in allowed_hosts or len(allowed_hosts) == 0):
            findings.append(Finding(
                rule_id="XMCP009",
                severity="error",
                header="Host",
                message="Configuration uses empty or wildcard allowed_hosts (DNS-rebinding exposure).",
                remediation="Configure explicit allowed_hosts (e.g. localhost, 127.0.0.1, or your domain).",
            ))


def _audit_response_headers(
    resp_grouped: dict[str, list[str]],
    *,
    untrusted_origin: str | None,
    http_status: int | None,
    findings: list[Finding],
) -> None:
    acao_vals = [v.strip() for v in resp_grouped.get("access-control-allow-origin", [])]
    acac_vals = [v.strip().lower() for v in resp_grouped.get("access-control-allow-credentials", [])]
    acah_vals = [v.strip() for v in resp_grouped.get("access-control-allow-headers", [])]
    acam_vals = [v.strip() for v in resp_grouped.get("access-control-allow-methods", [])]
    allow_creds = "true" in acac_vals

    if "*" in acao_vals and allow_creds:
        findings.append(Finding(
            rule_id="XMCP011",
            severity="error",
            header="Access-Control-Allow-Origin",
            message="CORS wildcard '*' combined with Access-Control-Allow-Credentials: true.",
            remediation="Use an explicit Origin allowlist instead of '*' whenever credentials are allowed.",
        ))

    if untrusted_origin:
        reflected = any(v.lower() == untrusted_origin.lower() for v in acao_vals)
        if reflected and allow_creds:
            findings.append(Finding(
                rule_id="XMCP012",
                severity="error",
                header="Access-Control-Allow-Origin",
                message=f"Endpoint reflects untrusted Origin '{untrusted_origin}' with Access-Control-Allow-Credentials: true.",
                remediation="Reject untrusted Origins with HTTP 403 and never reflect arbitrary Origin headers.",
            ))
        elif reflected:
            findings.append(Finding(
                rule_id="XMCP013",
                severity="warning",
                header="Access-Control-Allow-Origin",
                message=f"Endpoint reflects arbitrary untrusted Origin '{untrusted_origin}' in Access-Control-Allow-Origin.",
                remediation="Validate Origin against an explicit allowlist or return static '*' only for intentionally public unauthenticated endpoints.",
            ))

    if any("*" in [p.strip() for p in v.split(",")] for v in acah_vals):
        findings.append(Finding(
            rule_id="XMCP014",
            severity="warning",
            header="Access-Control-Allow-Headers",
            message="Overly permissive Access-Control-Allow-Headers wildcard '*'.",
            remediation="Explicitly list required headers (e.g., Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id).",
        ))

    if any("*" in [p.strip() for p in v.split(",")] for v in acam_vals):
        findings.append(Finding(
            rule_id="XMCP014",
            severity="warning",
            header="Access-Control-Allow-Methods",
            message="Overly permissive Access-Control-Allow-Methods wildcard '*'.",
            remediation="Restrict Access-Control-Allow-Methods to required methods such as POST, GET, OPTIONS.",
        ))

    # MCP-Protocol-Version hygiene
    for ver in resp_grouped.get("mcp-protocol-version", []):
        if not PROTOCOL_VERSION_RE.match(ver.strip()):
            findings.append(Finding(
                rule_id="XMCP015",
                severity="warning",
                header="MCP-Protocol-Version",
                message=f"Response MCP-Protocol-Version '{ver.strip()}' does not match YYYY-MM-DD.",
                remediation="Return a valid MCP protocol version header (e.g., 2025-03-26).",
            ))

    # Mcp-Session-Id hygiene
    session_ids = resp_grouped.get("mcp-session-id", [])
    cache_control = " ".join(resp_grouped.get("cache-control", [])).lower()
    for sid in session_ids:
        sid_clean = sid.strip()
        non_vis = any(ord(c) < 0x21 or ord(c) > 0x7E for c in sid_clean)
        if non_vis or len(sid_clean) < 16 or sid_clean.lower() in PREDICTABLE_SESSION_IDS or len(set(sid_clean)) < 4:
            findings.append(Finding(
                rule_id="XMCP016",
                severity="error",
                header="Mcp-Session-Id",
                message="Mcp-Session-Id is invalid, non-visible ASCII, or dangerously short/predictable.",
                remediation="Generate cryptographically random visible-ASCII (0x21..0x7E) session IDs of at least 128 bits.",
            ))
        if untrusted_origin and http_status is not None and 200 <= http_status < 300:
            findings.append(Finding(
                rule_id="XMCP006",
                severity="error",
                header="Origin",
                message=f"Stateful MCP endpoint issued Mcp-Session-Id to untrusted Origin '{untrusted_origin}' (DNS-rebinding risk).",
                remediation="Validate the Origin header on session initialization and reject untrusted origins with HTTP 403.",
            ))
        if "no-store" not in cache_control:
            findings.append(Finding(
                rule_id="XMCP017",
                severity="warning",
                header="Cache-Control",
                message="Response issues Mcp-Session-Id without Cache-Control: no-store.",
                remediation="Set Cache-Control: no-store on all MCP responses that carry session identifiers.",
            ))

    # Cache-Control & security headers
    if "no-store" not in cache_control and "no-cache" not in cache_control:
        findings.append(Finding(
            rule_id="XMCP018",
            severity="warning",
            header="Cache-Control",
            message="Missing Cache-Control: no-store (or no-cache) on MCP/SSE response.",
            remediation="Add 'Cache-Control: no-store' to prevent intermediate proxies from caching MCP responses.",
        ))

    xcto = [v.strip().lower() for v in resp_grouped.get("x-content-type-options", [])]
    if "nosniff" not in xcto:
        findings.append(Finding(
            rule_id="XMCP019",
            severity="warning",
            header="X-Content-Type-Options",
            message="Missing 'X-Content-Type-Options: nosniff' security header.",
            remediation="Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
        ))

    has_ref = bool(resp_grouped.get("referrer-policy"))
    has_xfo = bool(resp_grouped.get("x-frame-options"))
    csp_all = " ".join(resp_grouped.get("content-security-policy", [])).lower()
    has_frame_ancestors = "frame-ancestors" in csp_all
    if not has_ref or (not has_xfo and not has_frame_ancestors):
        findings.append(Finding(
            rule_id="XMCP020",
            severity="warning",
            header="Referrer-Policy / X-Frame-Options",
            message="Missing recommended Referrer-Policy and/or clickjacking defense (X-Frame-Options or CSP frame-ancestors).",
            remediation="Add 'Referrer-Policy: no-referrer' and 'X-Frame-Options: DENY' (or CSP frame-ancestors 'none').",
        ))


def _parse_raw_http_text(text: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]], int | None]:
    """Parse raw HTTP headers (curl -D - or raw request/response dump)."""
    req_pairs: list[tuple[str, str]] = []
    resp_pairs: list[tuple[str, str]] = []
    http_status: int | None = None

    lines = text.splitlines()
    is_response = False
    for raw_line in lines:
        line = raw_line.rstrip('\n')
        if not line.strip():
            continue
        if line.upper().startswith("HTTP/"):
            is_response = True
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                http_status = int(parts[1])
            continue
        if re.match(r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+\S+\s+HTTP/", line):
            is_response = False
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            pair = (k.strip(), v.lstrip(" 	"))
            if is_response:
                resp_pairs.append(pair)
            else:
                req_pairs.append(pair)
    return req_pairs, resp_pairs, http_status


def audit_snapshot_text(
    text: str,
    *,
    target_label: str,
    allowed_tools: set[str] | None = None,
    untrusted_origin: str | None = None,
) -> AuditResult:
    """Audit a JSON header/config snapshot or raw HTTP header dump."""
    result = AuditResult(target=target_label, mode="snapshot")
    stripped = text.lstrip()

    req_pairs: list[tuple[str, str]] = []
    resp_pairs: list[tuple[str, str]] = []
    body: dict[str, Any] | None = None
    config: dict[str, Any] | None = None
    http_status: int | None = None
    merged_allowed = set(allowed_tools) if allowed_tools is not None else None

    if stripped.startswith("{"):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("JSON snapshot root must be an object")

        if "allowed_tools" in data and isinstance(data["allowed_tools"], list):
            file_tools = {str(t) for t in data["allowed_tools"]}
            merged_allowed = file_tools if merged_allowed is None else (merged_allowed | file_tools)

        req_pairs = _normalize_header_pairs(data.get("request_headers") or data.get("headers"))
        resp_pairs = _normalize_header_pairs(data.get("response_headers"))
        body = data.get("body") or data.get("request_body")
        config = data.get("config") if isinstance(data.get("config"), dict) else data
        if isinstance(data.get("http_status"), int):
            http_status = data["http_status"]
    else:
        req_pairs, resp_pairs, http_status = _parse_raw_http_text(text)

    result.http_status = http_status
    req_grouped = _group_headers(req_pairs)
    resp_grouped = _group_headers(resp_pairs)
    result.observed_headers = {**req_grouped, **resp_grouped}

    _audit_tool_headers(req_pairs, merged_allowed, body, result.findings)
    _audit_request_origin_host_protocol(req_grouped, config, result.findings)
    if resp_pairs:
        _audit_response_headers(
            resp_grouped,
            untrusted_origin=untrusted_origin,
            http_status=http_status,
            findings=result.findings,
        )

    sanitized, actions = sanitize_request_headers(req_pairs, merged_allowed)
    result.sanitized_headers = sanitized
    result.sanitize_actions = actions
    return result


def _http_request_once(
    url: str,
    *,
    method: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    allow_private: bool,
    host_override: str | None = None,
) -> tuple[int, list[tuple[str, str]], list[str]]:
    """Perform a single SSRF-validated HTTP or HTTPS request without auto-redirects."""
    _, resolved_ips = validate_public_url(url, allow_private=allow_private)
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(hostname, port=port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(hostname, port=port, timeout=timeout)

    try:
        req_headers = dict(headers)
        if host_override:
            req_headers["Host"] = host_override
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        # Drain a bounded amount so connection closes cleanly
        resp.read(4096)
        resp_headers = [(k, v) for k, v in resp.getheaders()]
        return resp.status, resp_headers, resolved_ips
    finally:
        conn.close()


def audit_live_url(
    url: str,
    *,
    untrusted_origin: str = "https://untrusted.invalid",
    protocol_version: str = "2025-03-26",
    host_probe: str | None = None,
    allow_private: bool = False,
    timeout: float = 10.0,
    max_redirects: int = 3,
) -> AuditResult:
    """Audit a live public MCP HTTP / Streamable-HTTP / SSE endpoint (HTTP or HTTPS)."""
    current_url = url
    init_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "remmap-xmcp-header-guard", "version": __version__},
        },
    }).encode("utf-8")

    req_headers = {
        "User-Agent": f"remmap-xmcp-header-guard/{__version__}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Origin": untrusted_origin,
        "MCP-Protocol-Version": protocol_version,
    }

    status = 0
    resp_pairs: list[tuple[str, str]] = []
    resolved_ips: list[str] = []

    for _ in range(max_redirects + 1):
        status, resp_pairs, resolved_ips = _http_request_once(
            current_url,
            method="POST",
            headers=req_headers,
            body=init_body,
            timeout=timeout,
            allow_private=allow_private,
        )
        if status in (301, 302, 303, 307, 308):
            loc = next((v for k, v in resp_pairs if k.lower() == "location"), None)
            if not loc:
                break
            current_url = urljoin(current_url, loc)
            continue
        break

    result = AuditResult(
        target=url,
        mode="live-url",
        http_status=status,
        resolved_ips=resolved_ips,
    )
    resp_grouped = _group_headers(resp_pairs)
    result.observed_headers = resp_grouped

    _audit_response_headers(
        resp_grouped,
        untrusted_origin=untrusted_origin,
        http_status=status,
        findings=result.findings,
    )

    if host_probe:
        probe_status, _, _ = _http_request_once(
            current_url,
            method="POST",
            headers=req_headers,
            body=init_body,
            timeout=timeout,
            allow_private=allow_private,
            host_override=host_probe,
        )
        if 200 <= probe_status < 300:
            result.findings.append(Finding(
                rule_id="XMCP010",
                severity="error",
                header="Host",
                message=f"Endpoint accepted forged Host header '{host_probe}' with HTTP {probe_status} (DNS-rebinding risk).",
                remediation="Validate the Host header against an explicit allowlist and return HTTP 400/403/421 on mismatch.",
            ))

    return result


def audit_target(
    target: str,
    *,
    allowed_tools: set[str] | None = None,
    untrusted_origin: str = "https://untrusted.invalid",
    protocol_version: str = "2025-03-26",
    host_probe: str | None = None,
    allow_private: bool = False,
    timeout: float = 10.0,
    stdin_text: str | None = None,
) -> AuditResult:
    """Dispatch audit for a live URL, stdin ('-'), or local snapshot file."""
    if target == "-":
        if stdin_text is None:
            raise ValueError("stdin_text required when target is '-'")
        return audit_snapshot_text(
            stdin_text,
            target_label="<stdin>",
            allowed_tools=allowed_tools,
            untrusted_origin=untrusted_origin,
        )

    parsed = urlparse(target)
    if parsed.scheme and parsed.netloc:
        return audit_live_url(
            target,
            untrusted_origin=untrusted_origin,
            protocol_version=protocol_version,
            host_probe=host_probe,
            allow_private=allow_private,
            timeout=timeout,
        )
    if "://" in target:
        # Non-http/https or malformed URL with scheme -> let SSRF guard reject cleanly
        validate_public_url(target, allow_private=allow_private)

    path = Path(target)
    if not path.is_file():
        raise FileNotFoundError(f"target file not found: {target}")
    return audit_snapshot_text(
        path.read_text(encoding="utf-8"),
        target_label=str(path),
        allowed_tools=allowed_tools,
        untrusted_origin=untrusted_origin,
    )
