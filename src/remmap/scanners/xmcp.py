"""MCP HTTP header, X-Mesh-Mcp-Tool, CORS, Origin, and Session-ID guard (XMCP001-XMCP020)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._xmcp_header_guard.audit import (
    AuditResult,
    audit_live_url,
    audit_snapshot_text,
    sanitize_request_headers,
)
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
    validate_public_url,
)

_XMCP_KEYS = ("request_headers", "response_headers", "x-mesh-mcp-tool", "x-mcp-tool", "mcp-session-id")


def is_xmcp_file(path: Path, text: str | None = None) -> bool:
    name = path.name.lower()
    if "xmcp" in name and path.suffix.lower() == ".json":
        return True
    if path.suffix.lower() != ".json":
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    low = text.lower()
    return ("request_headers" in low or "response_headers" in low) and any(
        k in low for k in ("x-mesh-mcp-tool", "x-mcp-tool", "mcp-session-id", "mcp-protocol-version", "access-control-allow-origin")
    )


def _ingest_xmcp(audit: AuditResult, target_label: str, result: ScanResult) -> None:
    for f in audit.findings:
        if f.rule_id not in RULES:
            continue
        result.findings.append(
            make_finding(
                f.rule_id,
                target=target_label,
                line=1,
                message=f.message,
                evidence=(f.header or "")[:300],
            )
        )


def scan_xmcp(
    target: str | Path,
    *,
    allowed_tools: set[str] | None = None,
) -> ScanResult:
    """Audit offline MCP HTTP header snapshots for XMCP001-XMCP020."""
    root = Path(target)
    result = ScanResult(subcommand="xmcp", target=str(target), scanners_run=["xmcp"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for p in iter_files(root):
            txt = safe_read_text(p)
            if is_xmcp_file(p, txt):
                candidates.append(p)

    for p in candidates:
        txt = safe_read_text(p)
        if txt is None:
            continue
        try:
            audit = audit_snapshot_text(txt, target_label=rel_target(p, root), allowed_tools=allowed_tools)
        except Exception as exc:
            result.errors.append(f"{rel_target(p, root)}: {exc}")
            continue
        result.files_scanned += 1
        _ingest_xmcp(audit, rel_target(p, root), result)

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_xmcp_live(
    url: str,
    *,
    untrusted_origin: str = "https://untrusted.invalid",
    protocol_version: str = "2025-03-26",
    timeout: float = 10.0,
    resolve_dns: bool = True,
) -> ScanResult:
    """Audit a live MCP HTTP endpoint's headers/CORS/Origin/Session-ID with strict SSRF/Tailscale blocking."""
    result = ScanResult(subcommand="xmcp", target=url, scanners_run=["xmcp"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result

    try:
        audit = audit_live_url(
            url,
            untrusted_origin=untrusted_origin,
            protocol_version=protocol_version,
            allow_private=False,
            timeout=timeout,
        )
    except Exception as exc:
        result.errors.append(f"Live xMCP header audit failed: {exc}")
        return result

    result.files_scanned = 1
    _ingest_xmcp(audit, url, result)
    result.findings = deduplicate_findings(result.findings)
    return result


def sanitize_xmcp_headers(
    headers: list[tuple[str, str]] | dict[str, str],
    *,
    allowed_tools: set[str] | None = None,
) -> dict[str, Any]:
    """Sanitize MCP request headers (strip CRLF/control chars and enforce tool allowlist)."""
    pairs = list(headers.items()) if isinstance(headers, dict) else list(headers)
    clean, actions = sanitize_request_headers(pairs, allowed_tools=allowed_tools)
    return {
        "sanitized_headers": [{"name": k, "value": v} for k, v in clean],
        "actions": actions,
    }
