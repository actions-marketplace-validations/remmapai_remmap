"""MCP JSON-RPC 2.0 & Streamable HTTP protocol conformance scanner (MCONF001-MCONF014)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.rules_wave3 import CONFORMANCE_CHECK_TO_FLAGSHIP
from remmap.scanners._mcp_conformance.checks import ConformanceReport, run_conformance
from remmap.scanners._mcp_conformance.transport import HttpTransport
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
    validate_public_url,
)


def is_mcp_conformance_file(path: Path, text: str | None = None) -> bool:
    name = path.name.lower()
    if path.suffix.lower() != ".json":
        return False
    if "conformance" in name and "mcp" in name:
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return '"checks"' in text and '"init-handshake"' in text


def _ingest_conformance_checks(checks: list[dict[str, Any]], target_label: str, result: ScanResult) -> None:
    for chk in checks:
        status = str(chk.get("status") or "").lower()
        if status not in {"fail", "warn", "error"}:
            continue
        cid = str(chk.get("id") or "")
        rid = CONFORMANCE_CHECK_TO_FLAGSHIP.get(cid)
        if not rid or rid not in RULES:
            continue
        result.findings.append(
            make_finding(
                rid,
                target=target_label,
                line=1,
                message=str(chk.get("detail") or chk.get("name") or cid),
                evidence=str(chk.get("evidence") or "")[:300],
            )
        )


def scan_mcp_conformance(target: str | Path) -> ScanResult:
    """Audit offline MCP conformance JSON reports/snapshots for MCONF001-MCONF014."""
    root = Path(target)
    result = ScanResult(subcommand="mcp-conformance", target=str(target), scanners_run=["mcp_conformance"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for p in iter_files(root):
            txt = safe_read_text(p)
            if is_mcp_conformance_file(p, txt):
                candidates.append(p)

    for p in candidates:
        txt = safe_read_text(p)
        if not txt:
            continue
        try:
            data = json.loads(txt)
        except Exception as exc:
            result.errors.append(f"{rel_target(p, root)}: invalid JSON: {exc}")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
            continue
        result.files_scanned += 1
        _ingest_conformance_checks(data["checks"], rel_target(p, root), result)

    result.findings = deduplicate_findings(result.findings)
    return result


def scan_mcp_conformance_live(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_ms: float | None = None,
    strict_headers: bool = False,
    resolve_dns: bool = True,
) -> ScanResult:
    """Run live MCP HTTP/SSE protocol conformance checks with strict SSRF/Tailscale blocking."""
    result = ScanResult(subcommand="mcp-conformance", target=url, scanners_run=["mcp_conformance"])
    ok, reason = validate_public_url(url, resolve_dns=resolve_dns)
    if not ok:
        result.errors.append(f"Blocked unsafe target (SSRF protection): {reason}")
        return result

    try:
        transport = HttpTransport(
            url,
            headers=headers or {},
            timeout=timeout,
            allow_private=False,
        )
        report: ConformanceReport = run_conformance(
            transport,
            target_label=url,
            max_ms=max_ms,
            strict_headers=strict_headers,
        )
    except Exception as exc:
        result.errors.append(f"Live MCP conformance check failed: {exc}")
        return result

    result.files_scanned = 1
    checks_dicts = [
        {
            "id": c.id,
            "name": c.name,
            "status": c.status,
            "detail": c.detail,
            "evidence": c.evidence,
        }
        for c in report.checks
    ]
    _ingest_conformance_checks(checks_dicts, url, result)
    result.findings = deduplicate_findings(result.findings)
    return result
