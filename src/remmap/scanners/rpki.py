"""BGP RPKI / ROA Route Origin Validation Auditor (JSON, CSV, MRT dumps & live — RPKI001-RPKI009)."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import RULES, make_finding
from remmap.scanners._rpki_check.audit import audit_paths
from remmap.scanners._rpki_check.live import live_validate
from remmap.scanners.common import deduplicate_findings, rel_target
from remmap.scanners.site import validate_public_url

DEFAULT_RPKI_SERVICE = "https://rpki-validator.ripe.net/api/v1/validity"


def is_rpki_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is an RPKI ROA or BGP announcement dataset."""
    suf = path.suffix.lower()
    if suf in {".mrt", ".rib"}:
        return True
    if suf not in {".json", ".csv"} or not text:
        return False
    if suf == ".json":
        return ('"roas"' in text and '"maxLength"' in text) or ('"announcements"' in text and '"prefix"' in text)
    first = text.splitlines()[0].lower() if text.splitlines() else ""
    return "prefix" in first and ("asn" in first or "origin" in first)


def _append_rpki_findings(findings: list, root: Path | None, default_target: str, result: ScanResult) -> None:
    for item in findings:
        if isinstance(item, dict):
            rid = str(item.get("rule_id", ""))
            msg = str(item.get("message", ""))
            fpath = str(item.get("file") or item.get("source") or default_target)
            line = int(item.get("line") or 1)
            ev = str(item.get("evidence") or item.get("prefix") or "")[:200]
        else:
            rid = str(getattr(item, "rule_id", ""))
            msg = str(getattr(item, "message", ""))
            fpath = str(getattr(item, "file", None) or getattr(item, "source", None) or default_target)
            line = int(getattr(item, "line", 1) or 1)
            ev = str(getattr(item, "evidence", None) or getattr(item, "prefix", "") or "")[:200]
        if rid == "RPKI000":
            result.errors.append(msg)
            continue
        if rid not in RULES:
            continue
        t = rel_target(Path(fpath), root) if root and fpath and Path(fpath).exists() else fpath
        result.findings.append(
            make_finding(rule_id=rid, message=msg, target=t, line=line, evidence=ev)
        )


def scan_rpki(target: str | Path, *, roas: list[str] | None = None) -> ScanResult:
    """Validate BGP route announcements against RPKI ROAs offline (JSON, CSV, MRT)."""
    root = Path(target)
    result = ScanResult(subcommand="rpki", target=str(target), scanners_run=["rpki"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    report = audit_paths([str(root)], roas=roas)
    result.files_scanned = int(report.get("files_scanned") or report.get("sources_count") or 1)
    _append_rpki_findings(report.get("findings", []), root, str(target), result)
    result.findings = deduplicate_findings(result.findings)
    return result


def scan_rpki_live(
    prefix: str,
    origin_asn: str,
    *,
    service: str = DEFAULT_RPKI_SERVICE,
    resolve_dns: bool = True,
) -> ScanResult:
    """Validate a public BGP prefix + origin ASN via live RPKI validator with strict SSRF/Tailscale blocking."""
    target_label = f"{prefix} ({origin_asn})"
    result = ScanResult(subcommand="rpki", target=target_label, scanners_run=["rpki"])

    ok_svc, reason_svc = validate_public_url(service, resolve_dns=resolve_dns)
    if not ok_svc:
        result.errors.append(f"Blocked unsafe RPKI service URL (SSRF protection): {reason_svc}")
        return result

    try:
        net = ipaddress.ip_network(prefix.strip(), strict=False)
    except ValueError as exc:
        result.errors.append(f"Invalid IP prefix: {exc}")
        return result

    host_addr = f"[{net.network_address}]" if net.version == 6 else str(net.network_address)
    ok_pfx, reason_pfx = validate_public_url(f"https://{host_addr}", resolve_dns=False)
    if not ok_pfx:
        result.errors.append(f"Blocked private/reserved/CGNAT prefix (SSRF protection): {prefix} ({reason_pfx})")
        return result

    try:
        _meta, findings = live_validate(prefix.strip(), origin_asn.strip(), service=service, resolve_check=resolve_dns)
    except Exception as exc:
        result.errors.append(f"Live RPKI lookup failed: {exc}")
        return result

    result.files_scanned = 1
    _append_rpki_findings(findings, None, target_label, result)
    result.findings = deduplicate_findings(result.findings)
    return result
