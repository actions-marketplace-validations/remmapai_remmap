"""Offline DMARC XML Aggregate Report Security Scanner (RFC 7489)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    rel_target,
    safe_read_text,
)


def is_dmarc_file(path: Path, text: str | None = None) -> bool:
    """Return True if path is a DMARC XML/archive report, forensic RUF, or SMTP TLS-RPT JSON."""
    suf = path.suffix.lower()
    if suf in {".gz", ".zip"}:
        name = path.name.lower()
        return any(k in name for k in ("dmarc", "tlsrpt", "tls-rpt", "feedback", "!"))
    if suf == ".json" and text:
        head = text[:4096]
        return '"organization-name"' in head and '"policies"' in head and '"date-range"' in head
    if suf in {".eml", ".txt", ".ruf"} and text:
        head = text[:4096]
        return "Feedback-Type:" in head and "Authentication-Results:" in head
    if suf != ".xml":
        return False
    if text is None:
        return False
    head = text[:4096]
    return "<feedback" in head and ("<policy_published>" in head or "<report_metadata>" in head)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _child_text(elem: ET.Element | None, name: str) -> str:
    if elem is None:
        return ""
    for ch in elem:
        if _strip_ns(ch.tag) == name and ch.text:
            return ch.text.strip()
    return ""


def _find_child(elem: ET.Element | None, name: str) -> ET.Element | None:
    if elem is None:
        return None
    for ch in elem:
        if _strip_ns(ch.tag) == name:
            return ch
    return None


def scan_dmarc(target: str | Path) -> ScanResult:
    """Audit DMARC XML aggregate reports for policy gaps, spoofing, and auth failures."""
    root_path = Path(target)
    result = ScanResult(subcommand="dmarc", target=str(target), scanners_run=["dmarc"])
    if not root_path.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root_path):
        text = safe_read_text(path)
        if text is None or not is_dmarc_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root_path)

        # Reject DTD / external entity declarations to prevent XXE / billion laughs
        upper_head = text[:4096].upper()
        if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
            result.errors.append(f"Rejected unsafe XML with DTD/ENTITY declaration: {rel}")
            continue

        try:
            xml_root = ET.fromstring(text)
        except ET.ParseError as exc:
            result.errors.append(f"Invalid DMARC XML in {rel}: {exc}")
            continue

        pub = _find_child(xml_root, "policy_published")
        domain = _child_text(pub, "domain") or rel
        p_val = _child_text(pub, "p").lower()
        sp_val = _child_text(pub, "sp").lower()
        pct_raw = _child_text(pub, "pct")
        adkim = _child_text(pub, "adkim").lower()
        aspf = _child_text(pub, "aspf").lower()

        if p_val == "none":
            result.findings.append(
                make_finding(
                    "DMR001",
                    target=rel,
                    line=1,
                    evidence=f"domain={domain} p=none",
                    message=f"DMARC report for {domain} shows unenforced policy p=none (monitoring only).",
                )
            )

        try:
            pct = int(pct_raw) if pct_raw else 100
        except ValueError:
            pct = 100
        if pct < 100 or (p_val in ("quarantine", "reject") and sp_val == "none"):
            result.findings.append(
                make_finding(
                    "DMR002",
                    target=rel,
                    line=1,
                    evidence=f"domain={domain} p={p_val or 'unset'} sp={sp_val or 'unset'} pct={pct}",
                )
            )

        if adkim == "r" or aspf == "r":
            result.findings.append(
                make_finding(
                    "DMR004",
                    target=rel,
                    line=1,
                    evidence=f"domain={domain} adkim={adkim or 'r'} aspf={aspf or 'r'}",
                )
            )

        unaligned_ips: list[str] = []
        unaligned_count = 0
        blocked_count = 0
        for rec in xml_root:
            if _strip_ns(rec.tag) != "record":
                continue
            row = _find_child(rec, "row")
            src_ip = _child_text(row, "source_ip")
            try:
                cnt = int(_child_text(row, "count") or "0")
            except ValueError:
                cnt = 0
            pe = _find_child(row, "policy_evaluated")
            disp = _child_text(pe, "disposition").lower()
            dkim = _child_text(pe, "dkim").lower()
            spf = _child_text(pe, "spf").lower()
            if dkim == "fail" and spf == "fail":
                unaligned_count += cnt
                if src_ip and src_ip not in unaligned_ips:
                    unaligned_ips.append(src_ip)
            if disp in ("reject", "quarantine"):
                blocked_count += cnt

        if unaligned_count > 0:
            result.findings.append(
                make_finding(
                    "DMR003",
                    target=rel,
                    line=1,
                    evidence=f"{unaligned_count} message(s) failed both DKIM & SPF alignment from: {', '.join(unaligned_ips[:4])}",
                )
            )
        if blocked_count >= 10:
            result.findings.append(
                make_finding(
                    "DMR005",
                    target=rel,
                    line=1,
                    evidence=f"{blocked_count} message(s) quarantined/rejected for {domain}",
                )
            )

    # Deep 30-rule DMARC / DMARCbis / RUF / TLS-RPT parity via _dmarc_report (DMARC001-DMARC030)
    from remmap.rules import RULES as _ALL_RULES
    from remmap.scanners._dmarc_report.analyzer import analyze_reports as _dm_analyze
    from remmap.scanners._dmarc_report.parser import load_all_reports_from_paths as _dm_load

    candidate_paths: list[Path] = []
    if root_path.is_file():
        candidate_paths.append(root_path)
    else:
        for p in iter_files(root_path):
            suf = p.suffix.lower()
            if suf in {".gz", ".zip"} and is_dmarc_file(p, None):
                candidate_paths.append(p)
            elif suf in {".xml", ".json", ".eml", ".ruf"}:
                t_body = safe_read_text(p)
                if t_body and is_dmarc_file(p, t_body):
                    candidate_paths.append(p)

    if candidate_paths:
        try:
            loaded = _dm_load(candidate_paths)
        except Exception as exc:
            msg = str(exc)
            if not any(msg in e or "DTD/ENTITY" in e for e in result.errors):
                result.errors.append(msg)
            loaded = None
        if loaded is None:
            result.findings = deduplicate_findings(result.findings)
            return result
        has_any = bool(
            loaded.aggregate
            or loaded.forensic
            or loaded.tlsrpt
            or loaded.uninspected_files
        )
        if has_any:
            audit_res = _dm_analyze(
                loaded.aggregate,
                loaded.forensic,
                scanned_files=loaded.scanned_files,
                tlsrpt_reports=loaded.tlsrpt,
                uninspected_files=loaded.uninspected_files,
            )
            result.files_scanned = max(result.files_scanned, len(loaded.scanned_files) or len(candidate_paths))
            for item in audit_res.findings:
                rid = str(getattr(item, "rule_id", ""))
                if rid not in _ALL_RULES:
                    continue
                dom = str(getattr(item, "domain", "") or "")
                ev = str(getattr(item, "evidence", "") or "")[:200]
                t_label = dom or (rel_target(candidate_paths[0], root_path) if candidate_paths else str(target))
                result.findings.append(
                    make_finding(
                        rule_id=rid,
                        message=str(getattr(item, "message", "")),
                        target=t_label,
                        line=1,
                        evidence=ev,
                    )
                )

    result.findings = deduplicate_findings(result.findings)
    return result
