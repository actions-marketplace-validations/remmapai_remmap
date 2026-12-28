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
    """Return True if path is a DMARC XML aggregate report."""
    if path.suffix.lower() != ".xml":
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

    result.findings = deduplicate_findings(result.findings)
    return result
