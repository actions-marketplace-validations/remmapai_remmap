"""Multi-format offline parser for DMARC aggregate (RUA) XML/GZ/ZIP and forensic (RUF) AFRF/MIME reports."""

from __future__ import annotations

import email
import email.policy
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from dataclasses import dataclass, field
from typing import Iterable

from .model import (
    AggregateRecord,
    AggregateReport,
    DkimAuthResult,
    ForensicReport,
    PolicyOverrideReason,
    PolicyPublished,
    ReportMetadata,
    SpfAuthResult,
)
from .tlsrpt import TlsRptReport, looks_like_json, parse_tlsrpt_json_bytes
from .xml_safe import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_XML_BYTES,
    safe_decompress_gzip_bytes,
    safe_extract_zip_bytes,
    safe_parse_xml_bytes,
)

_EMAIL_RE = re.compile(r"([a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")
_REDACTED_HEADER_NAMES = frozenset({
    "original-rcpt-to",
    "to",
    "cc",
    "bcc",
    "delivered-to",
    "x-original-to",
    "envelope-to",
    "subject",
    "reply-to",
    "return-path",
    "from",
    "original-mail-from",
})


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1].lower()
    return tag.lower()


def _child_by_name(elem: ET.Element | None, name: str) -> ET.Element | None:
    if elem is None:
        return None
    target = name.lower()
    for child in elem:
        if _local_tag(child.tag) == target:
            return child
    return None


def _children_by_name(elem: ET.Element | None, name: str) -> list[ET.Element]:
    if elem is None:
        return []
    target = name.lower()
    return [child for child in elem if _local_tag(child.tag) == target]


def _child_text(elem: ET.Element | None, name: str, default: str = "") -> str:
    child = _child_by_name(elem, name)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def _parse_int(val: str, default: int = 0) -> int:
    try:
        return int(val.strip())
    except (ValueError, AttributeError):
        return default


def _parse_optional_int(val: str) -> int | None:
    s = val.strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return None


def parse_aggregate_xml_bytes(
    data: bytes,
    source_file: str = "<xml>",
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
) -> AggregateReport:
    """Parse a DMARC aggregate (RUA) XML report safely."""
    root = safe_parse_xml_bytes(data, max_bytes=max_bytes)
    if _local_tag(root.tag) != "feedback":
        raise ValueError(f"Not a DMARC aggregate feedback XML report (root tag: {root.tag!r})")

    meta_el = _child_by_name(root, "report_metadata")
    date_el = _child_by_name(meta_el, "date_range")
    metadata = ReportMetadata(
        org_name=_child_text(meta_el, "org_name", "unknown"),
        email=_child_text(meta_el, "email", ""),
        extra_contact_info=_child_text(meta_el, "extra_contact_info", ""),
        report_id=_child_text(meta_el, "report_id", ""),
        begin_timestamp=_parse_int(_child_text(date_el, "begin", "0")),
        end_timestamp=_parse_int(_child_text(date_el, "end", "0")),
    )

    pol_el = _child_by_name(root, "policy_published")
    policy = PolicyPublished(
        domain=_child_text(pol_el, "domain", "").lower(),
        adkim=_child_text(pol_el, "adkim", "r").lower() or "r",
        aspf=_child_text(pol_el, "aspf", "r").lower() or "r",
        p=_child_text(pol_el, "p", "none").lower() or "none",
        sp=_child_text(pol_el, "sp", "").lower(),
        np=_child_text(pol_el, "np", "").lower(),
        psd=_child_text(pol_el, "psd", "").lower(),
        t=_child_text(pol_el, "t", "").lower(),
        pct=_parse_optional_int(_child_text(pol_el, "pct", "")),
        fo=_child_text(pol_el, "fo", "").lower(),
    )

    records: list[AggregateRecord] = []
    for rec_el in _children_by_name(root, "record"):
        row_el = _child_by_name(rec_el, "row")
        pe_el = _child_by_name(row_el, "policy_evaluated")
        id_el = _child_by_name(rec_el, "identifiers")
        auth_el = _child_by_name(rec_el, "auth_results")

        reasons: list[PolicyOverrideReason] = []
        for reason_el in _children_by_name(pe_el, "reason"):
            r_type = _child_text(reason_el, "type", "").lower()
            r_comment = _child_text(reason_el, "comment", "")
            if r_type:
                reasons.append(PolicyOverrideReason(type=r_type, comment=r_comment))

        dkim_results: list[DkimAuthResult] = []
        for dkim_el in _children_by_name(auth_el, "dkim"):
            dkim_results.append(
                DkimAuthResult(
                    domain=_child_text(dkim_el, "domain", "").lower(),
                    selector=_child_text(dkim_el, "selector", ""),
                    result=_child_text(dkim_el, "result", "none").lower(),
                    human_result=_child_text(dkim_el, "human_result", ""),
                )
            )

        spf_results: list[SpfAuthResult] = []
        for spf_el in _children_by_name(auth_el, "spf"):
            spf_results.append(
                SpfAuthResult(
                    domain=_child_text(spf_el, "domain", "").lower(),
                    scope=_child_text(spf_el, "scope", "mfrom").lower(),
                    result=_child_text(spf_el, "result", "none").lower(),
                )
            )

        source_ip = _child_text(row_el, "source_ip", "")
        count = max(0, _parse_int(_child_text(row_el, "count", "0")))
        disposition = _child_text(pe_el, "disposition", "none").lower() or "none"
        dkim_eval = _child_text(pe_el, "dkim", "fail").lower() or "fail"
        spf_eval = _child_text(pe_el, "spf", "fail").lower() or "fail"

        records.append(
            AggregateRecord(
                source_ip=source_ip,
                count=count,
                disposition=disposition,
                dkim_evaluated=dkim_eval,
                spf_evaluated=spf_eval,
                header_from=_child_text(id_el, "header_from", policy.domain).lower(),
                envelope_from=_child_text(id_el, "envelope_from", "").lower(),
                envelope_to=_child_text(id_el, "envelope_to", "").lower(),
                reasons=tuple(reasons),
                dkim_results=tuple(dkim_results),
                spf_results=tuple(spf_results),
                source_file=source_file,
            )
        )

    return AggregateReport(
        metadata=metadata,
        policy_published=policy,
        records=tuple(records),
        source_file=source_file,
    )


def parse_aggregate_xml_text(text: str, source_file: str = "<xml>") -> AggregateReport:
    return parse_aggregate_xml_bytes(text.encode("utf-8"), source_file=source_file)


def _extract_domain_only(value: str) -> str:
    """Extract only the domain portion from an email address or header, discarding local-part PII."""
    if not value:
        return ""
    m = _EMAIL_RE.search(value)
    if m:
        return m.group(2).lower()
    cleaned = value.strip().strip("<>").lower()
    if "@" in cleaned:
        return cleaned.split("@", 1)[1]
    return cleaned


def _scrub_pii_text(value: str) -> str:
    """Redact any email local-parts in diagnostic strings while preserving domains."""
    if not value:
        return ""
    return _EMAIL_RE.sub(r"[REDACTED]@\2", value).strip()


def _parse_kv_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        if line[0] in (" ", "\t") and current_key:
            fields[current_key] = f"{fields[current_key]} {line.strip()}".strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            current_key = k.strip().lower()
            fields[current_key] = v.strip()
    return fields


def parse_forensic_bytes(data: bytes, source_file: str = "<forensic>") -> ForensicReport:
    """Parse a DMARC forensic (RUF) AFRF/MIME message and strip all recipient/body PII."""
    msg = email.message_from_bytes(data, policy=email.policy.default)
    redacted_fields: set[str] = set()
    feedback_fields: dict[str, str] = {}
    orig_headers: dict[str, str] = {}

    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            if ctype == "message/feedback-report":
                payload = part.get_payload(decode=True)
                if payload is None:
                    sub = part.get_payload()
                    if isinstance(sub, list):
                        for item in sub:
                            if hasattr(item, "items"):
                                for hk, hv in item.items():
                                    feedback_fields[hk.lower()] = str(hv).strip()
                            else:
                                feedback_fields.update(_parse_kv_fields(str(item)))
                    elif hasattr(sub, "items"):
                        for hk, hv in sub.items():
                            feedback_fields[hk.lower()] = str(hv).strip()
                    else:
                        feedback_fields.update(_parse_kv_fields(str(sub)))
                else:
                    text = payload.decode("utf-8", errors="replace")
                    feedback_fields.update(_parse_kv_fields(text))
            elif ctype in ("message/rfc822", "text/rfc822-headers"):
                payload = part.get_payload(decode=True)
                if payload is None:
                    sub = part.get_payload()
                    if isinstance(sub, list) and sub:
                        sub_msg = sub[0]
                        for hk, hv in sub_msg.items():
                            orig_headers[hk.lower()] = str(hv)
                        redacted_fields.add("original_message_body")
                    else:
                        orig_headers.update(_parse_kv_fields(str(sub)))
                else:
                    sub_msg = email.message_from_bytes(payload, policy=email.policy.default)
                    for hk, hv in sub_msg.items():
                        orig_headers[hk.lower()] = str(hv)
                    if sub_msg.get_payload():
                        redacted_fields.add("original_message_body")
            elif ctype.startswith("text/"):
                redacted_fields.add("narrative_body")
    else:
        raw_text = data.decode("utf-8", errors="replace")
        feedback_fields.update(_parse_kv_fields(raw_text))

    for src_map in (feedback_fields, orig_headers):
        for hk in list(src_map.keys()):
            if hk in _REDACTED_HEADER_NAMES:
                redacted_fields.add(hk)

    for hk in msg.keys():
        if hk.lower() in _REDACTED_HEADER_NAMES:
            redacted_fields.add(f"outer_{hk.lower()}")

    if not feedback_fields.get("feedback-type") and not feedback_fields.get("source-ip") and not feedback_fields.get("auth-failure"):
        raise ValueError(f"Not a recognizable DMARC forensic (AFRF/RUF) report: {source_file}")

    orig_env_domain = _extract_domain_only(
        feedback_fields.get("original-mail-from", "") or orig_headers.get("return-path", "")
    )
    orig_from_domain = _extract_domain_only(orig_headers.get("from", ""))
    reported_domain = (
        feedback_fields.get("reported-domain", "").lower()
        or orig_from_domain
        or orig_env_domain
    )
    auth_results = _scrub_pii_text(
        feedback_fields.get("authentication-results", "") or orig_headers.get("authentication-results", "")
    )
    arc_result, arc_seal_cv, arc_present = extract_arc_signals(
        "\n".join(
            [
                feedback_fields.get("authentication-results", ""),
                orig_headers.get("authentication-results", ""),
                orig_headers.get("arc-authentication-results", ""),
                orig_headers.get("arc-seal", ""),
                feedback_fields.get("arc-authentication-results", ""),
                feedback_fields.get("arc-seal", ""),
                data.decode("utf-8", errors="replace")[:200000],
            ]
        )
    )

    return ForensicReport(
        source_file=source_file,
        feedback_type=feedback_fields.get("feedback-type", "").lower(),
        version=feedback_fields.get("version", ""),
        user_agent=feedback_fields.get("user-agent", ""),
        arrival_date=feedback_fields.get("arrival-date", ""),
        source_ip=feedback_fields.get("source-ip", ""),
        auth_failure=feedback_fields.get("auth-failure", "").lower(),
        reported_domain=reported_domain,
        dkim_domain=feedback_fields.get("dkim-domain", "").lower(),
        spf_domain=feedback_fields.get("spf-domain", "").lower(),
        delivery_result=feedback_fields.get("delivery-result", "").lower(),
        identity_alignment=feedback_fields.get("identity-alignment", "").lower(),
        original_envelope_domain=orig_env_domain,
        original_header_from_domain=orig_from_domain,
        authentication_results_summary=auth_results,
        arc_result=arc_result,
        arc_seal_cv=arc_seal_cv,
        arc_headers_present=arc_present,
        pii_redacted=True,
        redacted_fields=tuple(sorted(redacted_fields)),
    )



_ARC_RESULT_RE = re.compile(r"\barc\s*=\s*(pass|fail|none)", re.IGNORECASE)
_ARC_CV_RE = re.compile(r"\bcv\s*=\s*(none|pass|fail)", re.IGNORECASE)
_ARC_HEADER_RE = re.compile(r"^arc-(seal|authentication-results|message-signature)\s*:", re.IGNORECASE | re.MULTILINE)


def extract_arc_signals(text: str) -> tuple[str, str, bool]:
    """Return (arc=<result>, ARC-Seal cv=<value>, arc_headers_present) from header text."""
    if not text:
        return "", "", False
    unfolded = re.sub(r"\r?\n[ \t]+", " ", text)
    present = bool(_ARC_HEADER_RE.search(unfolded))
    arc = ""
    m = _ARC_RESULT_RE.search(unfolded)
    if m:
        arc = m.group(1).lower()
        present = True
    cv = ""
    seal_lines = [ln for ln in unfolded.splitlines() if ln.lower().lstrip().startswith("arc-seal:")]
    for ln in seal_lines:
        cm = _ARC_CV_RE.search(ln)
        if cm:
            cv = cm.group(1).lower()
    if not arc and cv in ("pass", "fail"):
        arc = cv
    return arc, cv, present

def _looks_like_xml(data: bytes) -> bool:
    head = data.lstrip()[:256]
    return head.startswith((b"<?xml", b"<feedback", b"\xef\xbb\xbf<?xml", b"\xef\xbb\xbf<feedback", b"<!"))


def _looks_like_forensic(data: bytes) -> bool:
    head = data[:4096].lower()
    return (
        b"feedback-type:" in head
        or b"report-type=feedback-report" in head
        or b"message/feedback-report" in head
        or b"auth-failure:" in head
    )


@dataclass
class LoadedReports:
    """All report types discovered from input paths."""

    aggregate: list[AggregateReport] = field(default_factory=list)
    forensic: list[ForensicReport] = field(default_factory=list)
    tlsrpt: list[TlsRptReport] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    uninspected_files: list[str] = field(default_factory=list)


def parse_all_report_bytes(
    data: bytes,
    filename: str = "<input>",
    *,
    max_xml_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    lenient_json: bool = False,
    uninspected: list[str] | None = None,
) -> tuple[list[AggregateReport], list[ForensicReport], list[TlsRptReport]]:
    """Parse .xml, .gz, .zip, forensic .eml/.afrf, and TLS-RPT .json/.json.gz bytes."""
    lower = filename.lower()
    agg_reports: list[AggregateReport] = []
    for_reports: list[ForensicReport] = []
    tls_reports: list[TlsRptReport] = []

    if lower.endswith(".zip") or data[:4] == b"PK\x03\x04":
        members = safe_extract_zip_bytes(
            data,
            label=filename,
            max_total_bytes=max_archive_bytes,
            max_member_bytes=max_xml_bytes,
        )
        for member_name, member_bytes in members:
            sub_agg, sub_for, sub_tls = parse_all_report_bytes(
                member_bytes,
                filename=f"{filename}:{member_name}",
                max_xml_bytes=max_xml_bytes,
                max_archive_bytes=max_archive_bytes,
                lenient_json=lenient_json or not member_name.lower().endswith(".json"),
                uninspected=uninspected,
            )
            agg_reports.extend(sub_agg)
            for_reports.extend(sub_for)
            tls_reports.extend(sub_tls)
        return agg_reports, for_reports, tls_reports

    if lower.endswith(".gz") or data[:2] == b"\x1f\x8b":
        inner = safe_decompress_gzip_bytes(data, label=filename, max_bytes=max_xml_bytes)
        inner_name = filename[:-3] if lower.endswith(".gz") else f"{filename}:inner"
        return parse_all_report_bytes(
            inner,
            filename=inner_name,
            max_xml_bytes=max_xml_bytes,
            max_archive_bytes=max_archive_bytes,
            lenient_json=lenient_json,
            uninspected=uninspected,
        )

    if lower.endswith(".xml") or _looks_like_xml(data):
        agg_reports.append(parse_aggregate_xml_bytes(data, source_file=filename, max_bytes=max_xml_bytes))
        return agg_reports, for_reports, tls_reports

    if lower.endswith(".json") or (looks_like_json(data) and not _looks_like_forensic(data)):
        try:
            tls_reports.append(parse_tlsrpt_json_bytes(data, source_file=filename, max_bytes=max_xml_bytes))
        except ValueError:
            if not lenient_json:
                raise
            if uninspected is not None:
                uninspected.append(filename)
        return agg_reports, for_reports, tls_reports

    if lower.endswith((".eml", ".afrf", ".ruf", ".msg", ".txt")) or _looks_like_forensic(data):
        for_reports.append(parse_forensic_bytes(data, source_file=filename))
        return agg_reports, for_reports, tls_reports

    raise ValueError(f"Unsupported or unrecognized DMARC/TLS-RPT report format: {filename}")


def parse_report_bytes(
    data: bytes,
    filename: str = "<input>",
    *,
    max_xml_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> tuple[list[AggregateReport], list[ForensicReport]]:
    """Parse raw bytes of .xml, .gz, .zip, or forensic .eml/.afrf into aggregate and forensic reports."""
    agg, foren, _tls = parse_all_report_bytes(
        data,
        filename=filename,
        max_xml_bytes=max_xml_bytes,
        max_archive_bytes=max_archive_bytes,
    )
    return agg, foren


def load_all_reports_from_paths(
    paths: Iterable[str | Path],
    *,
    max_xml_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> LoadedReports:
    """Load DMARC aggregate, forensic, and TLS-RPT reports from files, archives, and directories."""
    supported_exts = {".xml", ".gz", ".zip", ".eml", ".afrf", ".ruf", ".json"}
    loaded = LoadedReports()
    file_queue: list[tuple[Path, bool]] = []
    for raw_p in paths:
        p = Path(raw_p)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {p}")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in supported_exts:
                    file_queue.append((child, True))
        elif p.is_file():
            file_queue.append((p, False))

    for fpath, from_dir in file_queue:
        data = fpath.read_bytes()
        sub_agg, sub_for, sub_tls = parse_all_report_bytes(
            data,
            filename=str(fpath),
            max_xml_bytes=max_xml_bytes,
            max_archive_bytes=max_archive_bytes,
            lenient_json=from_dir,
            uninspected=loaded.uninspected_files,
        )
        loaded.aggregate.extend(sub_agg)
        loaded.forensic.extend(sub_for)
        loaded.tlsrpt.extend(sub_tls)
        loaded.scanned_files.append(str(fpath))
    return loaded


def load_reports_from_paths(
    paths: Iterable[str | Path],
    *,
    max_xml_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> tuple[list[AggregateReport], list[ForensicReport], list[str]]:
    """Load all DMARC aggregate & forensic reports from files, archives, and directories."""
    loaded = load_all_reports_from_paths(
        paths,
        max_xml_bytes=max_xml_bytes,
        max_archive_bytes=max_archive_bytes,
    )
    return loaded.aggregate, loaded.forensic, loaded.scanned_files
