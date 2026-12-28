"""Data models for DMARC aggregate (RUA), forensic (RUF), DMARCbis records, and audit results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class PolicyOverrideReason:
    type: str
    comment: str = ""


@dataclass(frozen=True)
class DkimAuthResult:
    domain: str
    result: str
    selector: str = ""
    human_result: str = ""


@dataclass(frozen=True)
class SpfAuthResult:
    domain: str
    result: str
    scope: str = "mfrom"


@dataclass(frozen=True)
class ReportMetadata:
    org_name: str
    email: str = ""
    extra_contact_info: str = ""
    report_id: str = ""
    begin_timestamp: int = 0
    end_timestamp: int = 0


@dataclass(frozen=True)
class PolicyPublished:
    domain: str
    adkim: str = "r"
    aspf: str = "r"
    p: str = "none"
    sp: str = ""
    np: str = ""
    psd: str = ""
    t: str = ""
    pct: int | None = None
    fo: str = ""


@dataclass(frozen=True)
class AggregateRecord:
    source_ip: str
    count: int
    disposition: str
    dkim_evaluated: str  # "pass" or "fail"
    spf_evaluated: str   # "pass" or "fail"
    header_from: str = ""
    envelope_from: str = ""
    envelope_to: str = ""
    reasons: tuple[PolicyOverrideReason, ...] = ()
    dkim_results: tuple[DkimAuthResult, ...] = ()
    spf_results: tuple[SpfAuthResult, ...] = ()
    source_file: str = ""

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_evaluated == "pass" or self.spf_evaluated == "pass"

    @property
    def spf_auth_pass(self) -> bool:
        return any(r.result == "pass" for r in self.spf_results)

    @property
    def dkim_auth_pass(self) -> bool:
        return any(r.result == "pass" for r in self.dkim_results)


@dataclass(frozen=True)
class AggregateReport:
    metadata: ReportMetadata
    policy_published: PolicyPublished
    records: tuple[AggregateRecord, ...]
    source_file: str = ""


@dataclass(frozen=True)
class ForensicReport:
    """Privacy-safe DMARC forensic (RUF/AFRF) report with recipient & body PII stripped."""

    source_file: str
    feedback_type: str = ""
    version: str = ""
    user_agent: str = ""
    arrival_date: str = ""
    source_ip: str = ""
    auth_failure: str = ""
    reported_domain: str = ""
    dkim_domain: str = ""
    spf_domain: str = ""
    delivery_result: str = ""
    identity_alignment: str = ""
    original_envelope_domain: str = ""
    original_header_from_domain: str = ""
    authentication_results_summary: str = ""
    arc_result: str = ""
    arc_seal_cv: str = ""
    arc_headers_present: bool = False
    pii_redacted: bool = True
    redacted_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class DmarcTxtRecord:
    raw: str
    version: str = ""
    p: str = ""
    sp: str = ""
    np: str = ""
    psd: str = ""
    t: str = ""
    adkim: str = "r"
    aspf: str = "r"
    fo: str = "0"
    rua: tuple[str, ...] = ()
    ruf: tuple[str, ...] = ()
    ri: int | None = None
    pct: int | None = None
    rf: str = ""
    unknown_tags: tuple[str, ...] = ()
    duplicate_tags: tuple[str, ...] = ()
    syntax_errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    tags: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SenderSummary:
    source_ip: str
    classification: str  # authorized | forwarding | misconfigured | unknown_spoofing
    total_messages: int
    dmarc_pass_messages: int
    spf_aligned_messages: int
    dkim_aligned_messages: int
    spf_auth_pass_messages: int
    dkim_auth_pass_messages: int
    quarantined_messages: int
    rejected_messages: int
    header_from_domains: tuple[str, ...] = ()
    spf_domains: tuple[str, ...] = ()
    dkim_domains: tuple[str, ...] = ()
    override_reasons: tuple[str, ...] = ()

    @property
    def dmarc_pass_rate(self) -> float:
        return (self.dmarc_pass_messages / self.total_messages * 100.0) if self.total_messages else 0.0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["dmarc_pass_rate"] = round(self.dmarc_pass_rate, 2)
        return d


@dataclass(frozen=True)
class PolicyAdvice:
    domain: str
    current_policy: str
    recommended_policy: str
    ready_to_advance: bool
    dmarc_pass_rate: float
    blockers: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()
    suggested_record: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # error | warning | info
    title: str
    message: str
    target: str
    remediation: str
    domain: str = ""
    source_ip: str = ""
    count: int = 0
    rfc_ref: str = ""
    cwe: str = ""

    def fingerprint(self) -> str:
        return f"{self.rule_id}|{self.domain}|{self.source_ip}|{self.target}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AlignmentMetrics:
    total_messages: int = 0
    dmarc_pass_count: int = 0
    dmarc_fail_count: int = 0
    spf_auth_pass_count: int = 0
    spf_aligned_pass_count: int = 0
    dkim_auth_pass_count: int = 0
    dkim_aligned_pass_count: int = 0
    none_disposition_count: int = 0
    quarantined_count: int = 0
    rejected_count: int = 0
    authorized_messages: int = 0
    forwarding_messages: int = 0
    misconfigured_messages: int = 0
    unknown_spoofing_messages: int = 0

    @property
    def dmarc_pass_rate(self) -> float:
        return (self.dmarc_pass_count / self.total_messages * 100.0) if self.total_messages else 100.0

    @property
    def spf_auth_pass_rate(self) -> float:
        return (self.spf_auth_pass_count / self.total_messages * 100.0) if self.total_messages else 0.0

    @property
    def spf_aligned_pass_rate(self) -> float:
        return (self.spf_aligned_pass_count / self.total_messages * 100.0) if self.total_messages else 0.0

    @property
    def dkim_auth_pass_rate(self) -> float:
        return (self.dkim_auth_pass_count / self.total_messages * 100.0) if self.total_messages else 0.0

    @property
    def dkim_aligned_pass_rate(self) -> float:
        return (self.dkim_aligned_pass_count / self.total_messages * 100.0) if self.total_messages else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_messages": self.total_messages,
            "dmarc_pass_count": self.dmarc_pass_count,
            "dmarc_fail_count": self.dmarc_fail_count,
            "dmarc_pass_rate": round(self.dmarc_pass_rate, 2),
            "spf_auth_pass_count": self.spf_auth_pass_count,
            "spf_auth_pass_rate": round(self.spf_auth_pass_rate, 2),
            "spf_aligned_pass_count": self.spf_aligned_pass_count,
            "spf_aligned_pass_rate": round(self.spf_aligned_pass_rate, 2),
            "dkim_auth_pass_count": self.dkim_auth_pass_count,
            "dkim_auth_pass_rate": round(self.dkim_auth_pass_rate, 2),
            "dkim_aligned_pass_count": self.dkim_aligned_pass_count,
            "dkim_aligned_pass_rate": round(self.dkim_aligned_pass_rate, 2),
            "none_disposition_count": self.none_disposition_count,
            "quarantined_count": self.quarantined_count,
            "rejected_count": self.rejected_count,
            "authorized_messages": self.authorized_messages,
            "forwarding_messages": self.forwarding_messages,
            "misconfigured_messages": self.misconfigured_messages,
            "unknown_spoofing_messages": self.unknown_spoofing_messages,
        }


@dataclass(frozen=True)
class AuditResult:
    domains: tuple[str, ...]
    report_count: int
    forensic_count: int
    metrics: AlignmentMetrics
    senders: tuple[SenderSummary, ...]
    policy_advice: tuple[PolicyAdvice, ...]
    findings: tuple[Finding, ...]
    txt_record: DmarcTxtRecord | None = None
    forensic_reports: tuple[ForensicReport, ...] = ()
    scanned_files: tuple[str, ...] = ()
    tlsrpt_reports: tuple[Any, ...] = ()
    trend_days: tuple[dict[str, Any], ...] = ()
    record_audits: dict[str, Any] = field(default_factory=dict)
    uninspected_files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "domains": list(self.domains),
            "report_count": self.report_count,
            "forensic_count": self.forensic_count,
            "scanned_files": list(self.scanned_files),
            "metrics": self.metrics.to_dict(),
            "senders": [s.to_dict() for s in self.senders],
            "policy_advice": [p.to_dict() for p in self.policy_advice],
            "txt_record": asdict(self.txt_record) if self.txt_record else None,
            "forensic_reports": [asdict(f) for f in self.forensic_reports],
            "tlsrpt_reports": [t.to_dict() for t in self.tlsrpt_reports],
            "trend_days": [dict(d) for d in self.trend_days],
            "record_audits": dict(self.record_audits),
            "uninspected_files": list(self.uninspected_files),
            "findings": [f.to_dict() for f in self.findings],
        }
