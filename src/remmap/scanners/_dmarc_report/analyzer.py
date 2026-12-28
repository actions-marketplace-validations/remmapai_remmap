"""Alignment metrics, sender classification, safe policy progression advisor, and DMARC rule engine."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from .dmarcbis import parse_dmarc_record
from .model import (
    AggregateRecord,
    AggregateReport,
    AlignmentMetrics,
    AuditResult,
    DmarcTxtRecord,
    Finding,
    ForensicReport,
    PolicyAdvice,
    PolicyPublished,
    SenderSummary,
)
from .rules import RULES_BY_ID

_FORWARDING_REASONS = frozenset({"forwarded", "mailing_list", "local_policy", "trusted_forwarder"})
_OVERRIDE_REASONS = frozenset({"local_policy", "sampled_out", "other"})


def classify_record(rec: AggregateRecord) -> str:
    """Classify an aggregate record into authorized, forwarding, misconfigured, or unknown_spoofing."""
    reason_types = {r.type.lower() for r in rec.reasons}
    if reason_types & _FORWARDING_REASONS:
        return "forwarding"
    if rec.dmarc_pass:
        if rec.dkim_evaluated == "pass" and rec.spf_evaluated != "pass" and not rec.spf_auth_pass:
            return "forwarding"
        return "authorized"
    if rec.spf_auth_pass or rec.dkim_auth_pass:
        return "misconfigured"
    return "unknown_spoofing"


@dataclass
class _SenderAcc:
    source_ip: str
    total: int = 0
    dmarc_pass: int = 0
    spf_aligned: int = 0
    dkim_aligned: int = 0
    spf_auth_pass: int = 0
    dkim_auth_pass: int = 0
    quarantined: int = 0
    rejected: int = 0
    class_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    header_froms: set[str] = field(default_factory=set)
    spf_domains: set[str] = field(default_factory=set)
    dkim_domains: set[str] = field(default_factory=set)
    override_reasons: set[str] = field(default_factory=set)


def _make_finding(
    rule_id: str,
    message: str,
    target: str,
    *,
    domain: str = "",
    source_ip: str = "",
    count: int = 0,
    remediation: str | None = None,
    severity: str | None = None,
) -> Finding:
    meta = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or meta.severity,
        title=meta.title,
        message=message,
        target=target,
        remediation=remediation or meta.remediation,
        domain=domain,
        source_ip=source_ip,
        count=count,
        rfc_ref=meta.rfc_ref,
        cwe=meta.cwe,
    )


def _build_policy_advice(
    domain: str,
    policy: PolicyPublished | None,
    txt_rec: DmarcTxtRecord | None,
    domain_records: list[AggregateRecord],
) -> PolicyAdvice:
    cur_p = (txt_rec.p if txt_rec and txt_rec.p else (policy.p if policy else "none")) or "none"
    cur_sp = (txt_rec.sp if txt_rec and txt_rec.sp else (policy.sp if policy else "")) or ""
    cur_np = (txt_rec.np if txt_rec and txt_rec.np else (policy.np if policy else "")) or ""
    cur_t = (txt_rec.t if txt_rec and txt_rec.t else (policy.t if policy else "")) or ""
    cur_pct = txt_rec.pct if (txt_rec and txt_rec.pct is not None) else (policy.pct if policy else None)
    rua = txt_rec.rua[0] if (txt_rec and txt_rec.rua) else f"mailto:dmarc@{domain or 'example.com'}"

    total = sum(r.count for r in domain_records)
    dmarc_pass = sum(r.count for r in domain_records if r.dmarc_pass)
    misconfigured = sum(r.count for r in domain_records if classify_record(r) == "misconfigured")
    fwd_failing = sum(
        r.count for r in domain_records if classify_record(r) == "forwarding" and not r.dmarc_pass
    )
    spf_only = sum(
        r.count for r in domain_records if r.spf_evaluated == "pass" and r.dkim_evaluated != "pass"
    )
    spoofing = sum(r.count for r in domain_records if classify_record(r) == "unknown_spoofing")
    pass_rate = (dmarc_pass / total * 100.0) if total else 100.0

    blockers: list[str] = []
    next_steps: list[str] = []

    if total == 0:
        blockers.append("No aggregate report volume observed yet; collect at least 7-14 days of RUA reports before enforcing.")
    if misconfigured > 0:
        pct_mis = (misconfigured / total * 100.0) if total else 0.0
        blockers.append(
            f"{misconfigured} messages ({pct_mis:.1f}%) are from misconfigured senders (pass raw SPF/DKIM but fail alignment)."
        )
    if fwd_failing > 0:
        blockers.append(
            f"{fwd_failing} forwarded/mailing-list messages failed DMARC alignment; ensure DKIM signing survives forwarding."
        )
    if total > 0 and spf_only / total > 0.20:
        blockers.append(
            f"{spf_only} messages ({spf_only / total * 100.0:.1f}%) rely solely on SPF without DKIM; forwarding could break under enforcement."
        )
    if cur_t == "y":
        blockers.append("DMARCbis testing mode (t=y) is still active.")
    if cur_pct is not None and cur_pct < 100:
        blockers.append(f"Deprecated partial enforcement pct={cur_pct} is active; advance to 100% and remove pct=.")

    if cur_p == "none":
        if total > 0 and not blockers and pass_rate >= 95.0:
            recommended = "quarantine"
            ready = True
            next_steps.append("Advance from p=none to p=quarantine and monitor RUA reports for 14 days.")
        else:
            recommended = "none"
            ready = False
            next_steps.append("Resolve listed blockers while staying at p=none, then move to p=quarantine.")
    elif cur_p == "quarantine":
        if total > 0 and not blockers and pass_rate >= 98.0:
            recommended = "reject"
            ready = True
            next_steps.append("Advance from p=quarantine to p=reject for full spoofing protection.")
        else:
            recommended = "quarantine"
            ready = False
            next_steps.append("Resolve remaining misconfigured/forwarding blockers before advancing to p=reject.")
    else:
        recommended = "reject"
        ready = len(blockers) == 0
        if ready:
            next_steps.append("Maintain p=reject and continue automated RUA regression checks in CI.")
        else:
            next_steps.append("Address active alignment blockers to prevent legitimate mail from being rejected.")

    if not cur_sp:
        next_steps.append(f"Add explicit subdomain policy sp={recommended}.")
    if not cur_np:
        next_steps.append("Add DMARCbis non-existent subdomain policy np=reject (RFC 9989).")
    if spoofing > 0 and cur_p == "none":
        next_steps.append(f"Observed {spoofing} unknown/spoofed messages; enforcing p=quarantine/reject will neutralize them.")

    sp_eff = cur_sp or recommended
    np_eff = cur_np or "reject"
    suggested = f"v=DMARC1; p={recommended}; sp={sp_eff}; np={np_eff}; adkim=r; aspf=r; rua={rua}"

    return PolicyAdvice(
        domain=domain or "<unknown>",
        current_policy=cur_p,
        recommended_policy=recommended,
        ready_to_advance=ready,
        dmarc_pass_rate=round(pass_rate, 2),
        blockers=tuple(blockers),
        next_steps=tuple(next_steps),
        suggested_record=suggested,
    )


def audit_dmarc_record(raw_record: str, domain: str = "<record>") -> tuple[DmarcTxtRecord, list[Finding]]:
    """Audit a DMARC / DMARCbis TXT record offline and return parsed record + findings."""
    rec = parse_dmarc_record(raw_record)
    findings: list[Finding] = []
    target = f"txt:{domain}"

    for err in rec.syntax_errors:
        findings.append(_make_finding("DMARC006", err, target, domain=domain))

    if rec.p == "none":
        findings.append(
            _make_finding(
                "DMARC001",
                f"DMARC record for {domain} uses monitoring-only policy p=none.",
                target,
                domain=domain,
            )
        )

    if rec.p and not rec.sp:
        findings.append(
            _make_finding(
                "DMARC002",
                f"DMARC record for {domain} omits explicit subdomain policy (sp=).",
                target,
                domain=domain,
            )
        )

    if rec.p and not rec.np:
        findings.append(
            _make_finding(
                "DMARC003",
                f"DMARC record for {domain} omits DMARCbis non-existent subdomain policy (np=).",
                target,
                domain=domain,
            )
        )

    if rec.pct is not None:
        if rec.pct < 100:
            findings.append(
                _make_finding(
                    "DMARC004",
                    f"DMARC record for {domain} uses deprecated partial enforcement pct={rec.pct}.",
                    target,
                    domain=domain,
                )
            )
        else:
            findings.append(
                _make_finding(
                    "DMARC004",
                    f"DMARC record for {domain} includes deprecated DMARCbis tag pct=100; omit pct= under RFC 9989.",
                    target,
                    domain=domain,
                    severity="info",
                )
            )

    if rec.t == "y":
        findings.append(
            _make_finding(
                "DMARC005",
                f"DMARC record for {domain} has DMARCbis testing mode enabled (t=y).",
                target,
                domain=domain,
            )
        )

    if rec.p and not rec.rua:
        findings.append(
            _make_finding(
                "DMARC007",
                f"DMARC record for {domain} has no aggregate reporting URI (rua=).",
                target,
                domain=domain,
            )
        )

    if rec.p in ("quarantine", "reject") and (rec.adkim == "r" or rec.aspf == "r"):
        findings.append(
            _make_finding(
                "DMARC012",
                f"DMARC record for {domain} uses relaxed alignment (adkim={rec.adkim}, aspf={rec.aspf}).",
                target,
                domain=domain,
            )
        )

    if rec.ruf or rec.rf:
        detail = []
        if rec.ruf:
            detail.append(f"ruf configured ({len(rec.ruf)} URI(s))")
        if rec.rf:
            detail.append(f"deprecated rf={rec.rf} tag present")
        findings.append(
            _make_finding(
                "DMARC015",
                f"DMARC record for {domain}: {', '.join(detail)}.",
                target,
                domain=domain,
            )
        )

    if rec.psd == "y" or rec.unknown_tags:
        parts = []
        if rec.psd == "y":
            parts.append("psd=y marks this domain as a Public Suffix Domain (RFC 9989)")
        if rec.unknown_tags:
            parts.append(f"unknown tag(s): {', '.join(rec.unknown_tags)}")
        findings.append(
            _make_finding(
                "DMARC018",
                f"DMARC record for {domain}: {'; '.join(parts)}.",
                target,
                domain=domain,
            )
        )

    return rec, findings


def analyze_reports(
    aggregate_reports: Iterable[AggregateReport],
    forensic_reports: Iterable[ForensicReport] = (),
    *,
    txt_record_raw: str | None = None,
    min_pass_rate: float = 95.0,
    spoofing_threshold_pct: float = 5.0,
    scanned_files: Iterable[str] = (),
    tlsrpt_reports: Iterable[Any] = (),
    spf_record: str | None = None,
    dkim_record: str | None = None,
    mta_sts_policy: str | None = None,
    bimi_record: str | None = None,
    history: dict[str, Any] | None = None,
    enable_trends: bool = True,
    uninspected_files: Iterable[str] = (),
) -> AuditResult:
    """Analyze aggregate & forensic DMARC reports and optional TXT record."""
    agg_list = list(aggregate_reports)
    for_list = list(forensic_reports)
    findings: list[Finding] = []

    txt_rec: DmarcTxtRecord | None = None
    primary_domain = agg_list[0].policy_published.domain if agg_list else ""
    if txt_record_raw:
        txt_rec, txt_findings = audit_dmarc_record(txt_record_raw, domain=primary_domain or "<record>")
        findings.extend(txt_findings)

    total = 0
    dmarc_pass = 0
    spf_auth_pass = 0
    spf_aligned_pass = 0
    dkim_auth_pass = 0
    dkim_aligned_pass = 0
    disp_none = 0
    disp_quarantine = 0
    disp_reject = 0
    auth_msgs = 0
    fwd_msgs = 0
    misconf_msgs = 0
    spoof_msgs = 0
    spf_only_msgs = 0

    senders_map: dict[str, _SenderAcc] = {}
    records_by_domain: dict[str, list[AggregateRecord]] = defaultdict(list)
    policy_by_domain: dict[str, PolicyPublished] = {}

    seen_policy_checks: set[tuple[str, str]] = set()

    for rep in agg_list:
        dom = rep.policy_published.domain or "<unknown>"
        policy_by_domain[dom] = rep.policy_published
        target = rep.source_file or dom

        pol = rep.policy_published
        if not txt_rec:
            if pol.p == "none" and (dom, "DMARC001") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC001"))
                findings.append(
                    _make_finding(
                        "DMARC001",
                        f"Published DMARC policy for {dom} is p=none (monitoring only).",
                        target,
                        domain=dom,
                    )
                )
            if not pol.sp and (dom, "DMARC002") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC002"))
                findings.append(
                    _make_finding(
                        "DMARC002",
                        f"Published DMARC policy for {dom} omits explicit subdomain policy (sp).",
                        target,
                        domain=dom,
                    )
                )
            if not pol.np and (dom, "DMARC003") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC003"))
                findings.append(
                    _make_finding(
                        "DMARC003",
                        f"Published DMARC policy for {dom} omits DMARCbis non-existent subdomain policy (np).",
                        target,
                        domain=dom,
                    )
                )
            if pol.pct is not None and pol.pct < 100 and (dom, "DMARC004") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC004"))
                findings.append(
                    _make_finding(
                        "DMARC004",
                        f"Published DMARC policy for {dom} uses deprecated partial enforcement pct={pol.pct}.",
                        target,
                        domain=dom,
                    )
                )
            if pol.t == "y" and (dom, "DMARC005") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC005"))
                findings.append(
                    _make_finding(
                        "DMARC005",
                        f"Published DMARC policy for {dom} has DMARCbis testing mode enabled (t=y).",
                        target,
                        domain=dom,
                    )
                )
            if pol.p in ("quarantine", "reject") and (pol.adkim == "r" or pol.aspf == "r") and (dom, "DMARC012") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC012"))
                findings.append(
                    _make_finding(
                        "DMARC012",
                        f"Published DMARC policy for {dom} uses relaxed alignment (adkim={pol.adkim}, aspf={pol.aspf}).",
                        target,
                        domain=dom,
                    )
                )
            if pol.psd == "y" and (dom, "DMARC018") not in seen_policy_checks:
                seen_policy_checks.add((dom, "DMARC018"))
                findings.append(
                    _make_finding(
                        "DMARC018",
                        f"Published DMARC policy for {dom} declares psd=y (Public Suffix Domain).",
                        target,
                        domain=dom,
                    )
                )

        for rec in rep.records:
            records_by_domain[dom].append(rec)
            c = rec.count
            total += c
            if rec.dmarc_pass:
                dmarc_pass += c
            if rec.spf_auth_pass:
                spf_auth_pass += c
            if rec.spf_evaluated == "pass":
                spf_aligned_pass += c
            if rec.dkim_auth_pass:
                dkim_auth_pass += c
            if rec.dkim_evaluated == "pass":
                dkim_aligned_pass += c

            if rec.disposition == "quarantine":
                disp_quarantine += c
            elif rec.disposition == "reject":
                disp_reject += c
            else:
                disp_none += c

            if rec.spf_evaluated == "pass" and rec.dkim_evaluated != "pass":
                spf_only_msgs += c

            cls = classify_record(rec)
            if cls == "authorized":
                auth_msgs += c
            elif cls == "forwarding":
                fwd_msgs += c
            elif cls == "misconfigured":
                misconf_msgs += c
            else:
                spoof_msgs += c

            ip = rec.source_ip or "<unknown>"
            acc = senders_map.get(ip)
            if acc is None:
                acc = _SenderAcc(source_ip=ip)
                senders_map[ip] = acc
            acc.total += c
            if rec.dmarc_pass:
                acc.dmarc_pass += c
            if rec.spf_evaluated == "pass":
                acc.spf_aligned += c
            if rec.dkim_evaluated == "pass":
                acc.dkim_aligned += c
            if rec.spf_auth_pass:
                acc.spf_auth_pass += c
            if rec.dkim_auth_pass:
                acc.dkim_auth_pass += c
            if rec.disposition == "quarantine":
                acc.quarantined += c
            elif rec.disposition == "reject":
                acc.rejected += c
            acc.class_counts[cls] += c
            if rec.header_from:
                acc.header_froms.add(rec.header_from)
            for s in rec.spf_results:
                if s.domain:
                    acc.spf_domains.add(s.domain)
            for d in rec.dkim_results:
                if d.domain:
                    acc.dkim_domains.add(d.domain)
            for rsn in rec.reasons:
                acc.override_reasons.add(rsn.type)

            reason_types = {r.type.lower() for r in rec.reasons}
            if cls == "forwarding" and not rec.dmarc_pass and c > 0:
                findings.append(
                    _make_finding(
                        "DMARC011",
                        f"Forwarding/mailing-list traffic from {ip} ({c} msg(s)) failed DMARC alignment for {dom}.",
                        target,
                        domain=dom,
                        source_ip=ip,
                        count=c,
                    )
                )
            if reason_types & _OVERRIDE_REASONS and c > 0:
                findings.append(
                    _make_finding(
                        "DMARC014",
                        f"Receiver applied policy override ({', '.join(sorted(reason_types & _OVERRIDE_REASONS))}) for {ip} ({c} msg(s)).",
                        target,
                        domain=dom,
                        source_ip=ip,
                        count=c,
                    )
                )

    senders: list[SenderSummary] = []
    for ip, acc in sorted(senders_map.items(), key=lambda kv: (-kv[1].total, kv[0])):
        dominant_cls = max(acc.class_counts.items(), key=lambda kv: kv[1])[0] if acc.class_counts else "unknown_spoofing"
        senders.append(
            SenderSummary(
                source_ip=ip,
                classification=dominant_cls,
                total_messages=acc.total,
                dmarc_pass_messages=acc.dmarc_pass,
                spf_aligned_messages=acc.spf_aligned,
                dkim_aligned_messages=acc.dkim_aligned,
                spf_auth_pass_messages=acc.spf_auth_pass,
                dkim_auth_pass_messages=acc.dkim_auth_pass,
                quarantined_messages=acc.quarantined,
                rejected_messages=acc.rejected,
                header_from_domains=tuple(sorted(acc.header_froms)),
                spf_domains=tuple(sorted(acc.spf_domains)),
                dkim_domains=tuple(sorted(acc.dkim_domains)),
                override_reasons=tuple(sorted(acc.override_reasons)),
            )
        )

    metrics = AlignmentMetrics(
        total_messages=total,
        dmarc_pass_count=dmarc_pass,
        dmarc_fail_count=total - dmarc_pass,
        spf_auth_pass_count=spf_auth_pass,
        spf_aligned_pass_count=spf_aligned_pass,
        dkim_auth_pass_count=dkim_auth_pass,
        dkim_aligned_pass_count=dkim_aligned_pass,
        none_disposition_count=disp_none,
        quarantined_count=disp_quarantine,
        rejected_count=disp_reject,
        authorized_messages=auth_msgs,
        forwarding_messages=fwd_msgs,
        misconfigured_messages=misconf_msgs,
        unknown_spoofing_messages=spoof_msgs,
    )

    if total > 0:
        if metrics.dmarc_pass_rate < min_pass_rate:
            findings.append(
                _make_finding(
                    "DMARC008",
                    f"Overall DMARC pass rate is {metrics.dmarc_pass_rate:.2f}% ({dmarc_pass}/{total}), below minimum threshold {min_pass_rate:.1f}%.",
                    primary_domain or "<aggregate>",
                    domain=primary_domain,
                    count=total - dmarc_pass,
                )
            )
        spoof_pct = spoof_msgs / total * 100.0
        if spoof_msgs > 0 and spoof_pct >= spoofing_threshold_pct:
            findings.append(
                _make_finding(
                    "DMARC009",
                    f"High unknown/spoofing traffic volume: {spoof_msgs} messages ({spoof_pct:.1f}%) failed both SPF and DKIM.",
                    primary_domain or "<aggregate>",
                    domain=primary_domain,
                    count=spoof_msgs,
                )
            )
        if spf_only_msgs > 0 and (spf_only_msgs / total * 100.0) >= 10.0:
            findings.append(
                _make_finding(
                    "DMARC013",
                    f"{spf_only_msgs} messages ({spf_only_msgs / total * 100.0:.1f}%) passed via SPF only without DKIM.",
                    primary_domain or "<aggregate>",
                    domain=primary_domain,
                    count=spf_only_msgs,
                )
            )

    for s in senders:
        if s.classification == "misconfigured" and s.total_messages > 0:
            dom = s.header_from_domains[0] if s.header_from_domains else primary_domain
            findings.append(
                _make_finding(
                    "DMARC010",
                    f"Sender {s.source_ip} sent {s.total_messages} message(s) passing raw SPF/DKIM (spf={','.join(s.spf_domains) or 'none'}, dkim={','.join(s.dkim_domains) or 'none'}) but failing DMARC alignment with {dom or 'Header From'}.",
                    dom or s.source_ip,
                    domain=dom,
                    source_ip=s.source_ip,
                    count=s.total_messages,
                )
            )

    for fr in for_list:
        dom = fr.reported_domain or primary_domain
        findings.append(
            _make_finding(
                "DMARC017",
                f"Forensic RUF report from {fr.source_ip or 'unknown IP'} logged auth-failure='{fr.auth_failure or 'dmarc'}' for {dom or 'unknown domain'} (PII redacted).",
                fr.source_file,
                domain=dom,
                source_ip=fr.source_ip,
                count=1,
            )
        )

    all_domains = sorted(set(records_by_domain.keys()) | ({primary_domain} if primary_domain else set()))
    if not all_domains and txt_rec:
        all_domains = ["<record>"]
    advice_list = [
        _build_policy_advice(
            dom,
            policy_by_domain.get(dom),
            txt_rec if (dom == primary_domain or dom == "<record>") else None,
            records_by_domain.get(dom, []),
        )
        for dom in all_domains
    ]

    base = AuditResult(
        domains=tuple(all_domains),
        report_count=len(agg_list),
        forensic_count=len(for_list),
        metrics=metrics,
        senders=tuple(senders),
        policy_advice=tuple(advice_list),
        findings=tuple(findings),
        txt_record=txt_rec,
        forensic_reports=tuple(for_list),
        scanned_files=tuple(scanned_files),
    )
    return _apply_extended_analysis(
        base,
        agg_list,
        for_list,
        tlsrpt_reports=list(tlsrpt_reports),
        spf_record=spf_record,
        dkim_record=dkim_record,
        mta_sts_policy=mta_sts_policy,
        bimi_record=bimi_record,
        history=history,
        enable_trends=enable_trends,
        uninspected_files=list(uninspected_files),
        txt_rec=txt_rec,
    )


_ARC_FORWARD_REASONS = frozenset({"forwarded", "mailing_list", "local_policy", "trusted_forwarder"})
_ARC_PASS_COMMENT_RE = None


def _comment_arc(rec: AggregateRecord) -> str:
    import re
    text = " ".join(r.comment for r in rec.reasons).lower()
    m = re.search(r"\barc\s*[=:]\s*(pass|fail|none)", text)
    if m:
        return m.group(1)
    if "arc pass" in text or "arc=pass" in text:
        return "pass"
    if "arc fail" in text or "arc=fail" in text:
        return "fail"
    return ""


def _apply_extended_analysis(
    base: AuditResult,
    agg_list: list[AggregateReport],
    for_list: list[ForensicReport],
    *,
    tlsrpt_reports: list[Any],
    spf_record: str | None,
    dkim_record: str | None,
    mta_sts_policy: str | None,
    bimi_record: str | None,
    history: dict[str, Any] | None,
    enable_trends: bool,
    uninspected_files: list[str],
    txt_rec: DmarcTxtRecord | None,
) -> AuditResult:
    from .dns_records import (
        audit_bimi_record,
        audit_dkim_record,
        audit_mta_sts_policy,
        audit_spf_record,
    )
    from .tlsrpt import CERTIFICATE_RESULT_TYPES, STS_RESULT_TYPES
    from .trends import analyze_trends, build_daily_series

    findings = list(base.findings)
    primary = base.domains[0] if base.domains else ""
    record_audits: dict[str, Any] = {}

    # ARC correlation on aggregate override reasons.
    for rep in agg_list:
        dom = rep.policy_published.domain or primary
        for rec in rep.records:
            reason_types = {r.type.lower() for r in rec.reasons}
            arc_reasons = reason_types & _ARC_FORWARD_REASONS
            if not arc_reasons or rec.count <= 0:
                continue
            arc = _comment_arc(rec)
            reasons_txt = ", ".join(sorted(arc_reasons))
            if arc == "pass":
                findings.append(_make_finding(
                    "DMARC023",
                    f"Receiver override ({reasons_txt}) for {rec.source_ip} ({rec.count} msg(s)) is backed by ARC pass; classified as legitimate ARC-authenticated forwarding.",
                    rep.source_file or dom,
                    domain=dom,
                    source_ip=rec.source_ip,
                    count=rec.count,
                    severity="info",
                ))
            elif arc == "fail":
                findings.append(_make_finding(
                    "DMARC023",
                    f"Receiver override ({reasons_txt}) for {rec.source_ip} ({rec.count} msg(s)) has ARC fail; do not treat this as legitimate forwarding.",
                    rep.source_file or dom,
                    domain=dom,
                    source_ip=rec.source_ip,
                    count=rec.count,
                    severity="warning",
                ))
            elif not rec.dmarc_pass:
                findings.append(_make_finding(
                    "DMARC023",
                    f"Receiver override ({reasons_txt}) for {rec.source_ip} ({rec.count} msg(s)) failed DMARC and has no ARC pass evidence; verify this is legitimate forwarding rather than spoofing.",
                    rep.source_file or dom,
                    domain=dom,
                    source_ip=rec.source_ip,
                    count=rec.count,
                    severity="warning",
                ))

    for fr in for_list:
        dom = fr.reported_domain or primary
        if not (fr.arc_headers_present or fr.arc_result):
            continue
        if fr.arc_result == "pass" or fr.arc_seal_cv == "pass":
            findings.append(_make_finding(
                "DMARC023",
                f"Forensic report for {dom or 'unknown domain'} from {fr.source_ip or 'unknown IP'} shows ARC pass"
                f"{' (ARC-Seal cv=pass)' if fr.arc_seal_cv == 'pass' else ''}; authentication failure is consistent with legitimate ARC-authenticated forwarding.",
                fr.source_file,
                domain=dom,
                source_ip=fr.source_ip,
                severity="info",
            ))
        elif fr.arc_result == "fail" or fr.arc_seal_cv == "fail":
            findings.append(_make_finding(
                "DMARC023",
                f"Forensic report for {dom or 'unknown domain'} from {fr.source_ip or 'unknown IP'} shows ARC fail; the forwarding chain is not authenticated.",
                fr.source_file,
                domain=dom,
                source_ip=fr.source_ip,
                severity="warning",
            ))
        else:
            findings.append(_make_finding(
                "DMARC023",
                f"Forensic report for {dom or 'unknown domain'} includes ARC headers without a pass result.",
                fr.source_file,
                domain=dom,
                source_ip=fr.source_ip,
                severity="info",
            ))

    # TLS-RPT findings.
    for tr in tlsrpt_reports:
        for pol in tr.policies:
            dom = pol.policy_domain or primary
            total = pol.successful_sessions + pol.failed_sessions
            target = tr.source_file or dom
            if total > 0 and pol.failed_sessions > 0:
                fail_pct = pol.failed_sessions / total * 100.0
                if fail_pct >= 1.0 or pol.failed_sessions >= 10:
                    findings.append(_make_finding(
                        "DMARC019",
                        f"TLS-RPT from {tr.organization_name} for {dom or 'unknown domain'} ({pol.policy_type}) reports {pol.failed_sessions} failed TLS session(s) out of {total} ({fail_pct:.2f}% failure).",
                        target,
                        domain=dom,
                        count=pol.failed_sessions,
                        severity="error" if fail_pct >= 10.0 else "warning",
                    ))
            by_type: dict[str, int] = {}
            hosts: dict[str, set[str]] = {}
            for fd in pol.failures:
                by_type[fd.result_type] = by_type.get(fd.result_type, 0) + fd.failed_session_count
                if fd.receiving_mx_hostname:
                    hosts.setdefault(fd.result_type, set()).add(fd.receiving_mx_hostname)
            for rtype, cnt in sorted(by_type.items()):
                host_txt = ", ".join(sorted(hosts.get(rtype, ()))) or "unspecified MX"
                if rtype in CERTIFICATE_RESULT_TYPES:
                    findings.append(_make_finding(
                        "DMARC020",
                        f"TLS-RPT for {dom or 'unknown domain'} reports {rtype} on {host_txt} ({cnt} failed session(s)).",
                        target, domain=dom, count=cnt,
                    ))
                elif rtype == "starttls-not-supported":
                    findings.append(_make_finding(
                        "DMARC021",
                        f"TLS-RPT for {dom or 'unknown domain'} reports starttls-not-supported on {host_txt} ({cnt} failed session(s)).",
                        target, domain=dom, count=cnt,
                    ))
                elif rtype in STS_RESULT_TYPES:
                    findings.append(_make_finding(
                        "DMARC022",
                        f"TLS-RPT for {dom or 'unknown domain'} reports {rtype} ({cnt} failed session(s)).",
                        target, domain=dom, count=cnt,
                    ))
            if pol.policy_type == "sts":
                for ps in pol.policy_strings:
                    if ps.lower().replace(" ", "") == "mode:testing":
                        findings.append(_make_finding(
                            "DMARC026",
                            f"TLS-RPT policy snapshot for {dom or 'unknown domain'} shows MTA-STS mode: testing.",
                            target, domain=dom, severity="warning",
                        ))
        for w in tr.warnings:
            findings.append(_make_finding(
                "DMARC019",
                f"TLS-RPT report {tr.source_file}: {w}.",
                tr.source_file,
                severity="info",
            ))

    if spf_record:
        info, fs = audit_spf_record(spf_record, _make_finding, domain=primary)
        record_audits["spf"] = info
        findings.extend(fs)
    if dkim_record:
        info, fs = audit_dkim_record(dkim_record, _make_finding, domain=primary)
        record_audits["dkim"] = info
        findings.extend(fs)
    if mta_sts_policy:
        info, fs = audit_mta_sts_policy(mta_sts_policy, _make_finding, domain=primary)
        record_audits["mta_sts"] = {k: v for k, v in info.items()}
        findings.extend(fs)

    dmarc_policy = ""
    if txt_rec and txt_rec.p:
        dmarc_policy = txt_rec.p
    elif agg_list:
        dmarc_policy = agg_list[0].policy_published.p
    if bimi_record:
        info, fs = audit_bimi_record(bimi_record, _make_finding, domain=primary, dmarc_policy=dmarc_policy)
        record_audits["bimi"] = info
        findings.extend(fs)

    series = build_daily_series(agg_list) if enable_trends else []
    if enable_trends and (len([d for d in series if d.date != "unknown"]) >= 2 or history is not None):
        findings.extend(analyze_trends(series, _make_finding, history=history, domain=primary))

    for name in uninspected_files:
        findings.append(_make_finding(
            "DMARC030",
            f"JSON file was not recognized as an SMTP TLS Reporting (RFC 8460) report and was not inspected: {name}.",
            name,
            severity="warning",
        ))

    tls_domains = sorted({d for tr in tlsrpt_reports for d in tr.domains})
    domains = tuple(sorted(set(base.domains) | set(tls_domains)))
    return replace(
        base,
        domains=domains,
        findings=tuple(findings),
        tlsrpt_reports=tuple(tlsrpt_reports),
        trend_days=tuple(d.to_dict() for d in series),
        record_audits=record_audits,
        uninspected_files=tuple(uninspected_files),
    )

