"""7-Framework Compliance Crosswalk & EU CRA Evidence Pack Generator."""

from __future__ import annotations

import html as html_lib
import json
from datetime import date
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules_v022 import EU_AI_ACT_ARTICLES, OWASP_AGENTIC_TOP10

EU_CRA_MILESTONES: tuple[dict[str, str], ...] = (
    {"date": "2024-12-10", "milestone": "EU CRA Entry into Force (Regulation (EU) 2024/2847)"},
    {"date": "2026-06-11", "milestone": "Conformity Assessment Body Notification Provisions Apply"},
    {"date": "2026-09-11", "milestone": "Art. 14 Mandatory 24h Vulnerability & Incident Reporting Applies"},
    {"date": "2027-12-11", "milestone": "Full EU CRA Applicability (Annex I Security-by-Design & SBOM Mandate)"},
)

_SCANNER_TO_CONTROLS: dict[str, dict[str, list[str]]] = {
    "mcp": {
        "nist_ai_rmf": ["GOVERN-1.2", "MANAGE-2.4"],
        "soc2": ["CC6.1", "CC6.6"],
        "iso27001": ["A.5.15", "A.8.25"],
        "eu_ai_act": ["Art. 14 (Human Oversight)", "Art. 15 (Cybersecurity)"],
        "eu_cra": ["Annex I Part I (1) Secure-by-Default"],
    },
    "skill": {
        "nist_ai_rmf": ["MAP-3.5", "MANAGE-2.2"],
        "soc2": ["CC6.6", "CC7.1"],
        "iso27001": ["A.8.25", "A.8.28"],
        "eu_ai_act": ["Art. 15 (Robustness & Prompt-Injection Resilience)"],
        "eu_cra": ["Annex I Part I (2)(a) No Known Exploitable Vulnerabilities"],
    },
    "redteam": {
        "nist_ai_rmf": ["MEASURE-2.7", "MANAGE-2.4"],
        "soc2": ["CC7.1", "CC7.2"],
        "iso27001": ["A.8.8", "A.8.28"],
        "eu_ai_act": ["Art. 15 (Adversarial Robustness)"],
        "eu_cra": ["Annex I Part I (2)(b) Attack Surface Reduction"],
    },
    "sbom": {
        "nist_ai_rmf": ["GOVERN-6.1", "MAP-4.1"],
        "soc2": ["CC8.1"],
        "iso27001": ["A.5.19", "A.8.30"],
        "eu_ai_act": ["Art. 11 (Technical Documentation)"],
        "eu_cra": ["Annex I Part II (1) Machine-Readable SBOM", "Art. 13 (Supply Chain)"],
    },
    "network": {
        "nist_ai_rmf": ["MANAGE-4.1"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.21", "A.8.22"],
        "eu_ai_act": ["Art. 15 (Infrastructure Security)"],
        "eu_cra": ["Annex I Part I (2)(e) Network Segmentation & Minimization"],
    },
    "dmarc": {
        "nist_ai_rmf": ["MANAGE-4.1"],
        "soc2": ["CC6.7"],
        "iso27001": ["A.8.24"],
        "eu_ai_act": ["Art. 15 (Communication Integrity)"],
        "eu_cra": ["Annex I Part I (2)(d) Data Integrity Protection"],
    },
    "secrets": {
        "nist_ai_rmf": ["GOVERN-1.5", "MANAGE-2.4"],
        "soc2": ["CC6.1", "CC6.7"],
        "iso27001": ["A.5.17", "A.8.24"],
        "eu_ai_act": ["Art. 15 (Access Control)"],
        "eu_cra": ["Annex I Part I (2)(c) Credential Protection"],
    },
    "infra": {
        "nist_ai_rmf": ["MANAGE-2.3"],
        "soc2": ["CC6.1", "CC8.1"],
        "iso27001": ["A.8.9", "A.8.25"],
        "eu_ai_act": ["Art. 15 (Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(b) Hardened Configuration"],
    },
    "model": {
        "nist_ai_rmf": ["MAP-4.1", "MANAGE-2.2", "MANAGE-2.4"],
        "soc2": ["CC6.6", "CC8.1"],
        "iso27001": ["A.8.25", "A.8.28", "A.8.30"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)", "Art. 11 (Technical Documentation)"],
        "eu_cra": ["Annex I Part I (2)(a) No Known Exploitable Vulnerabilities", "Art. 13 (Supply Chain)"],
    },
    "bgp": {
        "nist_ai_rmf": ["MANAGE-4.1"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.21", "A.8.22"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(e) Network Segmentation & Minimization"],
    },
    "rpki": {
        "nist_ai_rmf": ["MANAGE-4.1"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.21"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(d) Data Integrity Protection"],
    },
    "mcp_auth": {
        "nist_ai_rmf": ["GOVERN-1.2", "MANAGE-2.4"],
        "soc2": ["CC6.1", "CC6.6"],
        "iso27001": ["A.5.15", "A.8.24"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(c) Access Control"],
    },
    "xmcp": {
        "nist_ai_rmf": ["MANAGE-2.4"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.24"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(d) Transport Encryption"],
    },
    "a2a": {
        "nist_ai_rmf": ["GOVERN-1.2", "MANAGE-2.4"],
        "soc2": ["CC6.1", "CC6.7"],
        "iso27001": ["A.5.15", "A.8.20"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (1) Secure-by-Default"],
    },
    "deps": {
        "nist_ai_rmf": ["GOVERN-6.1", "MAP-4.1"],
        "soc2": ["CC8.1"],
        "iso27001": ["A.5.19", "A.8.30"],
        "eu_ai_act": ["Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Art. 13 (Supply Chain)", "Annex I Part II (1) Machine-Readable SBOM"],
    },
    "trace": {
        "nist_ai_rmf": ["MEASURE-2.6", "MANAGE-4.1"],
        "soc2": ["CC7.2"],
        "iso27001": ["A.8.15"],
        "eu_ai_act": ["Art. 12 (Record-Keeping and Logging)", "Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (2)(f) Security Logging"],
    },
    "guardrails": {
        "nist_ai_rmf": ["MANAGE-2.2", "MANAGE-2.4"],
        "soc2": ["CC6.6", "CC7.1"],
        "iso27001": ["A.8.25", "A.8.28"],
        "eu_ai_act": ["Art. 14 (Human Oversight)", "Art. 15 (Accuracy, Robustness and Cybersecurity)"],
        "eu_cra": ["Annex I Part I (1) Secure-by-Default"],
    },
    "site": {
        "nist_ai_rmf": ["MEASURE-2.6"],
        "soc2": ["CC6.6", "CC6.7"],
        "iso27001": ["A.8.20", "A.8.24"],
        "eu_ai_act": ["Art. 13 (Transparency)", "Art. 15 (TLS/Transport Security)"],
        "eu_cra": ["Annex I Part I (2)(d) Transport Encryption"],
    },
}

_DEFAULT_CONTROLS = {
    "nist_ai_rmf": ["GOVERN-1.1", "MANAGE-2.1"],
    "soc2": ["CC6.1", "CC7.1"],
    "iso27001": ["A.8.25"],
    "eu_ai_act": ["Art. 9 (Risk Management)", "Art. 15 (Cybersecurity)"],
    "eu_cra": ["Annex I Part I (Security Requirements)"],
}

FRAMEWORKS = (
    "owasp_agentic",
    "owasp_mcp",
    "nist_ai_rmf",
    "soc2",
    "iso27001",
    "eu_ai_act",
    "eu_cra",
)


def _format_eu_article(art: str) -> str:
    label = EU_AI_ACT_ARTICLES.get(art)
    return f"{art} ({label})" if label and "(" not in art else art


def _controls_for_finding(f: Finding) -> dict[str, list[str]]:
    base = dict(_SCANNER_TO_CONTROLS.get(f.scanner, _DEFAULT_CONTROLS))
    out = {k: list(v) for k, v in base.items()}
    if f.owasp_agentic:
        out["owasp_agentic"] = list(f.owasp_agentic)
    if f.owasp_mcp:
        out["owasp_mcp"] = list(f.owasp_mcp)
    if f.eu_ai_act:
        merged = [_format_eu_article(a) for a in f.eu_ai_act]
        for existing in out.get("eu_ai_act", []):
            art_key = existing.split("(")[0].strip()
            if not any(m.startswith(art_key) for m in merged):
                merged.append(existing)
        out["eu_ai_act"] = merged
    return out


def build_compliance_report(
    result: ScanResult,
    *,
    framework: str = "all",
    today: date | None = None,
) -> dict[str, Any]:
    """Crosswalk a ScanResult across 7 compliance frameworks + EU CRA milestone clock."""
    req_fw = framework.strip().lower().replace("-", "_")
    if req_fw != "all" and req_fw not in FRAMEWORKS:
        raise ValueError(f"Unknown framework {framework!r}. Choose 'all' or one of: {', '.join(FRAMEWORKS)}")
    active = list(FRAMEWORKS) if req_fw == "all" else [req_fw]

    by_framework: dict[str, dict[str, list[dict[str, Any]]]] = {fw: {} for fw in active}
    for f in result.findings:
        mapped = _controls_for_finding(f)
        for fw in active:
            for ctrl in mapped.get(fw, []):
                by_framework[fw].setdefault(ctrl, []).append(
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "target": f.target,
                        "line": f.line,
                        "title": f.title,
                    }
                )

    ref_day = today or date.today()
    cra_timeline = []
    for item in EU_CRA_MILESTONES:
        d = date.fromisoformat(item["date"])
        delta = (d - ref_day).days
        cra_timeline.append(
            {
                **item,
                "status": "in_effect" if delta <= 0 else "upcoming",
                "days_remaining": max(0, delta),
            }
        )

    summary = {
        fw: {
            "impacted_controls": len(ctrls),
            "mapped_findings": sum(len(v) for v in ctrls.values()),
            "status": "pass" if not ctrls else "attention_required",
        }
        for fw, ctrls in by_framework.items()
    }

    return {
        "target": result.target,
        "files_scanned": result.files_scanned,
        "total_findings": len(result.findings),
        "framework_filter": req_fw,
        "summary": summary,
        "frameworks": by_framework,
        "owasp_agentic_catalog": dict(OWASP_AGENTIC_TOP10),
        "eu_ai_act_catalog": dict(EU_AI_ACT_ARTICLES),
        "eu_cra_timeline": cra_timeline,
    }


def format_compliance(report: dict[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(report, indent=2)
    if fmt == "markdown":
        lines = [
            "# RemMap Compliance Evidence Pack",
            f"- **Target:** {report['target']} | **Files scanned:** {report['files_scanned']} | **Total findings:** {report['total_findings']}",
            "",
            "## Framework Summary",
            "| Framework | Status | Impacted Controls | Mapped Findings |",
            "| --- | --- | ---: | ---: |",
        ]
        for fw, st in report["summary"].items():
            lines.append(f"| {fw} | {st['status']} | {st['impacted_controls']} | {st['mapped_findings']} |")
        lines.append("")
        lines.append("## EU Cyber Resilience Act (CRA) Statutory Timeline")
        for m in report["eu_cra_timeline"]:
            lines.append(f"- **{m['date']}** ({m['status']}, {m['days_remaining']}d): {m['milestone']}")
        return "\n".join(lines) + "\n"
    if fmt == "html":
        rows = "".join(
            f"<tr><td><code>{html_lib.escape(fw)}</code></td><td>{html_lib.escape(st['status'])}</td>"
            f"<td>{st['impacted_controls']}</td><td>{st['mapped_findings']}</td></tr>"
            for fw, st in report["summary"].items()
        )
        cra_rows = "".join(
            f"<li><strong>{html_lib.escape(m['date'])}</strong> ({html_lib.escape(m['status'])}): {html_lib.escape(m['milestone'])}</li>"
            for m in report["eu_cra_timeline"]
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>RemMap Compliance Evidence Pack</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%}th,td{border:1px solid #d1d5db;padding:8px;text-align:left}</style>"
            f"</head><body><h1>RemMap Compliance Evidence Pack</h1><p>Target: <code>{html_lib.escape(str(report['target']))}</code> | Findings: {report['total_findings']}</p>"
            f"<table><thead><tr><th>Framework</th><th>Status</th><th>Impacted Controls</th><th>Mapped Findings</th></tr></thead><tbody>{rows}</tbody></table>"
            f"<h2>EU CRA Statutory Timeline</h2><ul>{cra_rows}</ul></body></html>"
        )
    lines = [
        "RemMap Compliance Evidence Pack",
        f"  Target: {report['target']} | Files: {report['files_scanned']} | Findings: {report['total_findings']}",
        "  Frameworks:",
    ]
    for fw, st in report["summary"].items():
        lines.append(f"    - {fw:15s} {st['status']:18s} controls={st['impacted_controls']} findings={st['mapped_findings']}")
    owasp_ag = report["frameworks"].get("owasp_agentic", {})
    if owasp_ag:
        lines.append("  OWASP Agentic AI Top 10:")
        for code, items in sorted(owasp_ag.items()):
            title = OWASP_AGENTIC_TOP10.get(code, "")
            label = f"{code} ({title})" if title else code
            lines.append(f"    - {label}: {len(items)} finding(s)")
    eu_ai = report["frameworks"].get("eu_ai_act", {})
    if eu_ai:
        lines.append("  EU AI Act Articles:")
        for art, items in sorted(eu_ai.items()):
            lines.append(f"    - {art}: {len(items)} finding(s)")
    lines.append("  EU CRA Milestones:")
    for m in report["eu_cra_timeline"]:
        lines.append(f"    - {m['date']} [{m['status']}] {m['milestone']}")
    return "\n".join(lines) + "\n"
