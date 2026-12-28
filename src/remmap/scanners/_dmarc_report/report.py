"""Output formatters: text, json, markdown, standalone html (zero external assets), csv, and SARIF 2.1.0."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from . import __version__
from .model import AuditResult
from .rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/remmapai/remmap-dmarc-report"

_SARIF_LEVEL = {
    "error": "error",
    "warning": "warning",
    "info": "note",
}


def format_text(result: AuditResult) -> str:
    m = result.metrics
    lines: list[str] = [
        f"remmap-dmarc-report v{__version__}",
        f"Domains: {', '.join(result.domains) or 'none'} | Aggregate reports: {result.report_count} | Forensic reports: {result.forensic_count}",
        "-" * 72,
    ]
    if m.total_messages > 0:
        lines.extend([
            f"Total messages:   {m.total_messages}",
            f"DMARC pass rate:  {m.dmarc_pass_rate:.2f}% ({m.dmarc_pass_count} pass / {m.dmarc_fail_count} fail)",
            f"SPF alignment:    {m.spf_aligned_pass_rate:.2f}% aligned ({m.spf_auth_pass_rate:.2f}% raw auth pass)",
            f"DKIM alignment:   {m.dkim_aligned_pass_rate:.2f}% aligned ({m.dkim_auth_pass_rate:.2f}% raw auth pass)",
            f"Dispositions:     none={m.none_disposition_count}, quarantine={m.quarantined_count}, reject={m.rejected_count}",
            f"Sender classes:   authorized={m.authorized_messages}, forwarding={m.forwarding_messages}, "
            f"misconfigured={m.misconfigured_messages}, unknown/spoofing={m.unknown_spoofing_messages}",
        ])
    if result.senders:
        lines.append("")
        lines.append("Top Senders:")
        for s in result.senders[:20]:
            lines.append(
                f"  - {s.source_ip:<18} [{s.classification:<16}] msgs={s.total_messages:<6} "
                f"dmarc={s.dmarc_pass_rate:6.2f}% spf_al={s.spf_aligned_messages} dkim_al={s.dkim_aligned_messages}"
            )
    if result.policy_advice:
        lines.append("")
        lines.append("Policy Progression Advisor:")
        for adv in result.policy_advice:
            status = "READY" if adv.ready_to_advance else "HOLD"
            lines.append(
                f"  - {adv.domain}: p={adv.current_policy} -> recommended p={adv.recommended_policy} [{status}] "
                f"(pass rate {adv.dmarc_pass_rate:.2f}%)"
            )
            for b in adv.blockers:
                lines.append(f"      blocker: {b}")
            lines.append(f"      suggested TXT: {adv.suggested_record}")
    if result.tlsrpt_reports:
        lines.append("")
        lines.append(f"TLS-RPT reports ({len(result.tlsrpt_reports)}):")
        for tr in result.tlsrpt_reports:
            total = tr.successful_sessions + tr.failed_sessions
            rate = (tr.successful_sessions / total * 100.0) if total else 100.0
            lines.append(
                f"  - {tr.organization_name} {', '.join(tr.domains) or 'unknown domain'}: "
                f"success={tr.successful_sessions} failure={tr.failed_sessions} success_rate={rate:.2f}%"
            )
    if result.trend_days:
        lines.append("")
        lines.append("Daily Trend:")
        for day in result.trend_days:
            lines.append(
                f"  - {day.get('date')}: msgs={day.get('total_messages')} "
                f"pass_rate={day.get('pass_rate')}% spoofing={day.get('spoofing_messages')}"
            )
    if result.uninspected_files:
        lines.append("")
        lines.append("Not inspected:")
        for name in result.uninspected_files:
            lines.append(f"  - {name}")
    lines.append("")
    lines.append(f"Findings ({len(result.findings)}):")
    if not result.findings:
        lines.append("  No findings.")
    else:
        for f in result.findings:
            lines.append(f"  [{f.severity.upper()}] {f.rule_id} ({f.target}): {f.message}")
            lines.append(f"      Remediation: {f.remediation}")
    return "\n".join(lines) + "\n"


def format_json(result: AuditResult) -> str:
    payload = {
        "tool": "remmap-dmarc-report",
        "version": __version__,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: AuditResult) -> str:
    m = result.metrics
    bt = chr(96)
    dom_list = ", ".join(f"{bt}{d}{bt}" for d in result.domains) or "none"
    lines: list[str] = [
        f"# DMARC Report Audit ({bt}remmap-dmarc-report{bt} v{__version__})",
        "",
        f"- **Domains:** {dom_list}",
        f"- **Aggregate Reports:** {result.report_count} | **Forensic Reports (PII redacted):** {result.forensic_count}",
        "",
    ]
    if m.total_messages > 0:
        lines.extend([
            "## Alignment & Delivery Summary",
            "",
            "| Metric | Count | Rate |",
            "| --- | ---: | ---: |",
            f"| Total Messages | {m.total_messages} | 100.00% |",
            f"| DMARC Pass | {m.dmarc_pass_count} | {m.dmarc_pass_rate:.2f}% |",
            f"| SPF Aligned Pass | {m.spf_aligned_pass_count} | {m.spf_aligned_pass_rate:.2f}% |",
            f"| SPF Raw Auth Pass | {m.spf_auth_pass_count} | {m.spf_auth_pass_rate:.2f}% |",
            f"| DKIM Aligned Pass | {m.dkim_aligned_pass_count} | {m.dkim_aligned_pass_rate:.2f}% |",
            f"| DKIM Raw Auth Pass | {m.dkim_auth_pass_count} | {m.dkim_auth_pass_rate:.2f}% |",
            f"| Authorized | {m.authorized_messages} | {m.authorized_messages / m.total_messages * 100:.2f}% |",
            f"| Forwarding | {m.forwarding_messages} | {m.forwarding_messages / m.total_messages * 100:.2f}% |",
            f"| Misconfigured | {m.misconfigured_messages} | {m.misconfigured_messages / m.total_messages * 100:.2f}% |",
            f"| Unknown / Spoofing | {m.unknown_spoofing_messages} | {m.unknown_spoofing_messages / m.total_messages * 100:.2f}% |",
            "",
        ])
    if result.senders:
        lines.extend([
            "## Sender Breakdown",
            "",
            "| Source IP | Classification | Messages | DMARC Pass | SPF Aligned | DKIM Aligned |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ])
        for s in result.senders:
            lines.append(
                f"| {bt}{s.source_ip}{bt} | {bt}{s.classification}{bt} | {s.total_messages} | {s.dmarc_pass_rate:.2f}% "
                f"| {s.spf_aligned_messages} | {s.dkim_aligned_messages} |"
            )
        lines.append("")
    if result.policy_advice:
        lines.extend(["## Safe Policy Progression Advisor", ""])
        for adv in result.policy_advice:
            lines.append(
                f"### {bt}{adv.domain}{bt}: {bt}p={adv.current_policy}{bt} -> {bt}p={adv.recommended_policy}{bt} "
                f"({'Ready' if adv.ready_to_advance else 'Hold'})"
            )
            if adv.blockers:
                lines.append("- **Blockers:**")
                for b in adv.blockers:
                    lines.append(f"  - {b}")
            lines.append(f"- **Suggested DMARCbis TXT:** {bt}{adv.suggested_record}{bt}")
            lines.append("")
    lines.extend([f"## Findings ({len(result.findings)})", ""])
    if not result.findings:
        lines.append("No findings.")
    else:
        lines.extend([
            "| Rule | Severity | Target | Details | Remediation |",
            "| --- | --- | --- | --- | --- |",
        ])
        for f in result.findings:
            lines.append(
                f"| {bt}{f.rule_id}{bt} | {bt}{f.severity}{bt} | {bt}{f.target}{bt} | {f.message} | {f.remediation} |"
            )
    return "\n".join(lines) + "\n"


def format_csv(result: AuditResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "record_type",
        "domain",
        "source_ip",
        "classification_or_rule",
        "severity",
        "total_messages",
        "dmarc_pass_rate",
        "spf_aligned",
        "dkim_aligned",
        "details",
    ])
    for s in result.senders:
        writer.writerow([
            "sender",
            ",".join(s.header_from_domains),
            s.source_ip,
            s.classification,
            "",
            s.total_messages,
            f"{s.dmarc_pass_rate:.2f}",
            s.spf_aligned_messages,
            s.dkim_aligned_messages,
            f"spf={','.join(s.spf_domains)};dkim={','.join(s.dkim_domains)}",
        ])
    for f in result.findings:
        writer.writerow([
            "finding",
            f.domain,
            f.source_ip,
            f.rule_id,
            f.severity,
            f.count,
            "",
            "",
            "",
            f.message,
        ])
    return buf.getvalue()


def format_html(result: AuditResult) -> str:
    """Render a standalone, self-contained HTML report with zero external CDN or script dependencies."""
    esc = html.escape
    m = result.metrics
    dom_str = ", ".join(result.domains) if result.domains else "none"

    sender_rows = []
    for s in result.senders:
        badge_cls = {
            "authorized": "ok",
            "forwarding": "info",
            "misconfigured": "warn",
            "unknown_spoofing": "err",
        }.get(s.classification, "info")
        sender_rows.append(
            f"<tr><td><code>{esc(s.source_ip)}</code></td>"
            f"<td><span class='badge {badge_cls}'>{esc(s.classification)}</span></td>"
            f"<td class='num'>{s.total_messages}</td>"
            f"<td class='num'>{s.dmarc_pass_rate:.2f}%</td>"
            f"<td class='num'>{s.spf_aligned_messages}</td>"
            f"<td class='num'>{s.dkim_aligned_messages}</td>"
            f"<td>{esc(', '.join(s.header_from_domains))}</td></tr>"
        )

    finding_rows = []
    for f in result.findings:
        sev_cls = {"error": "err", "warning": "warn", "info": "info"}.get(f.severity, "info")
        finding_rows.append(
            f"<tr><td><code>{esc(f.rule_id)}</code></td>"
            f"<td><span class='badge {sev_cls}'>{esc(f.severity.upper())}</span></td>"
            f"<td><code>{esc(f.target)}</code></td>"
            f"<td>{esc(f.message)}</td>"
            f"<td>{esc(f.remediation)}</td></tr>"
        )

    advice_cards = []
    for adv in result.policy_advice:
        blockers_html = (
            "<ul>" + "".join(f"<li>{esc(b)}</li>" for b in adv.blockers) + "</ul>"
            if adv.blockers
            else "<p class='muted'>No blockers detected.</p>"
        )
        badge = "<span class='badge ok'>READY</span>" if adv.ready_to_advance else "<span class='badge warn'>HOLD</span>"
        advice_cards.append(
            f"<div class='card'>"
            f"<h3>{esc(adv.domain)} &mdash; <code>p={esc(adv.current_policy)}</code> &rarr; "
            f"<code>p={esc(adv.recommended_policy)}</code> {badge}</h3>"
            f"<p>Pass rate: <strong>{adv.dmarc_pass_rate:.2f}%</strong></p>"
            f"<div><strong>Blockers:</strong>{blockers_html}</div>"
            f"<p><strong>Suggested DMARCbis TXT:</strong><br><code>{esc(adv.suggested_record)}</code></p>"
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DMARC Report Audit &mdash; {esc(dom_str)}</title>
<style>
  :root {{ color-scheme: light dark; --bg: #ffffff; --fg: #111827; --muted: #6b7280; --card: #f9fafb; --border: #e5e7eb; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg: #0f172a; --fg: #f1f5f9; --muted: #94a3b8; --card: #1e293b; --border: #334155; }}
  }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1, h2, h3 {{ margin-top: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0; }}
  .kpi, .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }}
  .kpi .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 0.92rem; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: var(--card); font-weight: 600; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }}
  .badge.ok {{ background: #dcfce7; color: #166534; }}
  .badge.warn {{ background: #fef3c7; color: #92400e; }}
  .badge.err {{ background: #fee2e2; color: #991b1b; }}
  .badge.info {{ background: #dbeafe; color: #1e40af; }}
  .muted {{ color: var(--muted); }}
</style>
</head>
<body>
<div class="container">
  <h1>DMARC &amp; DMARCbis Audit Report</h1>
  <p class="muted">Generated offline by <code>remmap-dmarc-report</code> v{esc(__version__)} &middot; Domains: <code>{esc(dom_str)}</code> &middot; Aggregate reports: {result.report_count} &middot; Forensic reports (PII redacted): {result.forensic_count}</p>
  <div class="grid">
    <div class="kpi"><div class="label">Total Messages</div><div class="val">{m.total_messages}</div></div>
    <div class="kpi"><div class="label">DMARC Pass Rate</div><div class="val">{m.dmarc_pass_rate:.2f}%</div></div>
    <div class="kpi"><div class="label">SPF Aligned</div><div class="val">{m.spf_aligned_pass_rate:.2f}%</div></div>
    <div class="kpi"><div class="label">DKIM Aligned</div><div class="val">{m.dkim_aligned_pass_rate:.2f}%</div></div>
    <div class="kpi"><div class="label">Misconfigured</div><div class="val">{m.misconfigured_messages}</div></div>
    <div class="kpi"><div class="label">Unknown / Spoofing</div><div class="val">{m.unknown_spoofing_messages}</div></div>
  </div>
  <h2>Safe Policy Progression Advisor</h2>
  {"".join(advice_cards) or "<p class='muted'>No policy advice generated.</p>"}
  <h2>Sender Classification</h2>
  <table>
    <thead><tr><th>Source IP</th><th>Classification</th><th class="num">Messages</th><th class="num">DMARC Pass</th><th class="num">SPF Aligned</th><th class="num">DKIM Aligned</th><th>Header From</th></tr></thead>
    <tbody>{"".join(sender_rows) or "<tr><td colspan='7' class='muted'>No senders observed.</td></tr>"}</tbody>
  </table>
  <h2>Audit Findings ({len(result.findings)})</h2>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Target</th><th>Details</th><th>Remediation</th></tr></thead>
    <tbody>{"".join(finding_rows) or "<tr><td colspan='5' class='muted'>No findings.</td></tr>"}</tbody>
  </table>
</div>
</body>
</html>
"""


def build_sarif(result: AuditResult) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log object."""
    driver_rules = []
    for r in RULES:
        rule_obj: dict[str, Any] = {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": f"{r.remediation} ({r.rfc_ref})"},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.severity, "warning")},
            "properties": {
                "rfc": r.rfc_ref,
                **({"cwe": r.cwe} if r.cwe else {}),
            },
        }
        driver_rules.append(rule_obj)

    sarif_results = []
    for f in result.findings:
        uri = f.target.replace("\\", "/") if f.target else "dmarc-report"
        sarif_results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": f.fingerprint(),
            },
            "properties": {
                "domain": f.domain,
                "source_ip": f.source_ip,
                "count": f.count,
                "rfc": f.rfc_ref,
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-dmarc-report",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": driver_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def format_sarif(result: AuditResult) -> str:
    return json.dumps(build_sarif(result), indent=2) + "\n"



def _scrub_output(value: str) -> str:
    """Redact email local-parts from SIEM output while preserving domains."""
    import re
    if not value:
        return ""
    return re.sub(
        r"([a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
        r"[REDACTED]@\2",
        value,
    )


def _siem_timestamp(result: AuditResult) -> str:
    from datetime import datetime, timezone
    for day in result.trend_days:
        if day.get("date") and day.get("date") != "unknown":
            return f"{day['date']}T00:00:00Z"
    for tr in result.tlsrpt_reports:
        if getattr(tr, "end_datetime", ""):
            return tr.end_datetime
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def format_jsonl(result: AuditResult) -> str:
    """Newline-delimited JSON: one summary event plus one event per finding."""
    ts = _siem_timestamp(result)
    lines = [json.dumps({
        "event_type": "summary",
        "tool": "remmap-dmarc-report",
        "version": __version__, 
        "timestamp": ts,
        "domains": list(result.domains),
        "report_count": result.report_count,
        "forensic_count": result.forensic_count,
        "tlsrpt_count": len(result.tlsrpt_reports),
        "metrics": result.metrics.to_dict(),
        "trend_days": [dict(d) for d in result.trend_days],
        "finding_count": len(result.findings),
    }, separators=(",", ":"))]
    for f in result.findings:
        lines.append(json.dumps({
            "event_type": "finding",
            "tool": "remmap-dmarc-report",
            "timestamp": ts,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "title": f.title,
            "message": _scrub_output(f.message),
            "target": _scrub_output(f.target),
            "domain": f.domain,
            "source_ip": f.source_ip,
            "count": f.count,
            "remediation": f.remediation,
            "rfc_ref": f.rfc_ref,
            "cwe": f.cwe,
        }, separators=(",", ":")))
    return "\n".join(lines) + "\n"


_ECS_SEVERITY = {"error": 7, "warning": 4, "info": 2}


def format_ecs(result: AuditResult) -> str:
    """Elastic Common Schema / Splunk-ready NDJSON, one event per finding."""
    ts = _siem_timestamp(result)
    events = []
    summary = {
        "@timestamp": ts,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "metric",
            "category": ["email"],
            "type": ["info"],
            "module": "dmarc",
            "dataset": "remmap.dmarc_report",
            "action": "summary",
        },
        "observer": {"vendor": "RemMap", "product": "remmap-dmarc-report", "version": __version__},
        "message": (
            f"DMARC audit summary: {result.metrics.total_messages} messages, "
            f"pass rate {result.metrics.dmarc_pass_rate:.2f}%, {len(result.findings)} finding(s)"
        ),
        "remmap": {
            "domains": list(result.domains),
            "metrics": result.metrics.to_dict(),
            "trend_days": [dict(d) for d in result.trend_days],
            "tlsrpt_report_count": len(result.tlsrpt_reports),
        },
    }
    events.append(summary)
    for f in result.findings:
        ev: dict[str, Any] = {
            "@timestamp": ts,
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": "alert",
                "category": ["email"],
                "type": ["info"],
                "module": "dmarc",
                "dataset": "remmap.dmarc_report",
                "severity": _ECS_SEVERITY.get(f.severity, 3),
                "action": f.rule_id,
            },
            "log": {"level": f.severity},
            "rule": {"id": f.rule_id, "name": f.title, "reference": f.rfc_ref},
            "message": _scrub_output(f.message),
            "observer": {"vendor": "RemMap", "product": "remmap-dmarc-report", "version": __version__},
            "file": {"path": _scrub_output(f.target)} if f.target else {},
            "remmap": {
                "domain": f.domain,
                "count": f.count,
                "remediation": f.remediation,
                "cwe": f.cwe,
            },
        }
        if f.source_ip:
            ev["source"] = {"ip": f.source_ip}
        if f.domain:
            ev["email"] = {"from": {"address": f.domain}}
        events.append(ev)
    return "\n".join(json.dumps(e, separators=(",", ":")) for e in events) + "\n"


def render_report(result: AuditResult, fmt: str) -> str:
    f = fmt.lower().strip()
    if f == "text":
        return format_text(result)
    if f == "json":
        return format_json(result)
    if f in ("md", "markdown"):
        return format_markdown(result)
    if f == "html":
        return format_html(result)
    if f == "csv":
        return format_csv(result)
    if f == "sarif":
        return format_sarif(result)
    if f in ("jsonl", "ndjson"):
        return format_jsonl(result)
    if f == "ecs":
        return format_ecs(result)
    raise ValueError(f"Unsupported output format: {fmt!r}")
