"""Universal output formatters: text, json, jsonl, sarif (2.1.0), ocsf (1.3.0)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from remmap import __version__
from remmap.models import Finding, RuleMetadata, ScanResult, Severity
from remmap.policy import finding_fingerprint
from remmap.rules import RULES


SUPPORTED_FORMATS = ("text", "json", "jsonl", "sarif", "ocsf", "markdown", "gitlab", "ecs")


def _finding_uid(finding: Finding) -> str:
    raw = f"{finding.rule_id}|{finding.target}|{finding.line}|{finding.evidence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def format_text(result: ScanResult) -> str:
    lines: list[str] = []
    summary = result.summary()
    lines.append(f"RemMap v{__version__} — {result.subcommand} scan: {result.target}")
    lines.append(
        f"Scanners: {', '.join(result.scanners_run) or 'none'} | "
        f"Files scanned: {result.files_scanned} | "
        f"Findings: {summary['total']} "
        f"(critical={summary['critical']}, high={summary['high']}, "
        f"medium={summary['medium']}, low={summary['low']}, info={summary['info']})"
        + (f" | Suppressed: {result.suppressed}" if result.suppressed else "")
    )

    if result.errors:
        lines.append("")
        lines.append("Errors:")
        for err in result.errors:
            lines.append(f"  - {err}")

    if not result.findings:
        lines.append("")
        if result.subcommand == "optimize":
            lines.append("No optimization findings detected.")
        else:
            lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"

    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    lines.append("")
    for f in ordered:
        tags = list(f.owasp_agentic) + list(f.owasp_mcp) + list(f.cwe)
        tag_str = f" [{', '.join(tags)}]" if tags else ""
        lines.append(
            f"[{f.severity.value.upper()}] {f.rule_id} {f.title}{tag_str}"
        )
        lines.append(f"  Location: {f.target}:{f.line}")
        lines.append(f"  Detail:   {f.message}")
        if f.evidence:
            lines.append(f"  Evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"  Fix:      {f.remediation}")
    lines.append("")
    lines.append("Tip: run 'remmap explain <RULE-ID>' for remediation details and framework mappings.")
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult) -> str:
    payload = {
        "tool": "remmap",
        "version": __version__,
        "subcommand": result.subcommand,
        "target": result.target,
        "scanners_run": result.scanners_run,
        "files_scanned": result.files_scanned,
        "summary": result.summary(),
        "errors": result.errors,
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_jsonl(result: ScanResult) -> str:
    if not result.findings:
        return ""
    return "\n".join(json.dumps(f.to_dict(), separators=(",", ":")) for f in result.findings) + "\n"


def format_sarif(result: ScanResult) -> str:
    """Format findings as SARIF 2.1.0."""
    triggered_ids = sorted({f.rule_id for f in result.findings})
    sarif_rules: list[dict[str, Any]] = []
    for rid in triggered_ids:
        meta = RULES.get(rid)
        if meta:
            sarif_rules.append(
                {
                    "id": meta.rule_id,
                    "name": meta.rule_id,
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": meta.description},
                    "helpUri": meta.help_uri,
                    "help": {"text": meta.remediation},
                    "defaultConfiguration": {"level": meta.severity.sarif_level},
                    "properties": {
                        "tags": meta.tags,
                        "security-severity": _sarif_security_score(meta.severity),
                        "owasp_agentic": list(meta.owasp_agentic),
                        "owasp_mcp": list(meta.owasp_mcp),
                        "cwe": list(meta.cwe),
                    },
                }
            )

    sarif_results: list[dict[str, Any]] = []
    for f in result.findings:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.title}: {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _finding_uid(f),
                },
                "properties": {
                    "scanner": f.scanner,
                    "severity": f.severity.value,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "cwe": list(f.cwe),
                    "owasp_agentic": list(f.owasp_agentic),
                    "owasp_mcp": list(f.owasp_mcp),
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RemMap",
                        "informationUri": "https://remmap.com",
                        "version": __version__,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def _sarif_security_score(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[severity]


def finding_to_ocsf(finding: Finding, *, now: datetime | None = None) -> dict[str, Any]:
    """Convert a Finding to an OCSF 1.3.0 Security Finding (class_uid=2001) dict."""
    ts = now or datetime.now(timezone.utc)
    epoch_ms = int(ts.timestamp() * 1000)
    iso_dt = ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    uid = _finding_uid(finding)

    finding_types = (
        [f"OWASP Agentic Top 10: {t}" for t in finding.owasp_agentic]
        + [f"OWASP MCP Top 10: {t}" for t in finding.owasp_mcp]
        + list(finding.cwe)
    )
    if not finding_types:
        finding_types = [f"RemMap/{finding.scanner}"]

    return {
        "class_uid": 2001,
        "class_name": "Security Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200101,
        "type_name": "Security Finding: Create",
        "severity_id": finding.severity.ocsf_severity_id,
        "severity": finding.severity.ocsf_severity_name,
        "status_id": 1,
        "status": "New",
        "time": epoch_ms,
        "time_dt": iso_dt,
        "metadata": {
            "version": "1.3.0",
            "uid": uid,
            "product": {
                "name": "RemMap",
                "vendor_name": "RemMap",
                "version": __version__,
                "uid": "remmap",
            },
        },
        "analytic": {
            "name": finding.rule_id,
            "uid": finding.rule_id,
            "type_id": 1,
            "type": "Rule",
            "category": finding.scanner,
        },
        "finding": {
            "uid": uid,
            "title": finding.title,
            "desc": finding.message,
            "src_url": finding.help_uri,
            "types": finding_types,
        },
        "resources": [
            {
                "name": finding.target,
                "uid": f"{finding.target}:{finding.line}",
                "type": finding.scanner,
            }
        ],
        "remediation": {
            "desc": finding.remediation,
        },
        "unmapped": {
            "scanner": finding.scanner,
            "line": finding.line,
            "evidence": finding.evidence,
            "cwe": list(finding.cwe),
            "owasp_agentic": list(finding.owasp_agentic),
            "owasp_mcp": list(finding.owasp_mcp),
        },
    }


def format_ocsf(result: ScanResult) -> str:
    """Format findings as OCSF 1.3.0 Security Finding JSONL (one event per line)."""
    if not result.findings:
        return ""
    now = datetime.now(timezone.utc)
    return (
        "\n".join(
            json.dumps(finding_to_ocsf(f, now=now), separators=(",", ":"))
            for f in result.findings
        )
        + "\n"
    )




_OWASP_AGENTIC_IDS = tuple(f"ASI{i:02d}" for i in range(1, 11))
_OWASP_MCP_IDS = tuple(f"MCP{i:02d}" for i in range(1, 11))


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def format_markdown(result: ScanResult) -> str:
    """Format findings as a Markdown security posture report with OWASP coverage matrices."""
    summary = result.summary()
    lines: list[str] = [
        f"# RemMap Security Posture Report (v{__version__})",
        "",
        f"- **Subcommand:** `{result.subcommand}`",
        f"- **Target:** `{result.target}`",
        f"- **Scanners:** {', '.join(result.scanners_run) or 'none'}",
        f"- **Files scanned:** {result.files_scanned}",
    ]
    if result.suppressed:
        lines.append(f"- **Suppressed (baseline/policy):** {result.suppressed}")
    lines.extend([
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {summary['critical']} | {summary['high']} | {summary['medium']} | {summary['low']} | {summary['info']} | **{summary['total']}** |",
        "",
    ])

    asi_counts = {k: 0 for k in _OWASP_AGENTIC_IDS}
    mcp_counts = {k: 0 for k in _OWASP_MCP_IDS}
    for f in result.findings:
        for tag in f.owasp_agentic:
            if tag in asi_counts:
                asi_counts[tag] += 1
        for tag in f.owasp_mcp:
            if tag in mcp_counts:
                mcp_counts[tag] += 1

    lines.extend([
        "## OWASP Top 10 Posture Matrix",
        "",
        "| OWASP Agentic (2026) | Status | OWASP MCP Top 10 | Status |",
        "|---|---|---|---|",
    ])
    for asi, mcp in zip(_OWASP_AGENTIC_IDS, _OWASP_MCP_IDS):
        asi_s = "PASS" if asi_counts[asi] == 0 else f"{asi_counts[asi]} finding(s)"
        mcp_s = "PASS" if mcp_counts[mcp] == 0 else f"{mcp_counts[mcp]} finding(s)"
        lines.append(f"| `{asi}` | {asi_s} | `{mcp}` | {mcp_s} |")
    lines.append("")

    if not result.findings:
        lines.append("No findings detected.")
        return "\n".join(lines) + "\n"

    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    lines.extend([
        "## Findings",
        "",
        "| Severity | Rule | Location | Title | Tags |",
        "|---|---|---|---|---|",
    ])
    for f in ordered:
        tags = ", ".join(list(f.owasp_agentic) + list(f.owasp_mcp) + list(f.cwe)) or "-"
        lines.append(
            f"| **{f.severity.value.upper()}** | `{f.rule_id}` | `{_md_escape(f.target)}:{f.line}` | {_md_escape(f.title)} | {_md_escape(tags)} |"
        )
    lines.append("")
    return "\n".join(lines) + "\n"



_GITLAB_SEVERITY = {
    Severity.CRITICAL: "blocker",
    Severity.HIGH: "critical",
    Severity.MEDIUM: "major",
    Severity.LOW: "minor",
    Severity.INFO: "info",
}


def format_gitlab(result: ScanResult) -> str:
    """Format findings as a GitLab Code Quality JSON report."""
    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    items: list[dict[str, Any]] = []
    for f in ordered:
        rel_path = f.target.replace("\\", "/").lstrip("./")
        items.append({
            "description": f"{f.rule_id}: {f.title} - {f.message}",
            "check_name": f.rule_id,
            "fingerprint": finding_fingerprint(f),
            "severity": _GITLAB_SEVERITY.get(f.severity, "info"),
            "location": {
                "path": rel_path,
                "lines": {
                    "begin": max(1, int(f.line or 1)),
                },
            },
        })
    return json.dumps(items, indent=2) + "\n"


def format_ecs(result: ScanResult) -> str:
    """Format findings as Elastic Common Schema (ECS 8.11.0) JSONL."""
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    lines: list[str] = []
    for f in result.findings:
        rel_path = f.target.replace("\\", "/").lstrip("./")
        doc: dict[str, Any] = {
            "@timestamp": ts,
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": "alert",
                "category": ["configuration"],
                "type": ["info"],
                "module": "remmap",
                "action": f"remmap.{result.subcommand}",
                "severity": f.severity.ocsf_severity_id,
            },
            "rule": {
                "id": f.rule_id,
                "name": f.title,
                "category": f.scanner,
                "reference": f.help_uri or f"https://remmap.com/tools#rule-{f.rule_id.lower()}",
            },
            "file": {
                "path": rel_path,
                "line": max(1, int(f.line or 1)),
            },
            "message": f.message,
            "remmap": {
                "version": __version__,
                "scanner": f.scanner,
                "severity": f.severity.value,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "fingerprint": finding_fingerprint(f),
                "cwe": list(f.cwe),
                "owasp_agentic": list(f.owasp_agentic),
                "owasp_mcp": list(f.owasp_mcp),
                "mitre_atlas": list(f.mitre_atlas),
            },
        }
        lines.append(json.dumps(doc, separators=(",", ":")))
    return ("\n".join(lines) + "\n") if lines else ""


def format_rule_explanation(rule: RuleMetadata, fmt: str = "text") -> str:
    """Render a detailed rule explanation in text, json, or markdown."""
    inline_example = f"# remmap-ignore: {rule.rule_id} -- <reason>"
    cli_example = f"remmap scan . --ignore-rule {rule.rule_id}"
    if fmt == "json":
        payload = {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "scanner": rule.scanner,
            "severity": rule.severity.value,
            "description": rule.description,
            "remediation": rule.remediation,
            "cwe": list(rule.cwe),
            "owasp_agentic": list(rule.owasp_agentic),
            "owasp_mcp": list(rule.owasp_mcp),
            "mitre_atlas": list(rule.mitre_atlas),
            "tags": rule.tags,
            "help_uri": rule.help_uri,
            "suppression": {
                "inline": inline_example,
                "cli": cli_example,
            },
        }
        return json.dumps(payload, indent=2) + "\n"

    if fmt == "markdown":
        bt = chr(96)
        lines = [
            f"# {rule.rule_id}: {rule.title}",
            "",
            f"- **Severity:** {bt}{rule.severity.value.upper()}{bt}",
            f"- **Scanner:** {bt}{rule.scanner}{bt}",
            f"- **Reference:** {rule.help_uri}",
        ]
        if rule.owasp_agentic:
            lines.append(f"- **OWASP Agentic:** {', '.join(rule.owasp_agentic)}")
        if rule.owasp_mcp:
            lines.append(f"- **OWASP MCP:** {', '.join(rule.owasp_mcp)}")
        if rule.mitre_atlas:
            lines.append(f"- **MITRE ATLAS:** {', '.join(rule.mitre_atlas)}")
        if rule.cwe:
            lines.append(f"- **CWE:** {', '.join(rule.cwe)}")
        lines.extend([
            "",
            "## Description",
            "",
            rule.description,
            "",
            "## Remediation",
            "",
            rule.remediation,
            "",
            "## Suppression",
            "",
            f"- Inline comment: {bt}{inline_example}{bt}",
            f"- CLI flag: {bt}{cli_example}{bt}",
            "",
        ])
        return "\n".join(lines)

    lines = [
        f"{rule.rule_id} - {rule.title}",
        f"Severity: {rule.severity.value.upper()} | Scanner: {rule.scanner}",
        "",
        "Description:",
        f"  {rule.description}",
        "",
        "Remediation:",
        f"  {rule.remediation}",
        "",
        "Framework Mappings:",
        f"  OWASP Agentic: {', '.join(rule.owasp_agentic) if rule.owasp_agentic else 'None'}",
        f"  OWASP MCP:     {', '.join(rule.owasp_mcp) if rule.owasp_mcp else 'None'}",
        f"  MITRE ATLAS:   {', '.join(rule.mitre_atlas) if rule.mitre_atlas else 'None'}",
        f"  CWE:           {', '.join(rule.cwe) if rule.cwe else 'None'}",
        "",
        "Suppression:",
        f"  Inline: {inline_example}",
        f"  CLI:    {cli_example}",
        "",
        f"Docs: {rule.help_uri}",
    ]
    return "\n".join(lines) + "\n"


def format_result(result: ScanResult, fmt: str) -> str:
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    if fmt == "jsonl":
        return format_jsonl(result)
    if fmt == "sarif":
        return format_sarif(result)
    if fmt == "ocsf":
        return format_ocsf(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "gitlab":
        return format_gitlab(result)
    if fmt == "ecs":
        return format_ecs(result)
    raise ValueError(f"Unsupported output format: {fmt}")
