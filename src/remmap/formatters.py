"""Universal output formatters: text, json, jsonl, sarif (2.1.0), ocsf (1.3.0)."""

from __future__ import annotations

import hashlib
import html
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from remmap import __version__
from remmap.models import Finding, RuleMetadata, ScanResult, Severity
from remmap.policy import finding_fingerprint
from remmap.rules import RULES


SUPPORTED_FORMATS = ("text", "json", "jsonl", "sarif", "ocsf", "markdown", "gitlab", "ecs", "cef", "leef", "html", "junit", "pr-comment")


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
    if getattr(result, "baseline", None):
        from remmap.baseline import baseline_summary_line

        lines.append(baseline_summary_line(result.baseline))

    if result.inventory:
        lines.append("")
        lines.append(f"Discovered Agent Configurations ({len(result.inventory)}):")
        for item in result.inventory:
            scope = item.get("scope", "repo")
            agent = item.get("agent", "Agent")
            path = item.get("path", "")
            cat = item.get("category", "")
            extra = []
            if cat:
                extra.append(cat)
            srv = item.get("mcp_servers")
            if isinstance(srv, int) and srv > 0:
                extra.append(f"{srv} server" + ("s" if srv != 1 else ""))
            if item.get("unreadable"):
                extra.append("unreadable")
            suffix = f" ({', '.join(extra)})" if extra else ""
            lines.append(f"  - [{scope}] {agent}: {path}{suffix}")

    if result.errors:
        lines.append("")
        lines.append("Errors:")
        for err in result.errors:
            lines.append(f"  - {err}")

    if result.subcommand == "scan-agents-list":
        return chr(10).join(lines) + chr(10)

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
        llm_t = f.metadata.get("llm_triage") if isinstance(f.metadata, dict) else None
        if isinstance(llm_t, dict):
            verdict = llm_t.get("verdict", "unsure")
            conf = llm_t.get("confidence", 0.0)
            reason = llm_t.get("reason", "")
            lines.append(f"  LLM Triage (advisory): {verdict} (confidence={conf:.2f}) — {reason}")
            if llm_t.get("injection_signals"):
                lines.append(f"  LLM Safety: prompt-injection signals detected ({', '.join(llm_t['injection_signals'][:3])})")
        llm_e = f.metadata.get("llm_explain") if isinstance(f.metadata, dict) else None
        if isinstance(llm_e, dict):
            lines.append(f"  LLM Explain: {llm_e.get('explanation', '')}")
            if llm_e.get("patch_summary"):
                lines.append(f"  LLM Patch:   {llm_e['patch_summary']}" + (" [applied]" if llm_e.get("applied") else ""))
            if llm_e.get("patch"):
                for pl in str(llm_e["patch"]).splitlines()[:30]:
                    lines.append(f"    {pl}")
    if result.llm_suppressed:
        lines.append("")
        lines.append(f"Suppressed by Model ({len(result.llm_suppressed)}, opt-in --llm-suppress-noise):")
        for sf in result.llm_suppressed:
            tr = sf.metadata.get("llm_triage", {}) if isinstance(sf.metadata, dict) else {}
            lines.append(f"  - [{sf.severity.value.upper()}] {sf.rule_id} {sf.target}:{sf.line} — {tr.get('reason', 'marked likely_noise')}")
    if result.llm_suggestions:
        lines.append("")
        lines.append(f"Model Suggestions ({len(result.llm_suggestions)}, advisory — not deterministic findings):")
        for sug in result.llm_suggestions:
            lines.append(f"  - [{str(sug.get('severity', 'info')).upper()}] {sug.get('title', 'Suggestion')} ({sug.get('file', '')}:{sug.get('line', 1)})")
            if sug.get("detail"):
                lines.append(f"      Detail:   {sug['detail']}")
            if sug.get("evidence"):
                lines.append(f"      Evidence: {sug['evidence']}")
    has_opt = result.subcommand == "optimize" or "optimization" in result.scanners_run or any(
        f.scanner in ("optimization", "optimize") or f.rule_id.startswith("OPT")
        for f in result.findings
    )
    if has_opt:
        from remmap.scanners.optimization import format_optimization_summary_text, summarize_optimization_impact

        lines.append(format_optimization_summary_text(summarize_optimization_impact(result.findings)).rstrip("\n"))
    lines.append("")
    lines.append("Tip: run 'remmap explain <RULE-ID>' for remediation details and framework mappings.")
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult) -> str:
    payload: dict[str, Any] = {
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
    if result.inventory:
        payload["inventory"] = result.inventory
    if getattr(result, "exposure", None):
        from remmap.scanners.site_exposure import exposure_score

        payload["exposure"] = {"score": exposure_score(result.exposure), "checks": result.exposure}
    if result.llm_summary:
        payload["llm_summary"] = result.llm_summary
    if result.llm_suggestions:
        payload["model_suggestions"] = result.llm_suggestions
    if result.llm_suppressed:
        payload["suppressed_by_model"] = [f.to_dict() for f in result.llm_suppressed]
    if getattr(result, "baseline", None):
        payload["baseline"] = dict(result.baseline)
    has_opt = result.subcommand == "optimize" or "optimization" in result.scanners_run or any(
        f.scanner in ("optimization", "optimize") or f.rule_id.startswith("OPT")
        for f in result.findings
    )
    if has_opt:
        from remmap.scanners.optimization import summarize_optimization_impact

        payload["optimization_summary"] = summarize_optimization_impact(result.findings)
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
                    **({"llm_triage": f.metadata["llm_triage"]} if isinstance(f.metadata, dict) and "llm_triage" in f.metadata else {}),
                    **({"llm_explain": f.metadata["llm_explain"]} if isinstance(f.metadata, dict) and "llm_explain" in f.metadata else {}),
                },
            }
        )
    for f, sarif_entry in zip(result.findings, sarif_results):
        if isinstance(f.metadata, dict) and f.metadata.get("baselined"):
            sarif_entry["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": "Present in the RemMap baseline",
                }
            ]
            sarif_entry["baselineState"] = "unchanged"
    for sf in result.llm_suppressed:
        tr = sf.metadata.get("llm_triage", {}) if isinstance(sf.metadata, dict) else {}
        sarif_results.append(
            {
                "ruleId": sf.rule_id,
                "level": sf.severity.sarif_level,
                "message": {"text": f"{sf.title}: {sf.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": sf.target},
                            "region": {"startLine": max(1, sf.line)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _finding_uid(sf),
                },
                "suppressions": [
                    {
                        "kind": "external",
                        "status": "accepted",
                        "justification": f"Suppressed by opt-in LLM triage ({tr.get('reason', 'likely_noise')})",
                    }
                ],
                "properties": {
                    "scanner": sf.scanner,
                    "severity": sf.severity.value,
                    "evidence": sf.evidence,
                    "remediation": sf.remediation,
                    "cwe": list(sf.cwe),
                    "owasp_agentic": list(sf.owasp_agentic),
                    "owasp_mcp": list(sf.owasp_mcp),
                    "llm_triage": tr,
                },
            }
        )

    run_obj: dict[str, Any] = {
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
    run_props: dict[str, Any] = {}
    if result.inventory:
        run_obj["artifacts"] = [
            {"location": {"uri": str(item.get("path", ""))}}
            for item in result.inventory
            if item.get("path")
        ]
        run_props["inventory"] = result.inventory
    if result.llm_summary:
        run_props["llm_summary"] = result.llm_summary
    if result.llm_suggestions:
        run_props["model_suggestions"] = result.llm_suggestions
    if getattr(result, "baseline", None):
        run_props["baseline"] = dict(result.baseline)
    if run_props:
        run_obj["properties"] = run_props
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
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
            **({"baselined": True} if isinstance(finding.metadata, dict) and finding.metadata.get("baselined") else {}),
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
            "labels": {
                "remmap_scanner": f.scanner,
            },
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



def _count_autofixable(findings: list[Finding]) -> int:
    try:
        from remmap.fixer import FIX_RULES
        fixable_ids = {rid for spec in FIX_RULES for rid in spec.rule_ids}
    except Exception:
        fixable_ids = {"OPT005", "OPT009", "OPT010"}
    return sum(1 for f in findings if f.rule_id in fixable_ids)


def _opt_summary_for_result(result: ScanResult) -> dict[str, Any] | None:
    try:
        from remmap.scanners.optimization import summarize_optimization_impact
    except Exception:
        return None
    opt_like = [
        f for f in result.findings
        if f.scanner in ("optimization", "optimize")
        or f.rule_id.startswith("OPT")
        or (isinstance(f.metadata, dict) and f.metadata.get("pillar") == "optimization")
    ]
    if not opt_like and result.subcommand != "optimize":
        return None
    return summarize_optimization_impact(result.findings)


def format_html(result: ScanResult) -> str:
    """Format findings as a single-file, zero-CDN, zero-JS dark-mode executive HTML report."""
    s = result.summary()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    autofixable = _count_autofixable(ordered)
    opt_sum = _opt_summary_for_result(result)

    opt_panel = ""
    if opt_sum is not None:
        rec = opt_sum.get("routing_recommendation", {})
        per_turn = int(opt_sum.get("estimated_tokens_saved_per_turn", 0))
        per_10k = int(opt_sum.get("tokens_per_10k_turns", 0))
        offload = int(opt_sum.get("offload_score", 0))
        det_pct = float(opt_sum.get("estimated_deterministic_offload_pct", 0.0))
        opt_panel = (
            '<div class="panel">'
            '<h2>AI Optimization &amp; Deterministic Offload</h2>'
            '<div class="cards">'
            f'<div class="card"><div class="n" style="color:#38bdf8">{offload}/100</div><div class="l">Offload Score</div></div>'
            f'<div class="card"><div class="n" style="color:#34d399">~{per_turn:,}</div><div class="l">Tokens Saved / Turn</div></div>'
            f'<div class="card"><div class="n" style="color:#a78bfa">~{per_10k:,}</div><div class="l">Tokens / 10k Turns</div></div>'
            f'<div class="card"><div class="n" style="color:#fbbf24">{det_pct:.1f}%</div><div class="l">Deterministic Offload</div></div>'
            "</div>"
            f'<div class="meta">3-Tier Routing: Tier 1 Deterministic={int(rec.get("tier1_deterministic_candidates", 0))} &middot; '
            f'Tier 2 Small/Local={int(rec.get("tier2_small_model_candidates", 0))} &middot; '
            f'Tier 3 Frontier={int(rec.get("tier3_keep_frontier_or_optimize", 0))} &mdash; '
            f'{html.escape(str(rec.get("summary", "")), quote=True)}</div>'
            "</div>"
        )

    rows: list[str] = []
    for f in ordered:
        sev = f.severity.value
        tags = list(f.owasp_agentic) + list(f.owasp_mcp) + list(f.mitre_atlas) + list(f.cwe)
        tag_html = " ".join(
            f'<span class="tag">{html.escape(t, quote=True)}</span>' for t in tags
        ) or '<span class="muted">-</span>'
        rem_html = html.escape(f.remediation or "-", quote=True)
        rows.append(
            "<tr>"
            f'<td><span class="sev sev-{html.escape(sev, quote=True)}">{html.escape(sev.upper(), quote=True)}</span></td>'
            f'<td><code>{html.escape(f.rule_id, quote=True)}</code></td>'
            f'<td><code>{html.escape(f.target, quote=True)}:{max(1, int(f.line or 1))}</code></td>'
            f'<td><strong>{html.escape(f.title, quote=True)}</strong><div class="detail">{html.escape(f.message, quote=True)}</div></td>'
            f'<td>{tag_html}</td>'
            f'<td class="rem">{rem_html}</td>'
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else '<tr><td colspan="6" class="empty">No findings detected.</td></tr>'
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>RemMap Security &amp; Optimization Report - {html.escape(result.target, quote=True)}</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:24px;background:#0b1120;color:#e2e8f0;line-height:1.5}"
        ".wrap{max-width:1240px;margin:0 auto;background:#111827;border:1px solid #1e293b;border-radius:12px;padding:24px}"
        "h1{margin:0 0 4px;font-size:22px;color:#f8fafc}h2{margin:0 0 12px;font-size:15px;color:#cbd5e1;text-transform:uppercase;letter-spacing:.04em}"
        ".meta{color:#94a3b8;font-size:13px;margin-bottom:18px}"
        ".panel{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:16px;margin-bottom:20px}"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:18px}"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:12px;text-align:center}"
        ".card .n{font-size:24px;font-weight:700;color:#f8fafc}.card .l{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.04em}"
        "table{width:100%;border-collapse:collapse;font-size:13px}"
        "th,td{border-bottom:1px solid #1e293b;padding:10px 8px;text-align:left;vertical-align:top}"
        "th{background:#0f172a;color:#cbd5e1;font-weight:600}"
        "code{background:#1e293b;color:#e2e8f0;padding:1px 5px;border-radius:4px;font-size:12px}"
        ".sev{display:inline-block;padding:2px 7px;border-radius:4px;font-weight:700;font-size:11px;color:#fff}"
        ".sev-critical{background:#dc2626}.sev-high{background:#ea580c}.sev-medium{background:#ca8a04}.sev-low{background:#2563eb}.sev-info{background:#475569}"
        ".tag{display:inline-block;background:#1e3a8a;color:#bfdbfe;padding:1px 6px;border-radius:4px;font-size:11px;margin:1px 2px 1px 0}"
        ".detail{color:#94a3b8;margin-top:3px}.rem{color:#cbd5e1}.muted{color:#64748b}.empty{text-align:center;padding:24px;color:#34d399;font-weight:600}"
        "@media print{body{background:#fff;color:#0f172a;padding:0}.wrap,.panel,.card{background:#fff;border-color:#cbd5e1;color:#0f172a}th{background:#f1f5f9;color:#0f172a}code{background:#f1f5f9;color:#0f172a}}"
        "</style></head><body><div class='wrap'>"
        "<h1>RemMap Security &amp; Optimization Posture Report</h1>"
        f'<div class="meta">Target: <code>{html.escape(result.target, quote=True)}</code> &middot; '
        f'Command: <code>remmap {html.escape(result.subcommand, quote=True)}</code> &middot; '
        f'Version: <code>{html.escape(__version__, quote=True)}</code> &middot; '
        f'Files scanned: {int(result.files_scanned)} &middot; Suppressed: {int(result.suppressed)} &middot; Generated: {ts}</div>'
        '<div class="cards">'
        f'<div class="card"><div class="n">{s["total"]}</div><div class="l">Total</div></div>'
        f'<div class="card"><div class="n" style="color:#f87171">{s["critical"]}</div><div class="l">Critical</div></div>'
        f'<div class="card"><div class="n" style="color:#fb923c">{s["high"]}</div><div class="l">High</div></div>'
        f'<div class="card"><div class="n" style="color:#facc15">{s["medium"]}</div><div class="l">Medium</div></div>'
        f'<div class="card"><div class="n" style="color:#60a5fa">{s["low"]}</div><div class="l">Low</div></div>'
        f'<div class="card"><div class="n" style="color:#34d399">{autofixable}</div><div class="l">Auto-Fixable</div></div>'
        "</div>"
        f"{opt_panel}"
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Mappings</th><th>Remediation</th></tr></thead>"
        f"<tbody>{table_body}</tbody></table>"
        "</div></body></html>\n"
    )


def format_pr_comment(result: ScanResult, *, max_rows: int = 15) -> str:
    """Format a compact GitHub/GitLab PR comment summarizing Security, Offload Score, and top fixes."""
    s = result.summary()
    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    autofixable = _count_autofixable(ordered)
    opt_sum = _opt_summary_for_result(result)
    status_label = "Action Required" if (s["critical"] > 0 or s["high"] > 0) else ("Advisory" if s["total"] > 0 else "Clean")
    bt = chr(96)

    lines: list[str] = [
        "<!-- remmap-pr-comment -->",
        f"## RemMap v{__version__} — {status_label}",
        "",
        f"Target: {bt}{result.target}{bt} | Command: {bt}remmap {result.subcommand}{bt} | Files scanned: **{result.files_scanned}**",
        "",
        "| Total | Critical | High | Medium | Low | Info | Auto-Fixable |",
        "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **{s['total']}** | {s['critical']} | {s['high']} | {s['medium']} | {s['low']} | {s['info']} | {autofixable} |",
        "",
    ]

    if opt_sum is not None:
        rec = opt_sum.get("routing_recommendation", {})
        lines.extend([
            "### AI Optimization & Deterministic Offload",
            f"- **Deterministic Offload Score:** **{opt_sum.get('offload_score', 0)}/100** "
            f"({opt_sum.get('estimated_deterministic_offload_pct', 0.0):.1f}% of flagged turns movable to deterministic code)",
            f"- **Estimated Savings:** ~{int(opt_sum.get('estimated_tokens_saved_per_turn', 0)):,} tokens/turn "
            f"(~{int(opt_sum.get('tokens_per_10k_turns', 0)):,} tokens / 10k turns)",
            f"- **3-Tier Routing:** Tier 1 Deterministic={int(rec.get('tier1_deterministic_candidates', 0))} | "
            f"Tier 2 Small/Local={int(rec.get('tier2_small_model_candidates', 0))} | "
            f"Tier 3 Frontier={int(rec.get('tier3_keep_frontier_or_optimize', 0))}",
            "",
        ])

    if not ordered:
        lines.append("No security or optimization findings detected.")
    else:
        lines.extend([
            "### Top Actionable Findings",
            "| Severity | Rule | Location | Action |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for f in ordered[:max_rows]:
            loc = f"{f.target}:{max(1, int(f.line or 1))}"
            action = (f.remediation or f.title).replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| **{f.severity.value.upper()}** | {bt}{f.rule_id}{bt} | {bt}{loc}{bt} | {action} |"
            )
        if len(ordered) > max_rows:
            lines.append("")
            lines.append(f"_...and {len(ordered) - max_rows} additional finding(s). Run {bt}remmap {result.subcommand} {result.target}{bt} for the full report._")

    if autofixable > 0:
        lines.extend([
            "",
            f"> Tip: **{autofixable}** finding(s) are deterministically auto-fixable. Preview with {bt}remmap fix {result.target} --dry-run{bt}.",
        ])

    return "\n".join(lines) + "\n"


def format_junit(result: ScanResult) -> str:
    """Format findings as JUnit XML for Jenkins, Azure DevOps, Bitbucket Pipelines, and CircleCI."""
    ordered = sorted(
        result.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.line),
    )
    root = ET.Element("testsuites", name="remmap", tests=str(max(1, len(ordered))), failures=str(len(ordered)))
    suite = ET.SubElement(
        root,
        "testsuite",
        name=f"remmap.{result.subcommand}",
        tests=str(max(1, len(ordered))),
        failures=str(len(ordered)),
        errors="0",
    )
    if not ordered:
        ET.SubElement(suite, "testcase", classname="remmap.scan", name=f"{result.target} (no findings)")
    else:
        for f in ordered:
            tc = ET.SubElement(
                suite,
                "testcase",
                classname=f"remmap.{f.scanner}.{f.rule_id}",
                name=f"{f.rule_id} {f.target}:{max(1, int(f.line or 1))} - {f.title}",
            )
            fail = ET.SubElement(
                tc,
                "failure",
                type=f.severity.value.upper(),
                message=f"[{f.severity.value.upper()}] {f.rule_id}: {f.message}",
            )
            body_lines = [
                f"Rule: {f.rule_id} ({f.severity.value.upper()})",
                f"Location: {f.target}:{max(1, int(f.line or 1))}",
                f"Detail: {f.message}",
            ]
            if f.evidence:
                body_lines.append(f"Evidence: {f.evidence}")
            if f.remediation:
                body_lines.append(f"Remediation: {f.remediation}")
            fail.text = "\n".join(body_lines)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_bytes.decode("utf-8") + "\n"




_SIEM_SEV_MAP: dict[str, int] = {
    "critical": 10,
    "high": 8,
    "medium": 5,
    "low": 3,
    "info": 1,
}


def _cef_escape_header(val: str) -> str:
    """Escape CEF header fields per Micro Focus CEF spec (backslash, pipe, newlines)."""
    s = str(val or "").replace("\\", "\\\\").replace("|", "\\|")
    return s.replace("\r", " ").replace("\n", " ")


def _cef_escape_ext(val: str) -> str:
    """Escape CEF extension values per Micro Focus CEF spec (backslash, equals, newlines)."""
    s = str(val or "").replace("\\", "\\\\").replace("=", "\\=")
    return s.replace("\r", "\\r").replace("\n", "\\n")


def _leef_escape_header(val: str) -> str:
    """Escape LEEF v2.0 header fields (pipe, newlines)."""
    return str(val or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _leef_escape_val(val: str) -> str:
    """Escape LEEF v2.0 tab-delimited attribute values."""
    s = str(val or "").replace("\\", "\\\\").replace("\t", " ")
    return s.replace("\r", " ").replace("\n", " ")


def finding_to_cef_line(f: Finding) -> str:
    """Render a single RemMap Finding as an ArcSight CEF:0 line."""
    sev = _SIEM_SEV_MAP.get(f.severity.value.lower(), 1)
    rel_path = f.target.replace("\\", "/").lstrip("./")
    line_num = max(1, int(f.line or 1))
    exts: list[str] = [
        f"filePath={_cef_escape_ext(rel_path)}",
        f"cn1={line_num}",
        "cn1Label=line",
        f"cs1={_cef_escape_ext(f.scanner)}",
        "cs1Label=scanner",
    ]
    if f.cwe:
        exts.append(f"cs2={_cef_escape_ext(','.join(f.cwe))}")
        exts.append("cs2Label=cwe")
    if f.owasp_agentic:
        exts.append(f"cs3={_cef_escape_ext(','.join(f.owasp_agentic))}")
        exts.append("cs3Label=owasp_agentic")
    if f.owasp_mcp:
        exts.append(f"cs4={_cef_escape_ext(','.join(f.owasp_mcp))}")
        exts.append("cs4Label=owasp_mcp")
    exts.append(f"msg={_cef_escape_ext(f.message)}")
    return (
        f"CEF:0|RemMap|remmap|{_cef_escape_header(__version__)}|"
        f"{_cef_escape_header(f.rule_id)}|{_cef_escape_header(f.title)}|{sev}|"
        + " ".join(exts)
    )


def format_cef(result: ScanResult) -> str:
    """Format findings as ArcSight Common Event Format (CEF:0)."""
    if not result.findings:
        return ""
    return "\n".join(finding_to_cef_line(f) for f in result.findings) + "\n"


def finding_to_leef_line(f: Finding, *, subcommand: str = "scan", dev_time: str | None = None) -> str:
    """Render a single RemMap Finding as an IBM QRadar LEEF v2.0 line (tab-delimited)."""
    sev = _SIEM_SEV_MAP.get(f.severity.value.lower(), 1)
    rel_path = f.target.replace("\\", "/").lstrip("./")
    line_num = max(1, int(f.line or 1))
    ts = dev_time or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    pairs: list[str] = [
        f"devTime={_leef_escape_val(ts)}",
        f"sev={sev}",
        f"cat={_leef_escape_val(f.scanner)}",
        f"src={_leef_escape_val(f'remmap.{subcommand}')}",
        f"resource={_leef_escape_val(f'{rel_path}:{line_num}')}",
        f"msg={_leef_escape_val(f.message)}",
    ]
    if f.cwe:
        pairs.append(f"cwe={_leef_escape_val(','.join(f.cwe))}")
    if f.owasp_agentic:
        pairs.append(f"owaspAgentic={_leef_escape_val(','.join(f.owasp_agentic))}")
    if f.owasp_mcp:
        pairs.append(f"owaspMcp={_leef_escape_val(','.join(f.owasp_mcp))}")
    return (
        f"LEEF:2.0|RemMap|remmap|{_leef_escape_header(__version__)}|"
        f"{_leef_escape_header(f.rule_id)}|\t|"
        + "\t".join(pairs)
    )


def format_leef(result: ScanResult) -> str:
    """Format findings as IBM QRadar Log Event Extended Format (LEEF 2.0)."""
    if not result.findings:
        return ""
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return (
        "\n".join(
            finding_to_leef_line(f, subcommand=result.subcommand, dev_time=ts)
            for f in result.findings
        )
        + "\n"
    )


def format_exposure_text(rows: list[dict[str, Any]]) -> str:
    """Render the passive exposure checklist shared with the remmap.com checker."""
    from remmap.scanners.site_exposure import exposure_score

    score = exposure_score(rows)
    out = ["", "Exposure checks (passive, read-only; same checks as the remmap.com checker):"]
    if score is not None:
        out.append(f"Exposure score: {score}/100")
    for r in rows:
        label = {"pass": "PASS", "partial": "PARTIAL", "fail": "FAIL", "na": "N/A"}.get(r["status"], r["status"].upper())
        out.append(f"  [{label}] {r['name']} ({r['rule_id']}): {r['evidence']}")
    return chr(10).join(out) + chr(10)


def format_result(result: ScanResult, fmt: str) -> str:
    if fmt == "text":
        text = format_text(result)
        if getattr(result, "exposure", None):
            text += format_exposure_text(result.exposure)
        return text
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
    if fmt == "cef":
        return format_cef(result)
    if fmt == "leef":
        return format_leef(result)
    if fmt == "html":
        return format_html(result)
    if fmt == "junit":
        return format_junit(result)
    if fmt == "pr-comment":
        return format_pr_comment(result)
    raise ValueError(f"Unsupported output format: {fmt}")
