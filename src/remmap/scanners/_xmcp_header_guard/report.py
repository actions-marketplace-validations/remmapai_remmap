"""Output formatters (text, json, markdown, github) for remmap-xmcp-header-guard."""

from __future__ import annotations

import json
from .audit import AuditResult


def format_report(
    result: AuditResult,
    *,
    fmt: str = "text",
    strict: bool = False,
    include_sanitized: bool = False,
) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(result.to_dict(strict=strict, include_sanitized=include_sanitized), indent=2) + '\n'

    status = result.status(strict=strict).upper()

    if fmt == "github":
        lines: list[str] = []
        for f in result.findings:
            level = "error" if f.severity == "error" or (strict and f.severity == "warning") else "warning"
            hdr = f" [{f.header}]" if f.header else ""
            lines.append(f"::{level} title={f.rule_id}{hdr}::{f.message}")
        lines.append(
            f"remmap-xmcp-header-guard: {status} "
            f"({result.errors} error(s), {result.warnings} warning(s)) — {result.target}"
        )
        return '\n'.join(lines) + '\n'

    if fmt == "markdown":
        lines = [
            f"# RemMap xMCP Header Guard Report",
            "",
            f"- **Target:** `{result.target}`",
            f"- **Mode:** `{result.mode}`",
            f"- **Status:** **{status}** ({result.errors} errors, {result.warnings} warnings)",
        ]
        if result.http_status is not None:
            lines.append(f"- **HTTP Status:** `{result.http_status}`")
        lines.append("")
        if not result.findings:
            lines.append("All MCP header security checks passed.")
        else:
            lines.append("| Rule | Severity | Header | Message |")
            lines.append("| --- | --- | --- | --- |")
            for f in result.findings:
                msg = f.message.replace("|", r"\|")
                hdr = f.header.replace("|", r"\|")
                lines.append(f"| `{f.rule_id}` | {f.severity} | `{hdr}` | {msg} |")
        if include_sanitized and result.sanitized_headers:
            lines.extend(["", "## Sanitized Headers", "", "```http"])
            for k, v in result.sanitized_headers:
                lines.append(f"{k}: {v}")
            lines.append("```")
        if include_sanitized and result.sanitize_actions:
            lines.extend(["", "### Sanitization Actions", ""])
            for act in result.sanitize_actions:
                lines.append(f"- {act}")
        return '\n'.join(lines) + '\n'

    # Default: text
    lines = [
        f"remmap-xmcp-header-guard: {status} ({result.errors} errors, {result.warnings} warnings)",
        f"Target: {result.target} ({result.mode})",
    ]
    if result.http_status is not None:
        lines.append(f"HTTP Status: {result.http_status}")
    for f in result.findings:
        hdr = f" [{f.header}]" if f.header else ""
        lines.append(f"  [{f.severity.upper()}] {f.rule_id}{hdr}: {f.message}")
        if f.remediation:
            lines.append(f"    Fix: {f.remediation}")
    if include_sanitized:
        lines.append("Sanitized Headers:")
        for k, v in result.sanitized_headers:
            lines.append(f"  {k}: {v}")
        if result.sanitize_actions:
            lines.append("Sanitize Actions:")
            for act in result.sanitize_actions:
                lines.append(f"  - {act}")
    return '\n'.join(lines) + '\n'
