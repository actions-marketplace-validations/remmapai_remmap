"""Guardrails configuration auditor (GRD001 - GRD010).

Audits NeMo Guardrails-style config files (GRD001 - GRD003) and cloud provider
guardrail configuration for Amazon Bedrock, Google Cloud Model Armor, and Azure
AI content filter policies (GRD004 - GRD010).
"""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.cloud_guardrails import (
    CLOUD_GUARDRAIL_EXTS,
    audit_cloud_guardrails_text,
    has_cloud_guardrail_marker,
)
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    rel_target,
    safe_read_text,
)

_EXTS = {".yml", ".yaml"}
_SECTION_RE = re.compile(r"^(models|rails|prompts|instructions|streaming|tracing|passthrough)\s*:", re.MULTILINE)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def is_guardrails_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in _EXTS:
        return False
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    if not re.search(r"^rails\s*:", text, re.MULTILINE):
        return False
    parts = {p.lower() for p in path.parts}
    in_guard_dir = any("guardrail" in p for p in parts)
    has_models = bool(re.search(r"^models\s*:", text, re.MULTILINE))
    has_flows = bool(re.search(r"^\s+flows\s*:", text, re.MULTILINE))
    return (has_models and has_flows) or (in_guard_dir and (has_models or has_flows or path.stem == "config"))


def _rails_block(text: str) -> tuple[int, list[str]] | None:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"^rails\s*:", line):
            block: list[str] = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and _indent(nxt) == 0 and not nxt.lstrip().startswith("#"):
                    break
                block.append(nxt)
            return i + 1, block
    return None


def _subsection(block: list[str], name: str) -> list[str] | None:
    indents = [_indent(l) for l in block if l.strip() and not l.lstrip().startswith("#")]
    top = min(indents) if indents else 0
    for i, line in enumerate(block):
        m = re.match(r"^(\s+)" + name + r"\s*:\s*(.*)$", line)
        if not m or len(m.group(1)) != top:
            continue
        base = len(m.group(1))
        inline = m.group(2).strip()
        sub = [inline] if inline and not inline.startswith("#") else []
        for nxt in block[i + 1:]:
            if nxt.strip() and not nxt.lstrip().startswith("#") and _indent(nxt) <= base:
                break
            sub.append(nxt)
        return sub
    return None


def _flows(sub: list[str] | None) -> list[str] | None:
    """Return flow names, [] if flows empty/missing, None if subsection absent."""
    if sub is None:
        return None
    flows: list[str] = []
    in_flows = False
    flows_indent = -1
    for line in sub:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^flows\s*:\s*(.*)$", s)
        if m:
            in_flows = True
            flows_indent = _indent(line)
            inline = m.group(1).strip()
            if inline.startswith("["):
                inner = inline.strip("[]").strip()
                if inner:
                    flows.extend(x.strip().strip("'\"") for x in inner.split(",") if x.strip())
                return flows
            continue
        if in_flows:
            if s.startswith("- "):
                flows.append(s[2:].split("#")[0].strip())
            elif _indent(line) <= flows_indent:
                in_flows = False
    return flows


def audit_guardrails_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    rb = _rails_block(text)
    if rb is None:
        return findings
    start_line, block = rb

    inp = _flows(_subsection(block, "input"))
    out = _flows(_subsection(block, "output"))

    # Absent input/output sections are common in dialog-only, tool-call, and provider configs.
    # Only an explicitly empty flow list is treated as a disabled rail.
    if inp is not None and not inp:
        findings.append(make_finding("GRD001", rel, "Guardrails config declares an empty input rail flow list, so user input reaches the model unchecked.", line=start_line, evidence="rails.input.flows: []"))
    if out is not None and not out:
        findings.append(make_finding("GRD002", rel, "Guardrails config declares an empty output rail flow list, so model responses are returned unchecked.", line=start_line, evidence="rails.output.flows: []"))
    rail_lines = [l for l in block if l.strip() and not l.lstrip().startswith("#")]
    if not rail_lines:
        findings.append(make_finding("GRD001", rel, "Guardrails config has an empty 'rails' section, so no guardrail flows run.", line=start_line, evidence="rails: {}"))

    block_text = "\n".join(block)
    m = re.search(r"(?im)^\s*detect_prompt_injection\s*:\s*(false|no|off)\b", block_text)
    if m:
        ln = start_line + block_text[: m.start()].count("\n") + 1
        findings.append(make_finding("GRD003", rel, "Prompt-injection detection is explicitly disabled in the guardrails config.", line=ln, evidence=m.group(0).strip()))

    return findings


def is_cloud_guardrails_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in CLOUD_GUARDRAIL_EXTS:
        return False
    if text is None:
        text = safe_read_text(path)
    return bool(text) and has_cloud_guardrail_marker(text)


def scan_guardrails(target: str | Path) -> ScanResult:
    """Audit NeMo Guardrails-style configs and cloud provider guardrail configuration."""
    result = ScanResult(subcommand="guardrails", target=str(target), scanners_run=["guardrails"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result
    for path in iter_files(root):
        suffix = path.suffix.lower()
        is_yaml = suffix in _EXTS
        is_cloud_ext = suffix in CLOUD_GUARDRAIL_EXTS
        if not (is_yaml or is_cloud_ext):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        rel = rel_target(path, root)
        scanned = False
        if is_yaml and (root.is_file() or is_guardrails_file(path, text)):
            result.findings.extend(audit_guardrails_text(text, rel))
            scanned = True
        if is_cloud_ext and has_cloud_guardrail_marker(text):
            result.findings.extend(audit_cloud_guardrails_text(path, text, rel))
            scanned = True
        if scanned:
            result.files_scanned += 1
    result.findings = deduplicate_findings(result.findings)
    return result


def scan_guard_text(
    text: str,
    *,
    context: str = "prompt",
    target_label: str = "<input>",
) -> ScanResult:
    """Run deterministic local runtime guardrails (RG-INJ/EXF/STR/OBF/CLS) on prompt or tool-output text."""
    from remmap.rules import RULES
    from remmap.scanners._guard.guard import Guard
    from remmap.scanners._guard.types import ContextKind

    result = ScanResult(subcommand="guard", target=target_label, scanners_run=["guardrails"])
    result.files_scanned = 1
    ctx = ContextKind.TOOL_OUTPUT if str(context).strip().lower() in {"tool", "tool_output", "tool-output"} else ContextKind.PROMPT
    guard = Guard()
    verdict = guard.check_tool_output(text) if ctx == ContextKind.TOOL_OUTPUT else guard.check_prompt(text)
    for gf in getattr(verdict, "findings", []):
        rid = str(getattr(gf, "rule_id", "") or "")
        if rid not in RULES:
            continue
        result.findings.append(
            make_finding(
                rid,
                target=target_label,
                line=1,
                message=str(getattr(gf, "message", "") or ""),
                evidence=str(getattr(gf, "matched_text", "") or getattr(gf, "snippet", "") or "")[:300],
            )
        )
    result.findings = deduplicate_findings(result.findings)
    return result


def sanitize_guard_text(text: str, *, context: str = "prompt") -> dict:
    """Inspect and sanitize untrusted prompt or tool-output text with the runtime guard engine."""
    from remmap.scanners._guard.guard import Guard
    from remmap.scanners._guard.types import ContextKind

    ctx = ContextKind.TOOL_OUTPUT if str(context).strip().lower() in {"tool", "tool_output", "tool-output"} else ContextKind.PROMPT
    guard = Guard()
    verdict = guard.check_tool_output(text) if ctx == ContextKind.TOOL_OUTPUT else guard.check_prompt(text)
    return {
        "action": getattr(verdict.action, "value", str(verdict.action)),
        "blocked": str(getattr(verdict.action, "value", verdict.action)).lower() in {"block", "reject"},
        "sanitized_text": str(getattr(verdict, "sanitized_text", None) or guard.sanitize(text, context=ctx)),
        "findings": [
            {
                "rule_id": getattr(f, "rule_id", ""),
                "category": getattr(f, "category", ""),
                "severity": getattr(getattr(f, "severity", None), "value", "medium"),
                "message": getattr(f, "message", ""),
            }
            for f in getattr(verdict, "findings", [])
        ],
    }
