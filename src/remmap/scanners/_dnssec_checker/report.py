"""Render findings as text, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, SEVERITIES, Finding, sort_findings

INFO_URI = "https://github.com/remmapai/remmap-dnssec-checker"
_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summary(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in SEVERITIES}


def render(findings: list[Finding], fmt: str, command: str, scanned: list[str], extra: dict[str, Any] | None = None) -> str:
    findings = sort_findings(findings)
    if fmt == "json":
        doc: dict[str, Any] = {
            "tool": "remmap-dnssec-checker",
            "version": __version__,
            "command": command,
            "scanned": scanned,
            "summary": summary(findings),
            "findings": [f.to_dict() for f in findings],
        }
        if extra:
            doc.update(extra)
        return json.dumps(doc, indent=2) + "\n"
    if fmt == "sarif":
        used = sorted({f.rule_id for f in findings})
        rules = [
            {
                "id": rid,
                "name": "".join(w.capitalize() for w in RULES[rid].title.replace("/", " ").replace("(", " ").replace(")", " ").split()),
                "shortDescription": {"text": RULES[rid].title},
                "fullDescription": {"text": RULES[rid].help},
                "help": {"text": RULES[rid].help},
                "helpUri": INFO_URI + "#rules",
                "defaultConfiguration": {"level": _SARIF_LEVEL[RULES[rid].severity]},
                "properties": {"severity": RULES[rid].severity, "category": RULES[rid].category},
            }
            for rid in used
        ]
        index = {rid: i for i, rid in enumerate(used)}
        results = []
        for f in findings:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.path.replace("\\", "/")}}
            if f.line:
                phys["region"] = {"startLine": f.line}
            results.append({
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message or f.title},
                "locations": [{"physicalLocation": phys}],
                "properties": {"severity": f.severity},
            })
        doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "remmap-dnssec-checker", "version": __version__, "informationUri": INFO_URI, "rules": rules}},
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }],
        }
        return json.dumps(doc, indent=2) + "\n"
    lines = []
    for f in findings:
        loc = f.path + (":" + str(f.line) if f.line else "")
        lines.append(loc + ": " + f.severity.upper().ljust(8) + " " + f.rule_id + " " + f.message)
    s = summary(findings)
    lines.append(str(len(findings)) + " finding(s) for " + str(len(scanned)) + " target(s): " + ", ".join(k + "=" + str(v) for k, v in s.items()))
    return "\n".join(lines) + "\n"


def rules_list() -> list[dict[str, str]]:
    return [{"id": r.id, "severity": r.severity, "category": r.category, "title": r.title, "help": r.help} for r in RULES.values()]
