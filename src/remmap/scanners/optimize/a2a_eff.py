"""AI-for-AI optimization checks: strict tool/agent schemas, handoff budgets, and tiered model routing."""

from __future__ import annotations

import json
import re
from pathlib import Path

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import is_fixture_path, line_number_for_offset, line_snippet

_FRONTIER_MODEL_RE = re.compile(
    r"""["'](claude-(?:3-)?opus[^"']*|o1(?:-pro)?|o3(?:-pro)?|gpt-5-pro|gemini-2\.5-pro)["']""",
    re.IGNORECASE,
)
_LOOP_CONTEXT_RE = re.compile(
    r"\b(classify|router|route_|triage|extract_|summarize_batch|for\s+\w+\s+in\s+|while\s+True)\b",
    re.IGNORECASE,
)
_HANDOFF_RE = re.compile(
    r"\b(handoff|delegate_to|spawn_agent|subagent|AgentTeam|Crew\(|AutoGen|Swarm\()\b",
    re.IGNORECASE,
)
_BUDGET_RE = re.compile(
    r"\b(max_tokens|max_turns|max_steps|max_iterations|token_budget|cost_limit|timeout)\b",
    re.IGNORECASE,
)


def scan_a2a_efficiency(path: Path, text: str, rel: str) -> list[Finding]:
    """Detect AI-for-AI schema looseness, unbudgeted multi-agent handoffs, and frontier-model overuse."""
    findings: list[Finding] = []
    suffix = path.suffix.lower()

    # OPT-A2A-001: JSON tool / agent-card schemas missing additionalProperties: false or required
    if suffix == ".json" and ('"inputSchema"' in text or '"parameters"' in text):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            tools = data.get("tools") or data.get("skills") or []
            if isinstance(tools, list):
                loose: list[str] = []
                for idx, item in enumerate(tools):
                    if not isinstance(item, dict):
                        continue
                    schema = item.get("inputSchema") or item.get("parameters")
                    if not isinstance(schema, dict) or schema.get("type") != "object":
                        continue
                    props = schema.get("properties")
                    if isinstance(props, dict) and len(props) >= 2:
                        if schema.get("additionalProperties") is not False and not schema.get("required"):
                            loose.append(str(item.get("name") or item.get("id") or f"tool[{idx}]"))
                if loose:
                    findings.append(
                        make_finding(
                            "OPT-A2A-001",
                            target=rel,
                            line=1,
                            evidence=f"{len(loose)} schema(s) lack additionalProperties:false and required: {', '.join(loose[:5])}",
                        )
                    )

    # OPT-A2A-002 & OPT-COST-006 on Python / TS / JS agent code (comments and test/fixture paths excluded)
    if suffix in (".py", ".ts", ".tsx", ".js", ".mjs") and not is_fixture_path(path):
        rel_l = rel.lower()
        if any(tok in rel_l for tok in (".test.", ".spec.", "_test.", "/tests/", "/__tests__/")):
            return findings
        stripped_lines = []
        for ln in text.splitlines():
            s = ln.lstrip()
            if s.startswith(("#", "//", "/*", "*")):
                stripped_lines.append("")
            else:
                stripped_lines.append(ln)
        code_only = "\n".join(stripped_lines)
        hm = _HANDOFF_RE.search(code_only)
        if hm and not _BUDGET_RE.search(code_only):
            line_no = line_number_for_offset(code_only, hm.start())
            findings.append(
                make_finding(
                    "OPT-A2A-002",
                    target=rel,
                    line=line_no,
                    evidence=line_snippet(text, line_no),
                )
            )
        fm = _FRONTIER_MODEL_RE.search(code_only)
        if fm and _LOOP_CONTEXT_RE.search(code_only):
            line_no = line_number_for_offset(code_only, fm.start())
            findings.append(
                make_finding(
                    "OPT-COST-006",
                    target=rel,
                    line=line_no,
                    evidence=line_snippet(text, line_no),
                )
            )

    return findings
