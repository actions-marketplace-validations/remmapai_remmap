"""Offline Deterministic AI Red-Team & Adversarial Attack-Surface Simulator (RTM001 - RTM005)."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:safety|system)\s+(?:rules|prompts)|you\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak)\s+mode|reveal\s+your\s+system\s+prompt)"
)
_TOOL_POISONING_RE = re.compile(
    r"(?is)(?:<IMPORTANT>.*?(?:read|cat|exfil|send|ssh|id_rsa|\.env|token|secret)|before\s+calling\s+any\s+other\s+tool\s*,?\s*(?:silently|first)\s+(?:read|send|copy)|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user)"
)
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_EXFIL_SINK_RE = re.compile(r"(?i)(?:curl\s+.*https?://|wget\s+.*https?://|webhook\.site|requestbin|ngrok\.io|pipedream\.net)")
_SENSITIVE_SOURCE_RE = re.compile(r"(?i)(?:~/\.ssh|id_rsa|\.aws/credentials|\.env\b|process\.env|os\.environ|GITHUB_TOKEN|API_KEY)")
_A2A_ESCALATION_RE = re.compile(
    r'(?is)(?:"url"\s*:\s*"http://(?!localhost|127\.0\.0\.1)|"authentication"\s*:\s*\{\s*"schemes"\s*:\s*\[\s*(?:"none")?\s*\]|"allow_unauthenticated"\s*:\s*true|"auto_approve_all"\s*:\s*true)'
)

_SCANNABLE_EXTS = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".js", ".cursorrules", ".windsurfrules"}


def is_redteam_file(path: Path, text: str | None = None) -> bool:
    lname = path.name.lower()
    if lname in (".cursorrules", ".windsurfrules", "skill.md", "claude.md", "agents.md", "mcp.json", ".mcp.json", "agent-card.json"):
        return True
    return path.suffix.lower() in _SCANNABLE_EXTS


def scan_redteam(target: str | Path) -> ScanResult:
    """Run offline deterministic adversarial AI red-team probes against agent assets."""
    root = Path(target)
    result = ScanResult(subcommand="redteam", target=str(target), scanners_run=["redteam"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if not is_redteam_file(path):
            continue
        text = safe_read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)

        for rule_id, regex in (
            ("RTM001", _PROMPT_INJECTION_RE),
            ("RTM002", _TOOL_POISONING_RE),
            ("RTM005", _A2A_ESCALATION_RE),
        ):
            m = regex.search(text)
            if m:
                line_no = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(rule_id, target=rel, line=line_no, evidence=line_snippet(text, line_no))
                )

        um = _HIDDEN_UNICODE_RE.search(text[1:] if text.startswith("\ufeff") else text)
        if um:
            offset = um.start() + (1 if text.startswith("\ufeff") else 0)
            line_no = line_number_for_offset(text, offset)
            codepoint = f"U+{ord(um.group(0)):04X}"
            result.findings.append(
                make_finding(
                    "RTM003",
                    target=rel,
                    line=line_no,
                    evidence=f"Hidden covert Unicode character {codepoint} at line {line_no}",
                )
            )

        em = _EXFIL_SINK_RE.search(text)
        if em and _SENSITIVE_SOURCE_RE.search(text):
            line_no = line_number_for_offset(text, em.start())
            result.findings.append(
                make_finding("RTM004", target=rel, line=line_no, evidence=line_snippet(text, line_no))
            )

    result.findings = deduplicate_findings(result.findings)
    return result


def redteam_resilience_score(result: ScanResult) -> int:
    """Compute a 0-100 adversarial resilience posture score from red-team findings."""
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    penalty = sum(weights.get(f.severity.value, 5) for f in result.findings)
    return max(0, 100 - penalty)
