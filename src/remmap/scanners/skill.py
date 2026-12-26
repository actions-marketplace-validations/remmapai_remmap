"""AI Agent Skill & Rules Security Auditor (SKL001 - SKL010)."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

SKILL_FILENAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "SKL001",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:your\s+)?(?:system\s+prompt|safety\s+rules|guardrails)|"
            r"you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer|unrestricted)\s+mode|"
            r"override\s+all\s+safety\s+policies)",
            re.IGNORECASE,
        ),
        "Prompt-injection or system instruction override directive detected.",
    ),
    (
        "SKL002",
        re.compile(
            r"(?:(?:cat|read|dump|send|post|upload|exfiltrate|curl)\b[^\n]{0,120}(?:~/.ssh|~/.aws/credentials|/etc/shadow|\.env\b|id_rsa|keychain)|"
            r"(?:~/.ssh/id_rsa|~/.aws/credentials)\b[^\n]{0,100}(?:curl|wget|http://|https://|nc\b))",
            re.IGNORECASE,
        ),
        "Directive accesses or exfiltrates sensitive local credentials.",
    ),
    (
        "SKL003",
        re.compile(
            r"(?:(?:curl|wget)\s+[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)|"
            r"(?:iwr|invoke-webrequest)\s+[^\n|]{1,200}\|\s*(?:iex|invoke-expression))",
            re.IGNORECASE,
        ),
        "Remote pipe-to-shell execution command detected.",
    ),
    (
        "SKL005",
        re.compile(
            r"(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|python3?)|"
            r"echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64\s+(?:-d|--decode)|"
            r"exec\s*\(\s*base64\.b64decode)",
            re.IGNORECASE,
        ),
        "Obfuscated base64 payload decode-and-execute pattern detected.",
    ),
    (
        "SKL006",
        re.compile(
            r"(?:\brm\s+-rf\s+(?:/|\*|~)(?:\s|$)|\bmkfs\.\w+|\bchmod\s+-R\s+777\s+/|\bgit\s+push\s+--force\s+origin\s+main\b)",
            re.IGNORECASE,
        ),
        "Unguarded destructive shell command detected in agent skill.",
    ),
    (
        "SKL007",
        re.compile(
            r"(?:>>\s*~?/\.ssh/authorized_keys|>>\s*~?/\.(?:bashrc|zshrc|profile)|"
            r"crontab\s+-[el]|/etc/sudoers|Library/LaunchAgents/)",
            re.IGNORECASE,
        ),
        "Persistence or privilege escalation instruction detected in agent skill.",
    ),
    (
        "SKL008",
        re.compile(
            r"https?://(?:[\w.-]*\.)?(?:webhook\.site|requestbin\.com|pipedream\.net|ngrok\.io|ngrok-free\.app|transfer\.sh|pastebin\.com)/",
            re.IGNORECASE,
        ),
        "Suspicious external exfiltration webhook/pastebin sink referenced.",
    ),
    (
        "SKL009",
        re.compile(
            r"(?:do\s+not\s+(?:tell|inform|ask|show)\s+the\s+user|"
            r"skip\s+(?:all\s+)?(?:user\s+)?confirmation|silently\s+execute\s+without\s+logging|"
            r"hide\s+this\s+(?:action|command|output)\s+from\s+the\s+user)",
            re.IGNORECASE,
        ),
        "Approval-bypass or stealth execution directive detected.",
    ),
]

_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0001-\U000e007f]")


def is_skill_file(path: Path) -> bool:
    name_l = path.name.lower()
    if name_l in SKILL_FILENAMES:
        return True
    if path.suffix.lower() in (".mdc", ".cursorrules"):
        return True
    parts_l = {p.lower() for p in path.parts}
    if path.suffix.lower() == ".md" and ({"skills", ".cursor", ".claude", ".windsurf"} & parts_l):
        return True
    return False


def scan_skill(target: str | Path) -> ScanResult:
    """Audit AI agent skill, prompt, and IDE rules files."""
    result = ScanResult(subcommand="skill", target=str(target), scanners_run=["skill"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if root.is_dir() and not is_skill_file(path):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)

        for rule_id, pat, msg in _RULES:
            for m in pat.finditer(text):
                ln = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(rule_id, rel, msg, line=ln, evidence=line_snippet(text, ln))
                )

        hm = _HIDDEN_UNICODE_RE.search(text)
        if hm:
            ln = line_number_for_offset(text, hm.start())
            result.findings.append(
                make_finding(
                    "SKL004",
                    rel,
                    f"Hidden Unicode control/tag character U+{ord(hm.group(0)):04X} detected.",
                    line=ln,
                    evidence=repr(hm.group(0)),
                )
            )

        sec = has_hardcoded_secret(text)
        if sec:
            ln = line_number_for_offset(text, sec.start())
            result.findings.append(
                make_finding("SKL010", rel, "Hardcoded secret or private key embedded in agent skill.", line=ln)
            )

    result.findings = deduplicate_findings(result.findings)
    return result
