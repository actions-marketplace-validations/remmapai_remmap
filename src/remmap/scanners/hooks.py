"""Agent hook script auditor (HOK001).

Detects hook scripts that interpolate an MCP server name, hook stdin JSON, or
tool_input field into a command that is then executed through a shell.
"""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_HOOK_SUFFIXES = {".js", ".ts", ".mjs", ".cjs", ".py", ".sh", ".ps1"}
_HOOK_DIR_NAMES = {"hooks", ".hooks"}
_WINDOW = 40

_SHELL_TRUE_RE = re.compile(r"shell\s*[:=]\s*(?:true|True)\b")
_OS_SYSTEM_RE = re.compile(r"\bos\.system\s*\(")
_SPAWN_RE = re.compile(
    r"(?:spawnSync|spawn|execSync|execFileSync|exec|os\.system|subprocess\.(?:run|call|Popen|check_output))\s*\(\s*([^,\n)]+)"
)
_INTERPOLATION_RE = re.compile(
    r"(?:"
    r"\.replace\(\s*/\\\{server\\\}/g\s*,\s*(?:serverName|server_name)\s*\)|"
    r"\.replace\(\s*['\"]\{server\}['\"]\s*,\s*(?:serverName|server_name)\s*\)|"
    r"\{server\}|"
    r"\$\{(?:serverName|server_name|tool_input|toolInput)[^}]*\}|"
    r"(?:serverName|server_name|tool_input|toolInput)\s*\+|"
    r"\+\s*(?:serverName|server_name|tool_input|toolInput)|"
    r"(?:tool_input|toolInput)\b|"
    r"(?:JSON\.parse\([^)]*stdin|sys\.stdin|process\.stdin|hookStdin)"
    r")",
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def is_hook_file(path: Path) -> bool:
    if path.suffix.lower() not in _HOOK_SUFFIXES:
        return False
    parts = {p.lower() for p in path.parts}
    if parts & _HOOK_DIR_NAMES:
        return True
    name = path.name.lower()
    return name.endswith(".hook.js") or name.endswith(".hook.py")


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith(("//", "#", "*", "/*"))


def _command_arg_near(lines: list[str], idx: int) -> str | None:
    start = max(0, idx - 6)
    chunk = "\n".join(lines[start : idx + 1])
    matches = list(_SPAWN_RE.finditer(chunk))
    if not matches:
        return None
    return matches[-1].group(1).strip().strip("'\"`")


def _assignment_window(lines: list[str], idx: int, ident: str) -> str:
    start = max(0, idx - _WINDOW)
    assigned: list[str] = []
    assign_re = re.compile(rf"\b(?:const|let|var)?\s*{re.escape(ident)}\s*=")
    call_re = re.compile(rf"\b{re.escape(ident)}\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    callees: set[str] = set()
    for line in lines[start : idx + 1]:
        if assign_re.search(line):
            assigned.append(line)
            m = call_re.search(line)
            if m:
                callees.add(m.group(1))
    # Include the body of a helper that produced the command, e.g. reconnectCommand().
    if callees:
        text = "\n".join(lines)
        for callee in callees:
            fn = re.search(
                rf"function\s+{re.escape(callee)}\s*\([^)]*\)\s*\{{[\s\S]{{0,800}}?\n\}}",
                text,
            )
            if fn:
                assigned.append(fn.group(0))
            py = re.search(
                rf"def\s+{re.escape(callee)}\s*\([^)]*\):[\s\S]{{0,800}}?(?:\ndef\s|\Z)",
                text,
            )
            if py:
                assigned.append(py.group(0))
    return "\n".join(assigned)


def _scan_hook_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        if not (_SHELL_TRUE_RE.search(line) or _OS_SYSTEM_RE.search(line)):
            continue
        arg = _command_arg_near(lines, idx)
        if not arg:
            continue
        evidence_src = arg
        if _IDENT_RE.match(arg):
            evidence_src = _assignment_window(lines, idx, arg)
        if not evidence_src or not _INTERPOLATION_RE.search(evidence_src):
            continue
        ln = idx + 1
        findings.append(
            make_finding(
                "HOK001",
                rel,
                "Hook script builds a shell command from an MCP server name, hook stdin, or tool_input and executes it with a shell.",
                line=ln,
                evidence=line_snippet(text, ln),
            )
        )
        break

    if not findings:
        for m in re.finditer(
            r"(?:execSync|exec|os\.system)\s*\(\s*[`'\"][^`'\"]*\$\{(?:serverName|server_name|tool_input|toolInput)",
            text,
        ):
            ln = line_number_for_offset(text, m.start())
            findings.append(
                make_finding(
                    "HOK001",
                    rel,
                    "Hook script builds a shell command from an MCP server name, hook stdin, or tool_input and executes it with a shell.",
                    line=ln,
                    evidence=line_snippet(text, ln),
                )
            )
            break

    return findings


def scan_hooks(target: str | Path) -> ScanResult:
    """Audit agent hook scripts for shell command injection from MCP/tool input."""
    result = ScanResult(subcommand="hooks", target=str(target), scanners_run=["hooks"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if root.is_dir() and not is_hook_file(path):
            continue
        if root.is_file() and not is_hook_file(path) and path.suffix.lower() not in _HOOK_SUFFIXES:
            continue
        text = safe_read_text(path)
        if not text:
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        result.findings.extend(_scan_hook_text(text, rel))

    result.findings = deduplicate_findings(result.findings)
    return result
