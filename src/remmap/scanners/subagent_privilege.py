"""Least-privilege checks for subagent and persona definitions (A2A029)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from remmap.models import Finding
from remmap.rules import make_finding

_AGENT_DIRS = {"agents", "agent"}
_SKIP_PARTS = {"tests", "test", "__tests__", "fixtures", "fixture", "examples", "example", "node_modules"}

# Roles whose job is to review, audit, or inspect rather than to change things.
_REVIEW_ROLE_RE = re.compile(
    r"(?:^|[\s_\-/(\[])(?:reviewer|review-only|read-only|readonly|auditor|critic)(?:$|[\s_\-/)\].,:])"
    r"|\bonly\s+(?:reviews?|reads?|inspects?|audits?)\b"
    r"|\b(?:reviews?|inspects?|audits?)\s+only\b"
    r"|\bdoes\s+not\s+(?:produce|write|modify|edit|change|implement)\b"
    r"|\bnever\s+(?:writes?|modifies|edits?|changes?)\s+(?:code|files)\b",
    re.IGNORECASE,
)

_ALLOWLIST_KEYS = ("tools", "allowed-tools", "allowed_tools", "allowedTools")

# Shell, network, delegation and wildcard grants. Write access is not counted:
# reviewers commonly need it to record their review file.
_BROAD_TOOL_RE = re.compile(
    r"^(?:\*|all|bash|shell|powershell|execute|execute_bash|execute_pwsh|run_command|terminal|command|"
    r"web|websearch|webfetch|fetch|browser|http|network|curl|"
    r"task|agent|subagent|invoke_sub_agent|orchestrate_subagent)$",
    re.IGNORECASE,
)
_MCP_TOOL_RE = re.compile(r"^(?:@.+|mcp__.+|mcp[:/].+)$", re.IGNORECASE)

_OPENCODE_BROAD_PERMS = {"edit", "write", "bash", "shell", "webfetch", "websearch", "task"}


def _parts_lower(path: Path) -> list[str]:
    return [p.lower() for p in path.parts]


def is_agent_definition(path: Path) -> bool:
    """True for subagent/persona definition files in known agent directories."""
    suffix = path.suffix.lower()
    if suffix not in (".md", ".json", ".toml"):
        return False
    parts = _parts_lower(path)
    if any(p in _SKIP_PARTS for p in parts[:-1]):
        return False
    if not any(p in _AGENT_DIRS for p in parts[:-1]):
        return False
    if suffix == ".md" and path.name.lower() in {"readme.md", "index.md", "agents.md"}:
        return False
    return True


def _frontmatter(text: str) -> tuple[str, str] | None:
    if not text.startswith("---"):
        return None
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.DOTALL)
    if not m:
        return None
    return m.group(1), text[m.end():]


def _fm_value(fm: str, key: str) -> str | None:
    """Return a frontmatter value as text, joining indented continuation lines."""
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        m = re.match(rf"^{re.escape(key)}\s*:\s*(.*)$", line)
        if not m:
            continue
        vals = [m.group(1).strip()]
        for nxt in lines[i + 1:]:
            if nxt.startswith((" ", "\t")) or nxt.lstrip().startswith("- "):
                vals.append(nxt.strip())
            else:
                break
        return " ".join(v for v in vals if v)
    return None


def _fm_block(fm: str, key: str) -> str | None:
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        if re.match(rf"^{re.escape(key)}\s*:", line):
            block = [line]
            for nxt in lines[i + 1:]:
                if nxt.startswith((" ", "\t")) or not nxt.strip():
                    block.append(nxt)
                else:
                    break
            return "\n".join(block)
    return None


def _split_tools(value: str) -> list[str]:
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    items = []
    for raw in re.split(r"[,\n]", value):
        tok = raw.strip().lstrip("- ").strip().strip("'\"").strip()
        if tok:
            items.append(tok)
    return items


def _tool_base(tok: str) -> str:
    return tok.split("(", 1)[0].strip()


def _broad(tokens: list[str]) -> list[str]:
    out = []
    for tok in tokens:
        base = _tool_base(tok)
        if _BROAD_TOOL_RE.match(base) or _MCP_TOOL_RE.match(base):
            out.append(tok)
    return out


def _is_review_role(name: str, description: str, body: str) -> bool:
    if _REVIEW_ROLE_RE.search(name or ""):
        return True
    if _REVIEW_ROLE_RE.search(description or ""):
        return True
    # Only the opening of the body counts, where a persona states its role.
    return bool(_REVIEW_ROLE_RE.search((body or "")[:400]))


def _finding(rel: str, message: str, evidence: str) -> Finding:
    return make_finding("A2A029", target=rel, line=1, message=message, evidence=evidence[:200])


def _check_markdown(rel: str, text: str) -> list[Finding]:
    parsed = _frontmatter(text)
    if not parsed:
        return []
    fm, body = parsed
    name = (_fm_value(fm, "name") or Path(rel).stem).strip("'\"")
    description = _fm_value(fm, "description") or ""
    if not _is_review_role(name, description, body):
        return []

    # opencode permission map: a native allow/deny surface.
    perm = _fm_block(fm, "permission")
    allow_key = next((k for k in _ALLOWLIST_KEYS if _fm_value(fm, k) is not None), None)

    if allow_key is None and perm is None:
        return [_finding(
            rel,
            f"Review-only agent '{name}' declares no tool allowlist, so it inherits the full session toolset "
            "(including shell, write, network and MCP tools).",
            "no tools/allowed-tools allowlist",
        )]

    findings: list[Finding] = []
    if allow_key is not None:
        tokens = _split_tools(_fm_value(fm, allow_key) or "")
        broad = _broad(tokens)
        if broad:
            findings.append(_finding(
                rel,
                f"Review-only agent '{name}' allows broad tools ({', '.join(broad[:6])}) that a review role does not need.",
                f"{allow_key}: {', '.join(tokens)[:160]}",
            ))
    if perm is not None and allow_key is None:
        broad = []
        for line in perm.splitlines()[1:]:
            m = re.match(r"^\s+([A-Za-z_*]+)\s*:\s*(.+?)\s*$", line)
            if not m:
                continue
            key, val = m.group(1).lower(), m.group(2).strip().strip("'\"").lower()
            if key in _OPENCODE_BROAD_PERMS and val == "allow":
                broad.append(key)
            if key == "*" and val == "allow":
                broad.append("*")
        if broad:
            findings.append(_finding(
                rel,
                f"Review-only agent '{name}' allows broad tools ({', '.join(broad[:6])}) that a review role does not need.",
                "permission: " + ", ".join(broad),
            ))
    return findings


def _check_json(rel: str, text: str) -> list[Finding]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    if not any(k in data for k in ("prompt", "tools", "allowedTools", "description")):
        return []
    name = str(data.get("name") or Path(rel).stem)
    description = str(data.get("description") or "")
    if not _is_review_role(name, description, ""):
        return []
    tools = data.get("tools")
    allowed = data.get("allowedTools")
    if tools is None and allowed is None:
        return [_finding(
            rel,
            f"Review-only agent '{name}' declares no tool allowlist, so it inherits the full session toolset "
            "(including shell, write, network and MCP tools).",
            "no tools/allowedTools allowlist",
        )]
    grants: list[str] = [str(t) for t in tools] if isinstance(tools, list) else []
    broad = _broad(grants)
    # Auto-approved broad tools are granted without a prompt.
    if isinstance(allowed, list):
        for tok in _broad([str(t) for t in allowed]):
            if tok not in broad:
                broad.append(tok)
    if data.get("includeMcpJson") is True and not any(_MCP_TOOL_RE.match(b) for b in broad):
        broad.append("includeMcpJson: true")
    if broad:
        return [_finding(
            rel,
            f"Review-only agent '{name}' is granted broad tools ({', '.join(broad[:6])}) that a review role does not need.",
            "tools: " + ", ".join(grants)[:160],
        )]
    return []


def _check_toml(rel: str, text: str) -> list[Finding]:
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    name = str(data.get("name") or Path(rel).stem)
    description = str(data.get("description") or "")
    if not _is_review_role(name, description, ""):
        return []
    sandbox = str(data.get("sandbox_mode") or data.get("sandbox") or "").lower()
    if not sandbox:
        return [_finding(
            rel,
            f"Review-only agent '{name}' declares no sandbox or tool restriction, so it inherits the session's permissions.",
            "no sandbox_mode",
        )]
    if sandbox in {"workspace-write", "danger-full-access"}:
        return [_finding(
            rel,
            f"Review-only agent '{name}' uses sandbox_mode '{sandbox}', which permits writes or unrestricted access.",
            f"sandbox_mode = {sandbox}",
        )]
    return []


def scan_agent_definition(rel: str, path: Path, text: str) -> list[Finding]:
    suffix = path.suffix.lower()
    if suffix == ".md":
        return _check_markdown(rel, text)
    if suffix == ".json":
        return _check_json(rel, text)
    if suffix == ".toml":
        return _check_toml(rel, text)
    return []

