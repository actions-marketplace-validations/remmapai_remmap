"""Project integration bootstrapper ('remmap init').

Generates or non-destructively merges opt-in integrations for:
- Git pre-commit (.pre-commit-config.yaml)
- GitHub Actions CI (.github/workflows/remmap.yml) with SARIF + PR summary
- Claude Code hooks (.claude/settings.json)
- MCP server registration (.mcp.json, plus Cursor / VS Code / Codex when requested
  or when those project directories already exist)
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap import __version__

_PRECOMMIT_BLOCK = """  - repo: https://github.com/remmapai/remmap
    rev: v{version}
    hooks:
      - id: remmap-scan
"""

_GHA_WORKFLOW = """name: RemMap AI Security Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  remmap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run RemMap Security Scan
        uses: remmapai/remmap@v{version}
        with:
          target: "."
          subcommand: "scan"
          format: "sarif"
          fail-on: "high"
          upload-sarif: "true"
          pr-summary: "true"
"""


@dataclass
class InitAction:
    integration: str
    path: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "integration": self.integration,
            "path": self.path,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass
class InitReport:
    target: str
    dry_run: bool
    actions: list[InitAction] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "dry_run": self.dry_run,
            "actions": [a.to_dict() for a in self.actions],
        }


def mcp_launch_command() -> tuple[str, list[str]]:
    """Prefer the installed remmap CLI; otherwise pin the uvx package version."""
    if shutil.which("remmap"):
        return "remmap", ["mcp"]
    if shutil.which("uvx"):
        return "uvx", [f"remmap=={__version__}", "mcp"]
    return "remmap", ["mcp"]


def _detect_json_indent(text: str) -> int | str:
    """Return the indentation unit of an existing JSON document (space count or tab)."""
    lines = text.splitlines()
    if len(lines) < 2:
        return 2
    fallback: int | None = None
    for line in lines[1:]:
        if line.startswith("\t"):
            return "\t"
        stripped = line.lstrip(" ")
        if stripped and stripped != line:
            width = len(line) - len(stripped)
            if stripped[0] in "}]":
                fallback = fallback or width
                continue
            return width
    return fallback or 2


def _dump_json_like(data: Any, original: str | None) -> str:
    """Serialize JSON, keeping the indentation style of the file being edited."""
    nl = chr(10)
    if original is None:
        return json.dumps(data, indent=2) + nl
    if nl not in original.strip():
        # Single-line document: keep it on one line.
        spaced = ", " in original or ": " in original
        dumped = json.dumps(data, separators=(", ", ": ") if spaced else (",", ":"))
    else:
        dumped = json.dumps(data, indent=_detect_json_indent(original))
    if original.endswith(nl):
        dumped += nl
    return dumped


def _stdio_server_entry() -> dict[str, Any]:
    command, args = mcp_launch_command()
    return {"type": "stdio", "command": command, "args": args}


def _init_precommit(root: Path, *, dry_run: bool) -> InitAction:
    p = root / ".pre-commit-config.yaml"
    block = _PRECOMMIT_BLOCK.format(version=__version__)
    if p.exists():
        text = p.read_text(encoding="utf-8", errors="replace")
        if "remmapai/remmap" in text or "id: remmap-scan" in text:
            return InitAction("pre-commit", str(p), "unchanged", "RemMap hook already configured")
        new_text = text.rstrip() + "\n" + block
        if not dry_run:
            p.write_text(new_text, encoding="utf-8")
        return InitAction("pre-commit", str(p), "would_update" if dry_run else "updated", "Appended remmap-scan hook")
    content = "repos:\n" + block
    if not dry_run:
        p.write_text(content, encoding="utf-8")
    return InitAction("pre-commit", str(p), "would_create" if dry_run else "created", "Created .pre-commit-config.yaml")


def _init_github_action(root: Path, *, dry_run: bool, force: bool) -> InitAction:
    p = root / ".github" / "workflows" / "remmap.yml"
    if p.exists() and not force:
        return InitAction("github-action", str(p), "unchanged", "Workflow already exists (pass --force to overwrite)")
    content = _GHA_WORKFLOW.format(version=__version__)
    status = ("would_update" if p.exists() else "would_create") if dry_run else ("updated" if p.exists() else "created")
    if not dry_run:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return InitAction("github-action", str(p), status, "Configured GitHub Actions SARIF + PR summary workflow")


def _init_claude_hook(root: Path, *, dry_run: bool) -> InitAction:
    p = root / ".claude" / "settings.json"
    data: dict[str, Any] = {}
    existed = p.exists()
    original: str | None = None
    if existed:
        try:
            original = p.read_text(encoding="utf-8")
            loaded = json.loads(original)
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            return InitAction("claude-hook", str(p), "unchanged", "Existing .claude/settings.json is not valid JSON; skipped")

    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return InitAction("claude-hook", str(p), "unchanged", "Existing hooks field is not an object; skipped")
    stop_hooks = hooks.setdefault("Stop", [])
    if not isinstance(stop_hooks, list):
        return InitAction("claude-hook", str(p), "unchanged", "Existing hooks.Stop is not a list; skipped")

    if "remmap" in json.dumps(stop_hooks):
        return InitAction("claude-hook", str(p), "unchanged", "RemMap hook already present in .claude/settings.json")

    stop_hooks.append(
        {
            "hooks": [
                {
                    "type": "command",
                    "command": "remmap scan --fail-on high .",
                }
            ]
        }
    )
    status = ("would_update" if existed else "would_create") if dry_run else ("updated" if existed else "created")
    if not dry_run:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_dump_json_like(data, original), encoding="utf-8")
    return InitAction("claude-hook", str(p), status, "Added RemMap Stop hook to .claude/settings.json")


def _merge_mcp_servers_json(
    path: Path,
    *,
    servers_key: str,
    dry_run: bool,
    integration: str,
    created_detail: str,
) -> InitAction:
    data: dict[str, Any] = {}
    existed = path.exists()
    original: str | None = None
    if existed:
        try:
            original = path.read_text(encoding="utf-8")
            loaded = json.loads(original)
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            return InitAction(integration, str(path), "unchanged", f"Existing {path.name} is not valid JSON; skipped")

    servers = data.setdefault(servers_key, {})
    if not isinstance(servers, dict):
        return InitAction(integration, str(path), "unchanged", f"Existing {servers_key} is not an object; skipped")
    if "remmap" in servers:
        return InitAction(integration, str(path), "unchanged", f"remmap MCP server already registered in {path.name}")

    servers["remmap"] = _stdio_server_entry()
    status = ("would_update" if existed else "would_create") if dry_run else ("updated" if existed else "created")
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_dump_json_like(data, original), encoding="utf-8")
    return InitAction(integration, str(path), status, created_detail)


def _init_mcp_json(root: Path, *, dry_run: bool) -> InitAction:
    return _merge_mcp_servers_json(
        root / ".mcp.json",
        servers_key="mcpServers",
        dry_run=dry_run,
        integration="mcp",
        created_detail="Registered remmap MCP server in .mcp.json",
    )


def _init_cursor_mcp(root: Path, *, dry_run: bool) -> InitAction:
    return _merge_mcp_servers_json(
        root / ".cursor" / "mcp.json",
        servers_key="mcpServers",
        dry_run=dry_run,
        integration="cursor-mcp",
        created_detail="Registered remmap MCP server in .cursor/mcp.json",
    )


def _init_vscode_mcp(root: Path, *, dry_run: bool) -> InitAction:
    return _merge_mcp_servers_json(
        root / ".vscode" / "mcp.json",
        servers_key="servers",
        dry_run=dry_run,
        integration="vscode-mcp",
        created_detail="Registered remmap MCP server in .vscode/mcp.json",
    )


def _codex_has_remmap(text: str) -> bool:
    """True when a Codex config already defines the remmap MCP server in any TOML spelling."""
    name = "(?:remmap|\"remmap\"|'remmap')"
    table = r'^\s*\[\s*mcp_servers\s*\.\s*' + name + r'\s*\]'
    dotted = r'^\s*mcp_servers\s*\.\s*' + name + r'\s*[.=]'
    for pat in (table, dotted):
        if re.search(pat, text, re.MULTILINE):
            return True
    # Inline table form: [mcp_servers] followed by remmap = { ... }.
    m = re.search(r'^\s*\[\s*mcp_servers\s*\]\s*$', text, re.MULTILINE)
    if m:
        rest = text[m.end():]
        nxt = re.search(r'^\s*\[', rest, re.MULTILINE)
        body = rest[: nxt.start()] if nxt else rest
        if re.search(r'^\s*' + name + r'\s*=', body, re.MULTILINE):
            return True
    return False

def _init_codex_mcp(root: Path, *, dry_run: bool) -> InitAction:
    p = root / ".codex" / "config.toml"
    existed = p.exists()
    text = ""
    if existed:
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            return InitAction("codex-mcp", str(p), "unchanged", "Existing .codex/config.toml could not be read; skipped")
        if _codex_has_remmap(text):
            return InitAction("codex-mcp", str(p), "unchanged", "remmap MCP server already registered in .codex/config.toml")

    command, args = mcp_launch_command()
    block = (
        "\n[mcp_servers.remmap]\n"
        f'command = "{command}"\n'
        f"args = {json.dumps(args)}\n"
    )
    new_text = (text.rstrip() + "\n" + block) if text.strip() else block.lstrip()
    status = ("would_update" if existed else "would_create") if dry_run else ("updated" if existed else "created")
    if not dry_run:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(new_text if new_text.endswith("\n") else new_text + "\n", encoding="utf-8")
    return InitAction("codex-mcp", str(p), status, "Registered remmap MCP server in .codex/config.toml")



_STARTER_POLICY_TOML = """# RemMap scan policy (.remmap.toml)
# Auto-discovered by 'remmap scan' in this repository.
[scan]
fail_on = "high"
inline_ignore = true
# ignore_rules = ["INF001"]
# baseline = ".remmap-baseline.json"
exclude = [
  "node_modules/",
  ".venv/",
  "dist/",
  "build/",
  "vendor/",
]
"""

_STARTER_REMMAPIGNORE = """# RemMap ignore patterns (.remmapignore)
node_modules/
.venv/
dist/
build/
*.min.js
"""


def _init_policy(root: Path, *, dry_run: bool = False, force: bool = False) -> list[InitAction]:
    actions: list[InitAction] = []
    for rel, content, label in (
        (".remmap.toml", _STARTER_POLICY_TOML, "policy-toml"),
        (".remmapignore", _STARTER_REMMAPIGNORE, "remmapignore"),
    ):
        p = root / rel
        if p.exists() and not force:
            actions.append(InitAction(label, str(p), "unchanged", f"{rel} already exists (use --force to overwrite)"))
            continue
        status = ("would_update" if p.exists() else "would_create") if dry_run else ("updated" if p.exists() else "created")
        if not dry_run:
            p.write_text(content, encoding="utf-8")
        actions.append(InitAction(label, str(p), status, f"Scaffolded starter {rel}"))
    return actions



_STARTER_CUSTOM_RULES = """# RemMap custom organization rules (.remmap-rules.toml)
# Purely declarative regex + glob checks evaluated alongside built-in rules.

[[rules]]
id = "ORG-001"
title = "Disallow internal staging endpoints in agent configs"
severity = "high"
pattern = "https?://[a-z0-9.-]+\\.staging\\.internal"
file_globs = ["*.json", "*.yaml", "*.yml", "*.toml", "SKILL.md"]
detail = "Staging internal URLs must not be committed to agent or MCP configurations."
remediation = "Replace internal staging URLs with environment variables or production endpoints."
owasp = ["ASI02"]
cwe = ["CWE-200"]
"""


def _init_custom_rules(root: Path, *, dry_run: bool = False, force: bool = False) -> InitAction:
    p = root / ".remmap-rules.toml"
    if p.exists() and not force:
        return InitAction("custom-rules", str(p), "unchanged", ".remmap-rules.toml already exists (use --force to overwrite)")
    status = ("would_update" if p.exists() else "would_create") if dry_run else ("updated" if p.exists() else "created")
    if not dry_run:
        p.write_text(_STARTER_CUSTOM_RULES, encoding="utf-8")
    return InitAction("custom-rules", str(p), status, "Scaffolded starter .remmap-rules.toml")


def run_init(
    target: str | Path = ".",
    *,
    pre_commit: bool = False,
    github_action: bool = False,
    claude_hook: bool = False,
    mcp: bool = False,
    cursor: bool = False,
    vscode: bool = False,
    codex: bool = False,
    policy: bool = False,
    custom_rules: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> InitReport:
    """Install selected (or all default, if none specified) RemMap integrations into target repo."""
    root = Path(target).resolve()
    explicit = pre_commit or github_action or claude_hook or mcp or cursor or vscode or codex or policy or custom_rules
    if not explicit:
        pre_commit = github_action = claude_hook = mcp = True
        cursor = (root / ".cursor").is_dir()
        vscode = (root / ".vscode").is_dir()
        codex = (root / ".codex").is_dir()

    report = InitReport(target=str(target), dry_run=dry_run)
    if pre_commit:
        report.actions.append(_init_precommit(root, dry_run=dry_run))
    if github_action:
        report.actions.append(_init_github_action(root, dry_run=dry_run, force=force))
    if claude_hook:
        report.actions.append(_init_claude_hook(root, dry_run=dry_run))
    if mcp:
        report.actions.append(_init_mcp_json(root, dry_run=dry_run))
    if cursor:
        report.actions.append(_init_cursor_mcp(root, dry_run=dry_run))
    if vscode:
        report.actions.append(_init_vscode_mcp(root, dry_run=dry_run))
    if codex:
        report.actions.append(_init_codex_mcp(root, dry_run=dry_run))
    if policy:
        report.actions.extend(_init_policy(root, dry_run=dry_run, force=force))
    if custom_rules:
        report.actions.append(_init_custom_rules(root, dry_run=dry_run, force=force))
    return report


def format_init_text(report: InitReport) -> str:
    header = "RemMap Init (DRY-RUN)" if report.dry_run else "RemMap Init"
    lines = [header, "=" * len(header), f"Target: {report.target}"]
    for act in report.actions:
        lines.append(f"  [{act.status.upper()}] {act.integration}: {act.path} — {act.detail}")
    command, args = mcp_launch_command()
    lines.append(f"MCP launch: {command} {' '.join(args)}")
    return "\n".join(lines) + "\n"
