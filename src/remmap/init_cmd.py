"""Project integration bootstrapper ('remmap init').

Generates or non-destructively merges opt-in integrations for:
- Git pre-commit (.pre-commit-config.yaml)
- GitHub Actions CI (.github/workflows/remmap.yml) with SARIF + PR summary
- Claude Code hooks (.claude/settings.json)
- MCP server registration (.mcp.json)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap import __version__

_PRECOMMIT_BLOCK = """  - repo: https://github.com/remmapai/remmap
    rev: v{version}
    hooks:
      - id: remmap-scan
"""

_GHA_WORKFLOW = """name: RemMap AI Security & Optimization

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
      - name: Run RemMap Security & Optimization Scan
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
    if existed:
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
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
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return InitAction("claude-hook", str(p), status, "Added RemMap Stop hook to .claude/settings.json")


def _init_mcp_json(root: Path, *, dry_run: bool) -> InitAction:
    p = root / ".mcp.json"
    data: dict[str, Any] = {}
    existed = p.exists()
    if existed:
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            return InitAction("mcp", str(p), "unchanged", "Existing .mcp.json is not valid JSON; skipped")

    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        return InitAction("mcp", str(p), "unchanged", "Existing mcpServers is not an object; skipped")
    if "remmap" in servers:
        return InitAction("mcp", str(p), "unchanged", "remmap MCP server already registered in .mcp.json")

    servers["remmap"] = {
        "command": "uvx",
        "args": ["remmap", "mcp"],
    }
    status = ("would_update" if existed else "would_create") if dry_run else ("updated" if existed else "created")
    if not dry_run:
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return InitAction("mcp", str(p), status, "Registered remmap MCP server in .mcp.json")


def run_init(
    target: str | Path = ".",
    *,
    pre_commit: bool = False,
    github_action: bool = False,
    claude_hook: bool = False,
    mcp: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> InitReport:
    """Install selected (or all, if none specified) RemMap integrations into target repo."""
    root = Path(target).resolve()
    if not (pre_commit or github_action or claude_hook or mcp):
        pre_commit = github_action = claude_hook = mcp = True

    report = InitReport(target=str(target), dry_run=dry_run)
    if pre_commit:
        report.actions.append(_init_precommit(root, dry_run=dry_run))
    if github_action:
        report.actions.append(_init_github_action(root, dry_run=dry_run, force=force))
    if claude_hook:
        report.actions.append(_init_claude_hook(root, dry_run=dry_run))
    if mcp:
        report.actions.append(_init_mcp_json(root, dry_run=dry_run))
    return report


def format_init_text(report: InitReport) -> str:
    header = "RemMap Init (DRY-RUN)" if report.dry_run else "RemMap Init"
    lines = [header, "=" * len(header), f"Target: {report.target}"]
    for act in report.actions:
        lines.append(f"  [{act.status.upper()}] {act.integration}: {act.path} — {act.detail}")
    return "\n".join(lines) + "\n"
