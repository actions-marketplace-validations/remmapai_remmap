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
    diff: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "integration": self.integration,
            "path": self.path,
            "status": self.status,
            "detail": self.detail,
        }
        if self.diff:
            data["diff"] = self.diff
        return data


@dataclass
class InitReport:
    target: str
    dry_run: bool
    actions: list[InitAction] = field(default_factory=list)

    detection: Any = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "target": self.target,
            "dry_run": self.dry_run,
            "actions": [a.to_dict() for a in self.actions],
        }
        if self.detection is not None:
            data["detected"] = self.detection.to_dict()
        return data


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
    content = _GHA_WORKFLOW_PINNED.format(checkout=CHECKOUT_ACTION_REF, action=REMMAP_ACTION_REF, version=__version__)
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


def _init_pre_tool_hook(root: Path, *, dry_run: bool) -> InitAction:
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
            return InitAction("pre-tool-hook", str(p), "unchanged", "Existing .claude/settings.json is not valid JSON; skipped")

    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return InitAction("pre-tool-hook", str(p), "unchanged", "Existing hooks field is not an object; skipped")
    pre_hooks = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre_hooks, list):
        return InitAction("pre-tool-hook", str(p), "unchanged", "Existing hooks.PreToolUse is not a list; skipped")

    if "remmap hook pre-tool-use" in json.dumps(pre_hooks):
        return InitAction("pre-tool-hook", str(p), "unchanged", "RemMap PreToolUse hook already present in .claude/settings.json")

    pre_hooks.append(
        {
            "hooks": [
                {
                    "type": "command",
                    "command": "remmap hook pre-tool-use",
                }
            ]
        }
    )
    status = ("would_update" if existed else "would_create") if dry_run else ("updated" if existed else "created")
    if not dry_run:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_dump_json_like(data, original), encoding="utf-8")
    return InitAction("pre-tool-hook", str(p), status, "Added RemMap PreToolUse hook (observe mode) to .claude/settings.json")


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

# Runtime policy for remmap.embed, remmap mcp-guard, and remmap hook pre-tool-use
[runtime]
mode = "observe"            # observe | enforce
# allow_tools = ["read_file", "git:*"]
# deny_tools = ["shell:*rm -rf*"]
# allow_mcp_servers = ["filesystem", "github"]
# deny_mcp_servers = []
pin_mcp_packages = false
fail_on = "high"
on_error = "warn"           # warn (fail-open) | deny (fail-closed)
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



_STARTER_CUSTOM_RULES = r"""# RemMap custom organization rules (.remmap-rules.toml)
# Purely declarative regex + glob checks evaluated alongside built-in rules.

[[rules]]
id = "ORG-001"
title = "Disallow internal staging endpoints in agent configs"
severity = "high"
pattern = 'https?://[a-z0-9.-]+\.staging\.internal'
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
    pre_tool_hook: bool = False,
    mcp: bool = False,
    cursor: bool = False,
    vscode: bool = False,
    codex: bool = False,
    policy: bool = False,
    custom_rules: bool = False,
    dry_run: bool = False,
    force: bool = False,
    platform: str = "auto",
    setup_config: bool = False,
    pre_commit_opt: bool | None = None,
) -> InitReport:
    """Install selected (or all default, if none specified) RemMap integrations into target repo."""
    root = Path(target).resolve()
    explicit = pre_commit or github_action or claude_hook or pre_tool_hook or mcp or cursor or vscode or codex or policy or custom_rules
    if not explicit:
        # v0.17.0 default: detect the repository type and write minimal, pinned CI
        # and pre-commit configuration. The agent-harness integrations stay
        # available through their explicit flags (--mcp, --claude-hook, ...).
        return run_setup(
            target,
            platform=platform,
            pre_commit=pre_commit_opt,
            config=setup_config,
            dry_run=dry_run,
            force=force,
        )

    report = InitReport(target=str(target), dry_run=dry_run)
    if pre_commit:
        report.actions.append(_init_precommit(root, dry_run=dry_run))
    if github_action:
        report.actions.append(_init_github_action(root, dry_run=dry_run, force=force))
    if claude_hook:
        report.actions.append(_init_claude_hook(root, dry_run=dry_run))
    if pre_tool_hook:
        report.actions.append(_init_pre_tool_hook(root, dry_run=dry_run))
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
    det = report.detection
    if det is not None:
        lines.append("Detected: platform=" + "+".join(det.platforms))
        lines.append(f"  pre-commit config: {'yes' if det.pre_commit else 'no'}")
        lines.append("  MCP configs: " + (", ".join(det.mcp_configs) or "none"))
        lines.append("  agent skill/instruction files: " + (", ".join(det.skill_files) or "none"))
        lines.append("  Dockerfiles: " + (", ".join(det.dockerfiles) or "none"))
    for act in report.actions:
        lines.append(f"  [{act.status.upper()}] {act.integration}: {act.path} — {act.detail}")
    if det is None:
        command, args = mcp_launch_command()
        lines.append(f"MCP launch: {command} {' '.join(args)}")
    if report.dry_run and det is not None:
        diffs = [a.diff for a in report.actions if a.diff]
        if diffs:
            lines.append("")
            lines.extend(d.rstrip(chr(10)) for d in diffs)
        else:
            lines.append("No changes.")
    return chr(10).join(lines) + chr(10)

# ---------------------------------------------------------------------------
# v0.17.0: detection-based project setup.
# ---------------------------------------------------------------------------

import difflib
import subprocess

# Full commit SHA of the remmap release that `remmap init` pins in generated
# GitHub Actions workflows. A tag is a mutable ref, so the generated workflow
# pins the commit the release tag points to and names the release in a comment.
# Updated in the release commit that follows the feature commit.
REMMAP_ACTION_REF = "16b7a9954e3345786d2044198af56a064a397464"  # v0.24.0
CHECKOUT_ACTION_REF = "11bd71901bbe5b1630ceea73d27597364c9af683"  # actions/checkout v4.2.2

_GHA_WORKFLOW_PINNED = """name: RemMap AI Security Scan

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  remmap:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@{checkout} # v4.2.2
        with:
          persist-credentials: false
      - name: Run RemMap Security Scan
        uses: remmapai/remmap@{action} # v{version}
        with:
          target: "."
          subcommand: "scan"
          format: "sarif"
          fail-on: "high"
          upload-sarif: "true"
          pr-summary: "true"
"""

_GITLAB_INCLUDE = """include:
  - component: gitlab.com/remmapai/remmap/remmap@{version}
"""

_MCP_CONFIG_NAMES = (
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "mcp_settings.json",
    "cline_mcp_settings.json",
)
_MCP_CONFIG_PATHS = (
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
    ".gemini/settings.json",
)
_SKILL_FILE_NAMES = (
    "SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
)
_DEP_MANIFEST_NAMES = (
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "Cargo.toml",
    "go.mod",
    "Pipfile",
)
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "vendor", "__pycache__", ".tox"}


@dataclass
class RepoDetection:
    platforms: list[str] = field(default_factory=list)
    pre_commit: bool = False
    mcp_configs: list[str] = field(default_factory=list)
    skill_files: list[str] = field(default_factory=list)
    dockerfiles: list[str] = field(default_factory=list)
    dep_manifests: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platforms": list(self.platforms),
            "pre_commit": self.pre_commit,
            "mcp_configs": list(self.mcp_configs),
            "skill_files": list(self.skill_files),
            "dockerfiles": list(self.dockerfiles),
            "dep_manifests": list(self.dep_manifests),
            "modules": list(self.modules),
        }


def _git_remote_urls(root: Path) -> list[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "remote", "-v"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.split()[1] for line in out.stdout.splitlines() if len(line.split()) >= 2]


def _walk_names(root: Path, max_depth: int = 3) -> list[tuple[str, str]]:
    """Return (relative path, file name) pairs up to max_depth directories deep."""
    found: list[tuple[str, str]] = []
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in __import__("os").walk(root):
        depth = len(Path(dirpath).parts) - base_depth
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        if depth >= max_depth:
            dirnames[:] = []
        for name in sorted(filenames):
            rel = str((Path(dirpath) / name).relative_to(root)).replace("\\", "/")
            found.append((rel, name))
        if len(found) > 20000:
            break
    return found


def detect_repo(root: Path, platform: str = "auto") -> RepoDetection:
    det = RepoDetection()
    github = (root / ".github").is_dir()
    gitlab = (root / ".gitlab-ci.yml").is_file() or (root / ".gitlab-ci.yaml").is_file()
    if platform in ("github", "gitlab"):
        det.platforms = [platform]
    else:
        if github:
            det.platforms.append("github")
        if gitlab:
            det.platforms.append("gitlab")
        if not det.platforms:
            urls = " ".join(_git_remote_urls(root)).lower()
            if "gitlab" in urls and "github.com" not in urls:
                det.platforms.append("gitlab")
            else:
                det.platforms.append("github")

    det.pre_commit = (root / ".pre-commit-config.yaml").is_file() or (root / ".pre-commit-config.yml").is_file()

    files = _walk_names(root)
    for rel, name in files:
        if name in _MCP_CONFIG_NAMES or rel in _MCP_CONFIG_PATHS:
            det.mcp_configs.append(rel)
        if name in _SKILL_FILE_NAMES or rel.startswith(".cursor/rules/"):
            det.skill_files.append(rel)
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile") or name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            det.dockerfiles.append(rel)
        if name in _DEP_MANIFEST_NAMES:
            det.dep_manifests.append(rel)

    modules: list[str] = []
    if det.mcp_configs or det.skill_files:
        modules.append("ai-security")
    if det.dockerfiles or github or gitlab or (root / ".gitlab-ci.yml").is_file():
        modules.append("infra")
    if det.dep_manifests:
        modules.append("deps")
    det.modules = modules
    return det


def _read(path: Path) -> str | None:
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _plan_precommit(root: Path) -> tuple[str, Path, str | None, str | None, str]:
    existing = None
    for name in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
        if (root / name).is_file():
            existing = root / name
            break
    p = existing or (root / ".pre-commit-config.yaml")
    block = _PRECOMMIT_BLOCK.format(version=__version__)
    old = _read(p)
    if old is None:
        return "pre-commit", p, None, "repos:\n" + block, "Create pre-commit config with the remmap-scan hook"
    if "remmapai/remmap" in old or "id: remmap-scan" in old or "id: remmap-staged" in old:
        return "pre-commit", p, old, old, "RemMap hook already configured"
    prefix = old if old.endswith("\n") or not old else old + "\n"
    if re.search(r"^repos:\s*$", old, re.MULTILINE) or re.search(r"^repos:", old, re.MULTILINE):
        new = prefix.rstrip("\n") + "\n" + block
    else:
        new = prefix.rstrip("\n") + "\nrepos:\n" + block if old.strip() else "repos:\n" + block
    return "pre-commit", p, old, new, "Append remmap-scan hook"


def _plan_github(root: Path, force: bool) -> tuple[str, Path, str | None, str | None, str]:
    p = root / ".github" / "workflows" / "remmap.yml"
    content = _GHA_WORKFLOW_PINNED.format(checkout=CHECKOUT_ACTION_REF, action=REMMAP_ACTION_REF, version=__version__)
    old = _read(p)
    if old is not None and not force:
        return "github-action", p, old, old, "Workflow already exists (pass --force to overwrite)"
    return "github-action", p, old, content, "GitHub Actions workflow pinned to commit SHAs, with SARIF upload to code scanning"


def _gitlab_file(root: Path) -> Path:
    if (root / ".gitlab-ci.yaml").is_file() and not (root / ".gitlab-ci.yml").is_file():
        return root / ".gitlab-ci.yaml"
    return root / ".gitlab-ci.yml"


def _plan_gitlab(root: Path) -> tuple[str, Path, str | None, str | None, str]:
    p = _gitlab_file(root)
    old = _read(p)
    block = _GITLAB_INCLUDE.format(version=__version__)
    if old is None:
        return "gitlab-ci", p, None, block, "Create .gitlab-ci.yml including the RemMap CI/CD component"
    if "remmapai/remmap/remmap" in old:
        return "gitlab-ci", p, old, old, "RemMap component already included"
    lines = old.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if re.match(r"^include:\s*(#.*)?$", line.rstrip("\n")):
            # Block-style include list: insert the component as the first item.
            j = i + 1
            item_indent = "  "
            while j < len(lines) and (not lines[j].strip() or lines[j].lstrip().startswith("#")):
                j += 1
            if j < len(lines) and lines[j].lstrip().startswith("- "):
                item_indent = lines[j][: len(lines[j]) - len(lines[j].lstrip())]
            entry = f"{item_indent}- component: gitlab.com/remmapai/remmap/remmap@{__version__}\n"
            lines.insert(i + 1, entry)
            return "gitlab-ci", p, old, "".join(lines), "Add the RemMap component to the existing include list"
        if re.match(r"^include:\s*\S", line):
            return (
                "gitlab-ci",
                p,
                old,
                old,
                "Existing include is inline; add '- component: gitlab.com/remmapai/remmap/remmap@"
                + __version__
                + "' manually",
            )
    new = block + ("\n" + old if old.strip() else "")
    return "gitlab-ci", p, old, new, "Add an include of the RemMap CI/CD component"


def _plan_config(root: Path, det: RepoDetection, force: bool) -> tuple[str, Path, str | None, str | None, str]:
    p = root / ".remmap.toml"
    old = _read(p)
    modules = det.modules
    lines = [
        "# RemMap scan policy (.remmap.toml), written by 'remmap init --config'.",
        "# Auto-discovered by 'remmap scan'. Remove the modules line to run every module.",
        "[scan]",
        'fail_on = "high"',
    ]
    if modules:
        lines.append("modules = [" + ", ".join(f'"{m}"' for m in modules) + "]")
    lines += [
        "exclude = [",
        '  "node_modules/",',
        '  ".venv/",',
        '  "dist/",',
        '  "build/",',
        '  "vendor/",',
        "]",
        "",
    ]
    content = "\n".join(lines)
    if old is not None and not force:
        return "config", p, old, old, ".remmap.toml already exists (pass --force to overwrite)"
    detail = "Starter policy enabling modules: " + (", ".join(modules) if modules else "all (nothing specific detected)")
    return "config", p, old, content, detail


def _unified(path: Path, root: Path, old: str | None, new: str | None) -> str:
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    a = (old or "").splitlines(keepends=True)
    b = (new or "").splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile=f"a/{rel}" if old is not None else "/dev/null", tofile=f"b/{rel}"))


def run_setup(
    target: str | Path = ".",
    *,
    platform: str = "auto",
    pre_commit: bool | None = None,
    config: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> InitReport:
    """Detect the repository type and write minimal, pinned RemMap configuration."""
    root = Path(target).resolve()
    det = detect_repo(root, platform)
    report = InitReport(target=str(target), dry_run=dry_run)
    report.detection = det  # type: ignore[attr-defined]

    plans: list[tuple[str, Path, str | None, str | None, str]] = []
    for plat in det.platforms:
        if plat == "github":
            plans.append(_plan_github(root, force))
        elif plat == "gitlab":
            plans.append(_plan_gitlab(root))
    if pre_commit is None or pre_commit:
        plans.append(_plan_precommit(root))
    if config:
        plans.append(_plan_config(root, det, force))

    for integration, path, old, new, detail in plans:
        if old == new:
            status = "unchanged"
            if old is None:
                status = "skipped"
        else:
            if dry_run:
                status = "would_update" if old is not None else "would_create"
            else:
                status = "updated" if old is not None else "created"
            if not dry_run and new is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(new, encoding="utf-8")
        action = InitAction(integration, str(path), status, detail)
        if old != new:
            action.diff = _unified(path, root, old, new)  # type: ignore[attr-defined]
        report.actions.append(action)
    return report
