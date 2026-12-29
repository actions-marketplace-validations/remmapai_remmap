"""Read-only, offline AI agent, MCP, and skill auto-discovery ('remmap scan --agents').

Discovers user-level AI agent/IDE/CLI configurations across macOS, Linux, and
Windows path conventions as well as repository-level agent/MCP/skill trees,
then runs the applicable RemMap security scanners in one pass with home-relative
('~') path normalization and strict credential redaction.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from remmap.fixer import _redact_preview_text
from remmap.models import Finding, ScanResult
from remmap.scanners.a2a import is_a2a_file, scan_a2a
from remmap.scanners.common import (
    FIXTURE_DIR_NAMES,
    SKIP_DIRS,
    deduplicate_findings,
    safe_read_text,
)
from remmap.scanners.gateway import is_gateway_file, scan_gateway
from remmap.scanners.guardrails import is_cloud_guardrails_file, is_guardrails_file, scan_guardrails
from remmap.scanners.hooks import is_hook_file, scan_hooks
from remmap.scanners.mcp import _parse_mcp_toml, is_mcp_file, scan_mcp
from remmap.scanners.mcp_auth import is_mcp_auth_file, scan_mcp_auth
from remmap.scanners.mcp_conformance import is_mcp_conformance_file, scan_mcp_conformance
from remmap.scanners.mcp_monitor import is_mcp_monitor_file, scan_mcp_monitor
from remmap.scanners.skill import is_skill_file, scan_skill
from remmap.scanners.xmcp import is_xmcp_file, scan_xmcp
from remmap.watch_logs import scrub_secrets


@dataclass(frozen=True)
class DiscoveredAgentConfig:
    """A single discovered AI agent, MCP, or skill configuration file."""

    agent: str
    path: str
    scope: str  # "user" | "repo"
    category: str  # "mcp" | "skill" | "instructions" | "settings" | "hooks" | "a2a"
    mcp_servers: int = 0
    unreadable: bool = False

    def to_dict(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "agent": self.agent,
            "path": self.path,
            "scope": self.scope,
            "category": self.category,
        }
        if self.mcp_servers > 0:
            entry["mcp_servers"] = self.mcp_servers
        if self.unreadable:
            entry["unreadable"] = True
        return entry


def format_display_path(
    path: Path,
    *,
    home: Path,
    repo: Path | None = None,
) -> str:
    """Return a repo-relative or home-relative ('~/...') POSIX path without leaking usernames."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path

    if repo is not None:
        try:
            repo_res = repo.resolve()
            if repo_res != home.resolve():
                rel = resolved.relative_to(repo_res)
                return rel.as_posix()
        except (ValueError, OSError):
            pass

    try:
        home_res = home.resolve()
        rel_home = resolved.relative_to(home_res)
        rel_posix = rel_home.as_posix()
        return "~" if rel_posix == "." else f"~/{rel_posix}"
    except (ValueError, OSError):
        pass

    # Fallback if path was not resolved under home (e.g. broken symlink inside home)
    try:
        rel_raw = path.relative_to(home)
        rel_posix = rel_raw.as_posix()
        return "~" if rel_posix == "." else f"~/{rel_posix}"
    except ValueError:
        return path.as_posix()


def _is_readable_file(path: Path) -> tuple[bool, bool]:
    """Return (exists_as_file, is_readable). Handles broken symlinks and permission errors."""
    try:
        if path.is_symlink() and not path.exists():
            return (False, False)
        if not path.is_file():
            return (False, False)
    except OSError:
        return (False, False)
    try:
        with path.open("rb") as fh:
            fh.read(1)
        return (True, True)
    except OSError:
        return (True, False)


def _count_mcp_servers(path: Path, text: str | None) -> int:
    if not text:
        return 0
    suffix = path.suffix.lower()
    if suffix == ".toml":
        parsed = _parse_mcp_toml(text) or {}
        servers = parsed.get("mcp_servers")
        return len(servers) if isinstance(servers, dict) else 0
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return 0
        if not isinstance(data, dict):
            return 0
        for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
            val = data.get(key)
            if isinstance(val, dict):
                return len(val)
        # OpenCode style: {"mcp": {...}}
        mcp_obj = data.get("mcp")
        if isinstance(mcp_obj, dict):
            return len(mcp_obj)
    return 0


def _user_file_candidates(home: Path) -> list[tuple[str, Path, str, bool]]:
    """Return (agent_name, path, category, require_mcp_marker) for user-level configs."""
    return [
        # Claude Desktop (macOS / Linux / Windows)
        ("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", "mcp", False),
        ("Claude Desktop", home / ".config" / "Claude" / "claude_desktop_config.json", "mcp", False),
        ("Claude Desktop", home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json", "mcp", False),
        # Claude Code
        ("Claude Code", home / ".claude.json", "mcp", False),
        ("Claude Code", home / ".claude" / "mcp.json", "mcp", False),
        ("Claude Code", home / ".claude" / "settings.json", "settings", False),
        ("Claude Code", home / ".claude" / "settings.local.json", "settings", False),
        ("Claude Code", home / ".claude" / "CLAUDE.md", "instructions", False),
        # Cursor
        ("Cursor", home / ".cursor" / "mcp.json", "mcp", False),
        ("Cursor", home / ".cursorrules", "instructions", False),
        ("Cursor", home / "Library" / "Application Support" / "Cursor" / "User" / "mcp.json", "mcp", False),
        ("Cursor", home / ".config" / "Cursor" / "User" / "mcp.json", "mcp", False),
        ("Cursor", home / "AppData" / "Roaming" / "Cursor" / "User" / "mcp.json", "mcp", False),
        # VS Code / GitHub Copilot
        ("VS Code", home / "Library" / "Application Support" / "Code" / "User" / "mcp.json", "mcp", False),
        ("VS Code", home / ".config" / "Code" / "User" / "mcp.json", "mcp", False),
        ("VS Code", home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json", "mcp", False),
        ("VS Code Insiders", home / "Library" / "Application Support" / "Code - Insiders" / "User" / "mcp.json", "mcp", False),
        ("VS Code Insiders", home / ".config" / "Code - Insiders" / "User" / "mcp.json", "mcp", False),
        ("VS Code Insiders", home / "AppData" / "Roaming" / "Code - Insiders" / "User" / "mcp.json", "mcp", False),
        ("GitHub Copilot", home / ".copilot" / "mcp-config.json", "mcp", False),
        ("GitHub Copilot", home / ".config" / "github-copilot" / "mcp.json", "mcp", False),
        # Windsurf (Codeium)
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json", "mcp", False),
        ("Windsurf", home / ".windsurf" / "mcp.json", "mcp", False),
        # Cline / Roo Code (VS Code globalStorage)
        ("Cline", home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", "mcp", False),
        ("Cline", home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", "mcp", False),
        ("Cline", home / "AppData" / "Roaming" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", "mcp", False),
        ("Roo Code", home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", "mcp", False),
        ("Roo Code", home / ".config" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", "mcp", False),
        ("Roo Code", home / "AppData" / "Roaming" / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json", "mcp", False),
        # Continue
        ("Continue", home / ".continue" / "config.json", "mcp", False),
        ("Continue", home / ".continue" / "config.yaml", "mcp", False),
        ("Continue", home / ".continue" / "config.yml", "mcp", False),
        # Zed (only when context_servers or mcp is configured)
        ("Zed", home / ".config" / "zed" / "settings.json", "mcp", True),
        ("Zed", home / "Library" / "Application Support" / "Zed" / "settings.json", "mcp", True),
        # Gemini CLI
        ("Gemini CLI", home / ".gemini" / "settings.json", "mcp", False),
        ("Gemini CLI", home / ".gemini" / "GEMINI.md", "instructions", False),
        # OpenAI Codex CLI
        ("Codex", home / ".codex" / "config.toml", "mcp", False),
        ("Codex", home / ".codex" / "AGENTS.md", "instructions", False),
        # OpenCode
        ("OpenCode", home / ".config" / "opencode" / "opencode.json", "mcp", False),
        ("OpenCode", home / ".config" / "opencode" / "config.json", "mcp", False),
        ("OpenCode", home / ".opencode" / "opencode.json", "mcp", False),
        # OpenClaw / Amazon Q / Goose / Kiro / Amp
        ("OpenClaw", home / ".openclaw" / "openclaw.json", "mcp", False),
        ("Amazon Q", home / ".aws" / "amazonq" / "mcp.json", "mcp", False),
        ("Goose", home / ".config" / "goose" / "config.yaml", "mcp", False),
        ("Kiro", home / ".kiro" / "settings" / "mcp.json", "mcp", False),
        ("Amp", home / ".config" / "amp" / "settings.json", "mcp", False),
    ]


def _user_dir_candidates(home: Path) -> list[tuple[str, Path, str, tuple[str, ...]]]:
    """Return (agent_name, directory, category, allowed_suffixes) for user-level trees."""
    return [
        ("Claude Code", home / ".claude" / "skills", "skill", (".md", ".mdc")),
        ("Claude Code", home / ".claude" / "commands", "skill", (".md",)),
        ("Claude Code", home / ".claude" / "agents", "skill", (".md",)),
        ("Claude Code", home / ".claude" / "hooks", "hooks", (".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".mjs", ".cjs")),
        ("Cursor", home / ".cursor" / "rules", "instructions", (".mdc", ".md")),
        ("Cursor", home / ".cursor" / "skills", "skill", (".md", ".mdc")),
        ("Windsurf", home / ".windsurf" / "rules", "instructions", (".md", ".mdc")),
        ("Windsurf", home / ".windsurf" / "skills", "skill", (".md", ".mdc")),
        ("Continue", home / ".continue" / "mcpServers", "mcp", (".json", ".yaml", ".yml")),
        ("Codex", home / ".codex" / "skills", "skill", (".md",)),
        ("Agent Skills", home / ".agents" / "skills", "skill", (".md",)),
        ("Agent Skills", home / ".config" / "agents" / "skills", "skill", (".md",)),
    ]


def _repo_file_candidates(root: Path) -> list[tuple[str, Path, str]]:
    """Return (agent_name, path, category) for known repository-level configs."""
    return [
        ("Project MCP", root / ".mcp.json", "mcp"),
        ("Project MCP", root / "mcp.json", "mcp"),
        ("Project MCP", root / "mcp_config.json", "mcp"),
        ("Claude Desktop", root / "claude_desktop_config.json", "mcp"),
        ("Cursor", root / ".cursor" / "mcp.json", "mcp"),
        ("Cursor", root / ".cursorrules", "instructions"),
        ("VS Code", root / ".vscode" / "mcp.json", "mcp"),
        ("Claude Code", root / ".claude" / "mcp.json", "mcp"),
        ("Claude Code", root / ".claude" / "settings.json", "settings"),
        ("Claude Code", root / ".claude" / "settings.local.json", "settings"),
        ("Claude Code", root / ".claude" / "CLAUDE.md", "instructions"),
        ("Claude Code", root / "CLAUDE.md", "instructions"),
        ("Codex", root / ".codex" / "config.toml", "mcp"),
        ("Gemini CLI", root / ".gemini" / "settings.json", "mcp"),
        ("Gemini CLI", root / ".gemini" / "GEMINI.md", "instructions"),
        ("Gemini CLI", root / "GEMINI.md", "instructions"),
        ("Windsurf", root / ".windsurf" / "mcp.json", "mcp"),
        ("Windsurf", root / ".windsurfrules", "instructions"),
        ("Cline", root / ".clinerules", "instructions"),
        ("Roo Code", root / ".roo" / "mcp.json", "mcp"),
        ("Roo Code", root / ".roorules", "instructions"),
        ("Continue", root / ".continue" / "config.json", "mcp"),
        ("Continue", root / ".continue" / "config.yaml", "mcp"),
        ("Continue", root / ".continue" / "config.yml", "mcp"),
        ("OpenCode", root / "opencode.json", "mcp"),
        ("OpenCode", root / ".opencode.json", "mcp"),
        ("GitHub Copilot", root / ".github" / "copilot-instructions.md", "instructions"),
        ("Agents", root / "AGENTS.md", "instructions"),
        ("Agent Skill", root / "SKILL.md", "skill"),
        ("A2A", root / ".well-known" / "agent.json", "a2a"),
        ("A2A", root / "agent-card.json", "a2a"),
        ("A2A", root / "a2a.json", "a2a"),
    ]


def _repo_dir_candidates(root: Path) -> list[tuple[str, Path, str, tuple[str, ...]]]:
    """Return (agent_name, directory, category, allowed_suffixes) for repo trees."""
    return [
        ("Cursor", root / ".cursor" / "rules", "instructions", (".mdc", ".md")),
        ("Cursor", root / ".cursor" / "skills", "skill", (".md", ".mdc")),
        ("Claude Code", root / ".claude" / "skills", "skill", (".md", ".mdc")),
        ("Claude Code", root / ".claude" / "commands", "skill", (".md",)),
        ("Claude Code", root / ".claude" / "agents", "skill", (".md",)),
        ("Claude Code", root / ".claude" / "hooks", "hooks", (".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".mjs", ".cjs")),
        ("Codex", root / ".codex" / "skills", "skill", (".md",)),
        ("Windsurf", root / ".windsurf" / "rules", "instructions", (".md", ".mdc")),
        ("Windsurf", root / ".windsurf" / "skills", "skill", (".md", ".mdc")),
        ("Cline", root / ".clinerules", "instructions", (".md", ".mdc")),
        ("Continue", root / ".continue" / "mcpServers", "mcp", (".json", ".yaml", ".yml")),
        ("GitHub Copilot", root / ".github" / "instructions", "instructions", (".md",)),
        ("GitHub Copilot", root / ".github" / "agents", "skill", (".md",)),
        ("Agent Skills", root / ".agents" / "skills", "skill", (".md",)),
        ("Agent Skills", root / "skills", "skill", (".md",)),
    ]


def _walk_matching_files(directory: Path, suffixes: tuple[str, ...], *, skip_fixtures: bool = True) -> list[Path]:
    """Walk a candidate directory safely, skipping VCS/dependency folders."""
    try:
        if not directory.is_dir():
            return []
    except OSError:
        return []
    found: list[Path] = []
    try:
        for dirpath, dirnames, filenames in os.walk(directory):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SKIP_DIRS and (not skip_fixtures or d.lower() not in FIXTURE_DIR_NAMES)
            )
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.suffix.lower() in suffixes:
                    found.append(p)
    except OSError:
        pass
    return found


def _walk_repo_nested_agent_files(root: Path) -> list[tuple[str, Path, str]]:
    """Find nested SKILL.md, AGENTS.md, CLAUDE.md, and .mcp.json files inside a repo."""
    if not root.is_dir():
        return []
    hits: list[tuple[str, Path, str]] = []
    name_map: dict[str, tuple[str, str]] = {
        "skill.md": ("Agent Skill", "skill"),
        "agents.md": ("Agents", "instructions"),
        "claude.md": ("Claude Code", "instructions"),
        "gemini.md": ("Gemini CLI", "instructions"),
        ".mcp.json": ("Project MCP", "mcp"),
        ".cursorrules": ("Cursor", "instructions"),
        ".windsurfrules": ("Windsurf", "instructions"),
    }
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                d for d in dirnames if d not in SKIP_DIRS and d.lower() not in FIXTURE_DIR_NAMES
            )
            for fn in sorted(filenames):
                entry = name_map.get(fn.lower())
                if entry is not None:
                    agent_name, cat = entry
                    hits.append((agent_name, Path(dirpath) / fn, cat))
    except OSError:
        pass
    return hits


def _has_zed_mcp_marker(text: str | None) -> bool:
    if not text:
        return False
    return '"context_servers"' in text or '"mcp"' in text or '"mcpServers"' in text


def discover_agent_configs(
    target: str | Path = ".",
    *,
    home_dir: str | Path | None = None,
    include_user: bool = True,
    include_repo: bool = True,
) -> tuple[list[DiscoveredAgentConfig], list[tuple[DiscoveredAgentConfig, Path]], list[str]]:
    """Discover AI agent, MCP, and skill configurations across repo and user home.

    Returns (inventory_items, readable_pairs, non_fatal_errors).
    """
    home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    root = Path(target)
    repo_root = root if root.exists() else None

    inventory: list[DiscoveredAgentConfig] = []
    readable_pairs: list[tuple[DiscoveredAgentConfig, Path]] = []
    errors: list[str] = []
    seen_resolved: set[Path] = set()

    def _consider(agent: str, path: Path, scope: str, category: str, *, require_zed_marker: bool = False) -> None:
        exists_as_file, is_readable = _is_readable_file(path)
        if not exists_as_file:
            return
        try:
            key = path.resolve()
        except OSError:
            key = path
        if key in seen_resolved:
            return

        display = format_display_path(path, home=home, repo=repo_root if scope == "repo" else None)

        if not is_readable:
            seen_resolved.add(key)
            item = DiscoveredAgentConfig(
                agent=agent,
                path=display,
                scope=scope,
                category=category,
                unreadable=True,
            )
            inventory.append(item)
            errors.append(f"Unreadable agent config skipped: {display}")
            return

        text = safe_read_text(path)
        if require_zed_marker and not _has_zed_mcp_marker(text):
            return

        seen_resolved.add(key)
        srv_count = _count_mcp_servers(path, text) if category in ("mcp", "settings") else 0
        item = DiscoveredAgentConfig(
            agent=agent,
            path=display,
            scope=scope,
            category=category,
            mcp_servers=srv_count,
        )
        inventory.append(item)
        readable_pairs.append((item, path))

    # 1. Repository-level configs first so files inside the repo get "repo" scope.
    if include_repo and repo_root is not None:
        if repo_root.is_file():
            _consider("Project Config", repo_root, "repo", "mcp")
        elif repo_root.is_dir():
            for agent, p, cat in _repo_file_candidates(repo_root):
                _consider(agent, p, "repo", cat)
            for agent, d, cat, suffixes in _repo_dir_candidates(repo_root):
                for p in _walk_matching_files(d, suffixes, skip_fixtures=True):
                    _consider(agent, p, "repo", cat)
            for agent, p, cat in _walk_repo_nested_agent_files(repo_root):
                _consider(agent, p, "repo", cat)

    # 2. User-level configs across macOS, Linux, and Windows conventions.
    if include_user:
        for agent, p, cat, req_zed in _user_file_candidates(home):
            _consider(agent, p, "user", cat, require_zed_marker=req_zed)
        for agent, d, cat, suffixes in _user_dir_candidates(home):
            for p in _walk_matching_files(d, suffixes, skip_fixtures=False):
                _consider(agent, p, "user", cat)

    return inventory, readable_pairs, errors


def _redact_text(text: str) -> str:
    if not text:
        return text
    return _redact_preview_text(scrub_secrets(text))


def _sanitize_finding(finding: Finding, display_path: str) -> Finding:
    """Normalize target path to home/repo-relative and redact any secret values."""
    return replace(
        finding,
        target=display_path,
        message=_redact_text(finding.message),
        evidence=_redact_text(finding.evidence),
    )


def scan_agents(
    target: str | Path = ".",
    *,
    home_dir: str | Path | None = None,
    include_user: bool = True,
    include_repo: bool = True,
    list_only: bool = False,
    allowed_scanners: set[str] | None = None,
) -> ScanResult:
    """Auto-discover AI agent, MCP, and skill configurations and audit them in one pass."""
    home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    root = Path(target)
    display_target = format_display_path(root, home=home) if root.exists() else str(target)

    subcmd = "scan-agents-list" if list_only else "scan"
    combined = ScanResult(subcommand=subcmd, target=display_target)

    inventory, readable_pairs, disc_errors = discover_agent_configs(
        target,
        home_dir=home,
        include_user=include_user,
        include_repo=include_repo,
    )
    combined.inventory = [item.to_dict() for item in inventory]
    combined.errors.extend(disc_errors)

    if list_only:
        return combined

    def _allowed(scanner_name: str) -> bool:
        return allowed_scanners is None or scanner_name in allowed_scanners

    scanners_used: list[str] = []

    def _record_scanner(name: str) -> None:
        if name not in scanners_used:
            scanners_used.append(name)

    for item, path in readable_pairs:
        text = safe_read_text(path)
        if text is None:
            continue

        combined.files_scanned += 1
        cat = item.category
        file_scanners: list[tuple[str, Any]] = []

        if cat in ("mcp", "settings"):
            if _allowed("mcp") and (is_mcp_file(path, text) or path.suffix.lower() in (".json", ".toml", ".yaml", ".yml")):
                file_scanners.append(("mcp", scan_mcp))
            if _allowed("mcp_auth") and is_mcp_auth_file(path, text):
                file_scanners.append(("mcp_auth", scan_mcp_auth))
            if _allowed("mcp_conformance") and is_mcp_conformance_file(path, text):
                file_scanners.append(("mcp_conformance", scan_mcp_conformance))
            if _allowed("mcp_monitor") and is_mcp_monitor_file(path, text):
                file_scanners.append(("mcp_monitor", scan_mcp_monitor))
            if _allowed("xmcp") and is_xmcp_file(path, text):
                file_scanners.append(("xmcp", scan_xmcp))
            if _allowed("gateway") and is_gateway_file(path, text):
                file_scanners.append(("gateway", scan_gateway))
            if _allowed("guardrails") and (is_guardrails_file(path, text) or is_cloud_guardrails_file(path, text)):
                file_scanners.append(("guardrails", scan_guardrails))
        elif cat in ("skill", "instructions"):
            if _allowed("skill") and (is_skill_file(path) or path.suffix.lower() in (".md", ".mdc", ".cursorrules", ".windsurfrules", ".clinerules", ".roorules") or path.name.lower() in (".cursorrules", ".windsurfrules", ".clinerules", ".roorules")):
                file_scanners.append(("skill", scan_skill))
        elif cat == "hooks":
            if _allowed("hooks") and (is_hook_file(path) or path.suffix.lower() in (".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".mjs", ".cjs")):
                file_scanners.append(("hooks", scan_hooks))
        elif cat == "a2a":
            if _allowed("a2a") and is_a2a_file(path, text):
                file_scanners.append(("a2a", scan_a2a))

        for s_name, s_fn in file_scanners:
            _record_scanner(s_name)
            try:
                sub = s_fn(path)
            except OSError as exc:
                combined.errors.append(f"Scanner '{s_name}' failed on {item.path}: {exc}")
                continue
            for finding in sub.findings:
                combined.findings.append(_sanitize_finding(finding, item.path))
            for err in sub.errors:
                combined.errors.append(_redact_text(err))

    # MCP029: HTTP MCP servers bound to all interfaces (repository sources, including built dist files).
    if include_repo and root.exists() and _allowed("mcp"):
        from remmap.scanners.mcp_bind import scan_mcp_bind

        bind_findings, _ = scan_mcp_bind(root)
        if bind_findings:
            _record_scanner("mcp")
            base = root if root.is_dir() else root.parent
            for finding in bind_findings:
                combined.findings.append(finding)
    combined.scanners_run = scanners_used
    combined.findings = deduplicate_findings(combined.findings)
    return combined
