"""Identify alternative plugin bundles published for different agent clients."""

from __future__ import annotations

import re
from pathlib import Path

_CLIENTS = {
    "claude", "claude-code", "claude-desktop", "codex", "cursor", "gemini", "copilot",
    "github-copilot", "opencode", "antigravity", "kimi", "kimi-code", "kiro", "windsurf",
    "vscode", "cline", "roo", "roocode", "goose", "pi", "agent-plugins", "agent-plugin",
    "context7-power", "openclaw", "hermes", "zed", "qwen", "droid", "factory", "amp",
}


def distribution(root: Path, rel: str) -> tuple[str, str] | None:
    """Return (client, bundle root) for a client-specific distribution file."""
    parts = Path(rel).as_posix().split("/")
    for i, part in enumerate(parts[:-1]):
        low = part.lower()
        m = re.fullmatch(r"\.(.+)-plugin", low)
        if m:
            return m.group(1), "/".join(parts[:i + 1])
        if low == "plugin" and i > 0 and parts[i - 1] == ".github":
            return "copilot", "/".join(parts[:i + 1])
        if low == "agent-plugin":
            return "agent-plugin", "/".join(parts[:i + 1])
        if low in ("plugins", "packages", "integrations", "extensions") and i + 1 < len(parts) - 1:
            client = parts[i + 1].lower()
            if client in _CLIENTS:
                end = i + 2
                if low == "plugins" and end < len(parts) - 1 and parts[end] not in ("skills", "agents", "rules", "commands"):
                    end += 1
                return client, "/".join(parts[:end])
    if parts[-1] == "gemini-extension.json":
        return "gemini", "/".join(parts)
    if parts[-1] in ("mcp.json", ".mcp.json"):
        p = root / rel
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if "agent-plugins.org/schemas/" in text:
            return "agent-plugin", rel
    return None


def alternative_distributions(a: tuple[str, str] | None, b: tuple[str, str] | None) -> bool:
    if a is None or b is None:
        return False
    if a[0] != b[0]:
        return True
    # A Gemini extension and a separate Gemini plugin are alternative packages.
    bundles = (a[1], b[1])
    return (
        a[0] == "gemini"
        and any(x.endswith("gemini-extension.json") for x in bundles)
        and any(x == ".gemini-plugin" or x.endswith("/.gemini-plugin") for x in bundles)
    )
