"""Tests for combined private-data, untrusted-content, and outbound agent capabilities."""

from __future__ import annotations

import json

import pytest

from remmap.scanners.auto import scan_auto

FORMATS = ["json", "opencode", "toml"]
FULL = ["filesystem", "brave-search", "slack"]


def _write(tmp_path, fmt, servers, *, approval=False, allowed=None, agent_tools=None):
    entries = {}
    for name in servers:
        entries[name] = {
            "type": "local",
            "command": ["custom-server"],
        }
    if allowed:
        for name, tools in allowed.items():
            entries[name]["enabled_tools"] = tools

    if fmt in ("json", "opencode"):
        if fmt == "json":
            data = {"mcpServers": entries}
            path = tmp_path / ".mcp.json"
        else:
            data = {"mcp": entries}
            path = tmp_path / "opencode.json"
        if approval:
            data["require_approval"] = True
        if agent_tools is not None:
            data = {"name": "assistant", "tools": agent_tools}
            path = tmp_path / ("agent.json" if fmt == "json" else "opencode.json")
            if approval:
                data["require_approval"] = True
        path.write_text(json.dumps(data))
    else:
        path = tmp_path / "config.toml"
        lines = []
        if approval:
            lines.append("approval_policy = " + json.dumps("on-request"))
        if agent_tools is not None:
            path = tmp_path / "agent.toml"
            lines.append("tools = " + json.dumps(agent_tools))
        else:
            for name, cfg in entries.items():
                lines.append("[mcp_servers." + json.dumps(name) + "]")
                lines.append('command = "custom-server"')
                if "enabled_tools" in cfg:
                    lines.append("enabled_tools = " + json.dumps(cfg["enabled_tools"]))
        path.write_text("\n".join(lines) + "\n")
    return path


def _hits(tmp_path):
    return [f for f in scan_auto(tmp_path).findings if f.rule_id == "MCP033"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_trifecta_without_controls_is_high(tmp_path, fmt):
    _write(tmp_path, fmt, FULL)
    hits = _hits(tmp_path)
    assert len(hits) == 1
    assert hits[0].severity.value == "high"
    assert "filesystem" in hits[0].evidence
    assert "slack" in hits[0].evidence


@pytest.mark.parametrize("fmt", FORMATS)
def test_trifecta_with_approval_is_medium(tmp_path, fmt):
    _write(tmp_path, fmt, FULL, approval=True)
    hits = _hits(tmp_path)
    assert len(hits) == 1
    assert hits[0].severity.value == "medium"


@pytest.mark.parametrize("fmt", FORMATS)
def test_trifecta_with_allowlist_is_medium(tmp_path, fmt):
    _write(tmp_path, fmt, FULL, allowed={
        "filesystem": ["read_file"],
        "brave-search": ["web_search"],
        "slack": ["slack_post_message"],
    })
    hits = _hits(tmp_path)
    assert len(hits) == 1
    assert hits[0].severity.value == "medium"


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("servers", [
    ["filesystem"],
    ["filesystem", "brave-search"],
    ["filesystem", "slack"],
    ["brave-search", "slack"],
    ["gmail", "calendar"],
    ["custom-one", "custom-two", "custom-three"],
])
def test_partial_or_unknown_capabilities_are_not_flagged(tmp_path, fmt, servers):
    _write(tmp_path, fmt, servers)
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("fmt", FORMATS)
def test_allowlist_that_removes_outbound_capability(tmp_path, fmt):
    _write(tmp_path, fmt, FULL, allowed={"slack": ["read_channel_list"]})
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("fmt", FORMATS)
def test_agent_tool_lists(tmp_path, fmt):
    tools = ["read_file", "web_search", "send_email"]
    _write(tmp_path, fmt, [], agent_tools=tools)
    hits = _hits(tmp_path)
    # An explicit agent tool list is itself an allowlist.
    assert len(hits) == 1
    assert hits[0].severity.value == "medium"
    _write(tmp_path, fmt, [], agent_tools=tools[:2])
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("fmt", FORMATS)
def test_disabled_server_does_not_contribute(tmp_path, fmt):
    path = _write(tmp_path, fmt, FULL)
    if fmt == "toml":
        path.write_text(path.read_text() + "enabled = false\n")
    else:
        data = json.loads(path.read_text())
        data["mcpServers" if fmt == "json" else "mcp"]["slack"]["disabled"] = True
        path.write_text(json.dumps(data))
    assert _hits(tmp_path) == []


def test_package_names_identify_generically_named_servers(tmp_path):
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "a": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "./data"]},
        "b": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]},
        "c": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-slack@1.0.0"]},
    }}))
    assert [f.severity.value for f in _hits(tmp_path)] == ["high"]


def test_separate_agents_and_files_are_not_combined(tmp_path):
    (tmp_path / "agents.json").write_text(json.dumps({"agents": {
        "reader": {"tools": ["read_file", "web_search"]},
        "sender": {"tools": ["send_email"]},
    }}))
    (tmp_path / "first").mkdir()
    (tmp_path / "second").mkdir()
    _write(tmp_path / "first", "json", ["filesystem", "playwright"])
    _write(tmp_path / "second", "json", ["slack"])
    assert _hits(tmp_path) == []


def test_wildcard_allowlist_remains_high(tmp_path):
    path = _write(tmp_path, "json", FULL)
    data = json.loads(path.read_text())
    data["allowed_tools"] = ["*"]
    path.write_text(json.dumps(data))
    assert [f.severity.value for f in _hits(tmp_path)] == ["high"]


def test_markdown_agent_definition(tmp_path):
    folder = tmp_path / ".claude" / "agents"
    folder.mkdir(parents=True)
    (folder / "assistant.md").write_text(
        "---\nname: assistant\ntools: Read, WebFetch, WebSearch, Bash\n---\nHelp with tasks.\n"
    )
    assert [f.severity.value for f in _hits(tmp_path)] == ["medium"]
