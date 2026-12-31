"""MCP command-argument credentials and remote browser control."""

from __future__ import annotations

import json

import pytest

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto

# Deliberately synthetic value used only by tests.
TEST_VALUE = "test-only-" + "not-a-credential-" + "0000"
REMOTE = "wss://browser.example.com/devtools/browser"
FORMATS = ["json", "opencode", "toml"]


def _write(tmp_path, fmt, args):
    launch = ["-y", "chrome-devtools-mcp@1.0.0", *args]
    if fmt == "json":
        path = tmp_path / ".mcp.json"
        path.write_text(json.dumps({"mcpServers": {"browser": {"command": "npx", "args": launch}}}, indent=2))
    elif fmt == "opencode":
        path = tmp_path / "opencode.json"
        path.write_text(
            json.dumps({"mcp": {"browser": {"type": "local", "command": ["npx", *launch]}}}, indent=2)
        )
    else:
        path = tmp_path / "config.toml"
        items = ",\n".join("    " + json.dumps(a) for a in launch)
        path.write_text('[mcp_servers.browser]\ncommand = "npx"\nargs = [\n' + items + "\n]\n")
    return path


def _credentials(value):
    return [
        ["--wsHeaders=" + json.dumps({"Authorization": "Bearer " + value})],
        ["--headers", json.dumps({"Authorization": "Bearer " + value})],
        ["--header", "Authorization: Bearer " + value],
        ["--token=" + value],
        ["--api-key=" + value],
        ["--api-key", value],
        ["--wsEndpoint=" + REMOTE + "?access_token=" + value],
    ]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("case", range(7))
def test_literal_credentials_in_mcp_args(tmp_path, fmt, case):
    _write(tmp_path, fmt, _credentials(TEST_VALUE)[case])
    findings = scan_auto(tmp_path).findings
    hits = [f for f in findings if f.rule_id == "MCP001"]
    assert len(hits) == 1
    assert hits[0].severity.value == "high"
    assert "***" in hits[0].evidence
    for f in findings:
        assert TEST_VALUE not in f.evidence
        assert TEST_VALUE not in f.message


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "value",
    [
        "<CLOUDFLARE_API_TOKEN>",
        "$" + "{CLOUDFLARE_API_TOKEN}",
        "$" + "CLOUDFLARE_API_TOKEN",
        "{env:CLOUDFLARE_API_TOKEN}",
        "YOUR_TOKEN",
        "xxx",
        "env:CLOUDFLARE_API_TOKEN",
        "%CLOUDFLARE_API_TOKEN%",
    ],
)
def test_placeholders_and_env_references_are_not_credentials(tmp_path, fmt, value):
    args = [a for group in _credentials(value) for a in group]
    _write(tmp_path, fmt, args)
    assert not [f for f in scan_auto(tmp_path).findings if f.rule_id == "MCP001"]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "args",
    [
        ["--wsEndpoint=" + REMOTE],
        ["--cdp-endpoint", "https://browser.example.com:9222"],
        ["--browserUrl", "http://browser.example.com:9222"],
        ["--category-experimental-webmcp"],
    ],
)
def test_remote_browser_control(tmp_path, fmt, args):
    _write(tmp_path, fmt, args)
    hits = [f for f in scan_auto(tmp_path).findings if f.rule_id == "MCP032"]
    assert len(hits) == 1
    assert hits[0].severity.value == "low"
    assert "per task" in hits[0].remediation
    assert "least-privilege" in hits[0].remediation


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "endpoint",
    [
        "ws://localhost:9222/devtools/browser",
        "http://127.0.0.1:9222",
        "ws://[::1]:9222/devtools/browser",
        "$" + "{BROWSER_ENDPOINT}",
    ],
)
def test_local_browser_control_is_not_flagged(tmp_path, fmt, endpoint):
    _write(tmp_path, fmt, ["--cdp-endpoint=" + endpoint, "--category-experimental-webmcp=false"])
    assert not [f for f in scan_auto(tmp_path).findings if f.rule_id in ("MCP032", "MCP001")]


@pytest.mark.parametrize("package", ["@playwright/mcp@0.0.1", "playwright-mcp@0.0.1", "@modelcontextprotocol/server-puppeteer@1.0.0", "puppeteer-mcp@1.0.0"])
def test_other_browser_mcp_packages(tmp_path, package):
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({
        "mcpServers": {
            "browser": {
                "command": "npx",
                "args": [package, "--browserUrl=https://browser.example.com", "--category-experimental-webmcp"],
            },
            "other": {
                "command": "npx",
                "args": ["other-server@1.0.0", "--wsEndpoint=https://browser.example.com"],
            },
        }
    }))
    hits = [f for f in scan_auto(tmp_path).findings if f.rule_id == "MCP032"]
    assert len(hits) == 1
    assert "'browser'" in hits[0].message


def test_non_credential_arguments_and_unrelated_mcp_json(tmp_path):
    _write(tmp_path, "json", [
        "--header", "Accept: application/json",
        "--token-file=/run/secrets/browser",
        "--api-key-env=BROWSER_API_KEY",
        "https://browser.example.com/?page=123456789&page_token=next-page-cursor",
    ])
    (tmp_path / "other.json").write_text(json.dumps({"mcp": {"enabled": True, "settings": {"type": "local"}}}))
    assert not [f for f in scan_auto(tmp_path).findings if f.rule_id in ("MCP001", "MCP032")]


def test_unpinned_package_evidence_redacts_argument_credentials(tmp_path):
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({
        "mcpServers": {"browser": {"command": "npx", "args": ["chrome-devtools-mcp@latest", "--token=" + TEST_VALUE]}}
    }))
    findings = scan_auto(tmp_path).findings
    assert any(f.rule_id == "MCP007" for f in findings)
    assert any(f.rule_id == "MCP001" for f in findings)
    for f in findings:
        assert TEST_VALUE not in f.evidence
        assert TEST_VALUE not in f.message


def test_browser_rule_is_in_mcp_scanner():
    assert RULES["MCP032"].scanner == "mcp"
