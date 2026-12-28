"""Tests for RemMap v0.7.0: custom org rules (.remmap-rules.toml), expanded remmap fix, editor guides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap.cli import main
from remmap.custom_rules import load_custom_rules
from remmap.fixer import run_fix


def test_custom_rules_auto_discovery_explain_and_inline_ignore(tmp_path: Path, capsys) -> None:
    rules_file = tmp_path / ".remmap-rules.toml"
    rules_file.write_text(
        """[[rules]]
id = "ORG-001"
title = "Disallow internal staging URLs"
severity = "high"
pattern = "https?://[a-z0-9.-]+\\.staging\\.internal"
file_globs = ["*.json", "*.yml"]
detail = "Internal staging URL detected."
remediation = "Use environment variables instead."
owasp = ["ASI02"]
cwe = ["CWE-200"]
""",
        encoding="utf-8",
    )
    cfg = tmp_path / "app.json"
    cfg.write_text('{"endpoint": "https://api.staging.internal/v1"}\n', encoding="utf-8")

    rc = main(["scan", str(tmp_path), "-f", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "ORG-001" for f in data["findings"])

    rc = main(["scan", str(tmp_path), "--no-custom-rules", "-f", "json"])
    assert rc == 0
    data_off = json.loads(capsys.readouterr().out)
    assert not any(f["rule_id"] == "ORG-001" for f in data_off["findings"])

    rc = main(["explain", "ORG-001", "--rules-file", str(rules_file), "-f", "json"])
    assert rc == 0
    exp = json.loads(capsys.readouterr().out)
    assert exp["rule_id"] == "ORG-001"
    assert exp["remediation"] == "Use environment variables instead."

    yml = tmp_path / "service.yml"
    yml.write_text("# remmap-ignore: ORG-001 -- approved test fixture\nurl: https://db.staging.internal\n", encoding="utf-8")
    cfg.unlink()
    rc = main(["scan", str(tmp_path), "-f", "json"])
    assert rc == 0
    sup_data = json.loads(capsys.readouterr().out)
    assert not any(f["rule_id"] == "ORG-001" for f in sup_data["findings"])


def test_custom_rules_reject_nested_quantifier_redos(tmp_path: Path) -> None:
    bad = tmp_path / ".remmap-rules.toml"
    bad.write_text(
        '[[rules]]\nid = "ORG-999"\ntitle = "Bad regex"\nseverity = "high"\npattern = "(a+)+"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ReDoS"):
        load_custom_rules(bad)


def test_init_custom_rules_scaffolds_valid_toml(tmp_path: Path, capsys) -> None:
    rc = main(["init", str(tmp_path), "--custom-rules", "-f", "json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert any(a["integration"] == "custom-rules" and a["status"] == "created" for a in out["actions"])
    loaded = load_custom_rules(tmp_path / ".remmap-rules.toml")
    assert len(loaded) == 1
    assert loaded[0].metadata.rule_id == "ORG-001"


def test_fixer_mcp_secret_templating_redacts_diff_and_preserves_json(tmp_path: Path) -> None:
    mcp = tmp_path / "mcp.json"
    secret_val = "sk-live-1234567890abcdef1234567890"
    mcp.write_text(
        json.dumps({"mcpServers": {"demo": {"command": "node", "env": {"OPENAI_API_KEY": secret_val}}}}, indent=2) + "\n",
        encoding="utf-8",
    )
    dry = run_fix(tmp_path, apply=False)
    assert len(dry.changes) == 1
    assert "FIX-MCP-SECRET-TEMPLATE" in dry.changes[0].fix_id
    assert secret_val not in dry.changes[0].diff
    assert "[REDACTED]" in dry.changes[0].diff

    applied = run_fix(tmp_path, apply=True)
    assert applied.changes[0].applied is True
    parsed = json.loads(mcp.read_text(encoding="utf-8"))
    assert parsed["mcpServers"]["demo"]["env"]["OPENAI_API_KEY"] == chr(36) + "{OPENAI_API_KEY}"

    second = run_fix(tmp_path, apply=False)
    assert len(second.changes) == 0


def test_fixer_k8s_security_context_and_dockerfile_user(tmp_path: Path) -> None:
    k8s = tmp_path / "deploy.yaml"
    k8s.write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n"
        "    allowPrivilegeEscalation: true\n"
        "    runAsNonRoot: false\n"
        "    readOnlyRootFilesystem: false\n",
        encoding="utf-8",
    )
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.12-slim\nRUN echo ok\nUSER root\n", encoding="utf-8")

    rep = run_fix(tmp_path, apply=True)
    ids = {c.fix_id for c in rep.changes}
    assert any("FIX-K8S-PRIV-ESC" in i and "FIX-K8S-NONROOT" in i and "FIX-K8S-RO-ROOTFS" in i for i in ids)
    assert "FIX-DOCKER-USER" in ids
    assert "USER nobody" in df.read_text(encoding="utf-8")
    k8s_after = k8s.read_text(encoding="utf-8")
    assert "allowPrivilegeEscalation: false" in k8s_after
    assert "runAsNonRoot: true" in k8s_after
    assert "readOnlyRootFilesystem: true" in k8s_after


def test_editor_integration_guides_exist() -> None:
    for rel in (
        "integrations/editors/README.md",
        "integrations/editors/neovim-nvim-lint.lua",
        "integrations/editors/zed-tasks.json",
        "integrations/editors/jetbrains-external-tools.md",
    ):
        assert Path(rel).is_file()
