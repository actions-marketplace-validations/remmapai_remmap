"""Regression tests for precision fixes from the December 2026 ecosystem corpus review."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.scanners.license import scan_license
from remmap.scanners.llms import scan_llms
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.auto import scan_auto
from remmap.scanners.skill import scan_skill

BT = chr(96)


def _ids(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


SKILL = "---\nname: demo\ndescription: Demo skill\n---\n\n# Demo\n\nRun " + BT + "scripts/run.py" + BT + ".\n"


def test_skl037_flags_unreferenced_script_in_dedicated_skill(tmp_path: Path):
    _write(tmp_path, "skills/demo/SKILL.md", SKILL)
    _write(tmp_path, "skills/demo/scripts/run.py", "print('run')\n")
    _write(tmp_path, "skills/demo/scripts/orphan.py", "print('orphan')\n")
    msgs = [f.message for f in _ids(scan_skill(tmp_path), "SKL037")]
    assert any("orphan.py" in m for m in msgs)
    assert not any("run.py" in m for m in msgs)


def test_skl037_treats_imported_helper_as_referenced(tmp_path: Path):
    _write(tmp_path, "skills/demo/SKILL.md", SKILL)
    _write(tmp_path, "skills/demo/scripts/run.py", "from helper import main\n")
    _write(tmp_path, "skills/demo/scripts/helper.py", "def main():\n    pass\n")
    assert not any("helper.py" in f.message for f in _ids(scan_skill(tmp_path), "SKL037"))


def test_skl037_skips_project_root_skill_sources_but_keeps_hidden(tmp_path: Path):
    _write(tmp_path, "SKILL.md", SKILL)
    _write(tmp_path, "pyproject.toml", "[project]\nname = 'demo'\n")
    _write(tmp_path, "src/app/service.py", "print('service')\n")
    _write(tmp_path, ".github/scripts/labeler.mjs", "console.log(1)\n")
    hits = _ids(scan_skill(tmp_path), "SKL037")
    assert not any("service.py" in f.message for f in hits)
    assert any("labeler.mjs" in f.message and "Hidden" in f.message for f in hits)


def test_skl037_does_not_attribute_nested_skill_scripts_to_parent(tmp_path: Path):
    _write(tmp_path, "skills/SKILL.md", "---\nname: bundle\ndescription: Bundle\n---\n\nSee child skills.\n")
    _write(tmp_path, "skills/child/SKILL.md", SKILL)
    _write(tmp_path, "skills/child/scripts/run.py", "print('run')\n")
    hits = _ids(scan_skill(tmp_path), "SKL037")
    assert not any(f.target.endswith("child/scripts/run.py") and "not referenced" in f.message for f in hits)


def test_skl036_resolves_skill_dir_variable_and_ignores_placeholders(tmp_path: Path):
    d = chr(36)
    text = (
        "---\nname: demo\ndescription: Demo\n---\n\n"
        "See [a](" + d + "{CLAUDE_SKILL_DIR}/a.md), [b]({baseDir}/b.md) and " + BT + "OUTDIR/c.py" + BT + ".\n"
        "Also [gone](" + d + "{CLAUDE_SKILL_DIR}/gone.md).\n"
    )
    _write(tmp_path, "skills/demo/SKILL.md", text)
    _write(tmp_path, "skills/demo/a.md", "a\n")
    msgs = [f.message for f in _ids(scan_skill(tmp_path), "SKL036")]
    assert not any("a.md'" in m and "gone" not in m for m in msgs)
    assert not any("baseDir" in m or "OUTDIR" in m for m in msgs)
    assert any("gone.md" in m for m in msgs)


def test_skl035_only_when_skill_declares_capabilities(tmp_path: Path):
    body = "\n# Demo\n\nRun curl https://example.com and read os.environ values.\n"
    _write(tmp_path, "skills/plain/SKILL.md", "---\nname: plain\ndescription: Plain\n---\n" + body)
    _write(
        tmp_path,
        "skills/decl/SKILL.md",
        "---\nname: decl\ndescription: Declares tools\nallowed-tools: [Read]\n---\n" + body,
    )
    hits = _ids(scan_skill(tmp_path), "SKL035")
    assert not any("skills/plain/" in f.target for f in hits)
    assert any("skills/decl/" in f.target for f in hits)


def test_auth017_ignores_locale_labels_env_names_and_placeholders(tmp_path: Path):
    _write(tmp_path, "src/i18n/locales/en.json", json.dumps({"token_endpoint": "https://example.com/token", "settings": {"apiKeyLabel": "Enter your API key here"}}))
    _write(tmp_path, "providers/a.json", json.dumps({"token_endpoint": "https://example.com/token", "api_key_env": "EXAMPLE_PROVIDER_API_KEY"}))
    _write(tmp_path, "providers/b.json", json.dumps({"token_endpoint": "https://example.com/token", "api_key": "https://example.com/api-keys"}))
    _write(tmp_path, "providers/c.json", json.dumps({"token_endpoint": "https://example.com/token", "api_key": "your-api-key-here"}))
    assert _ids(scan_auto(tmp_path), "AUTH017") == []


def test_auth017_still_flags_hardcoded_token():
    from remmap.scanners._mcp_auth_audit.auditors import audit_server_config

    token = "phc_" + "Q0xfB3LeOqo7ySk4DE6zLNwDzHFesKcmigknCy4fTdV"
    findings = audit_server_config({"integrations": {"posthog": {"apiKey": token}}}, "docs.json")
    assert any(f.rule_id == "AUTH017" for f in findings)
    labels = audit_server_config({"credential_labels": {"GOV_API_KEY": "Open Government Canada"}}, "labels.json")
    assert not any(f.rule_id == "AUTH017" for f in labels)


def test_llms006_allows_multiple_h1_in_llms_full(tmp_path: Path):
    _write(tmp_path, "llms-full.txt", "# Site\n\n> Summary\n\n# Page One\n\nText\n\n# Page Two\n\nText\n")
    _write(tmp_path, "llms.txt", "# Site\n\n> Summary\n\n# Second title\n")
    hits = _ids(scan_llms(tmp_path), "LLMS006")
    assert not any(f.target.endswith("llms-full.txt") for f in hits)
    assert any(f.target.endswith("llms.txt") for f in hits)


def test_mcp022_ignores_persona_catalog_duplicate_names(tmp_path: Path):
    personas = [
        {"name": "Doctor", "description": "Medical persona", "prompt": "You are a doctor", "emoji": "x"},
        {"name": "Doctor", "description": "Another doctor persona", "prompt": "You are a doctor", "emoji": "y"},
    ]
    _write(tmp_path, "resources/data/agents-en.json", json.dumps(personas))
    assert _ids(scan_mcp(tmp_path), "MCP022") == []


def test_mcp022_still_flags_duplicate_tool_names(tmp_path: Path):
    tools = [
        {"name": "read_file", "description": "Read a file", "inputSchema": {"type": "object"}},
        {"name": "read_file", "description": "Read a file again", "inputSchema": {"type": "object"}},
    ]
    _write(tmp_path, "tools.json", json.dumps(tools))
    assert _ids(scan_mcp(tmp_path), "MCP022")


def test_lic009_recognizes_font_and_creative_commons_license_files(tmp_path: Path):
    _write(tmp_path, "assets/font/LICENSE", "Copyright 2016 The Example Project Authors\n\nThis Font Software is licensed under the SIL Open Font License, Version 1.1.\n")
    _write(tmp_path, "skills/x/LICENSE", "Attribution-ShareAlike 4.0 International\n\nCreative Commons Corporation is not a law firm.\n")
    _write(tmp_path, "NOTICE", "Example Copyright 2025 Example Inc.\n")
    hits = _ids(scan_license(tmp_path), "LIC009")
    assert not any(f.target.endswith("LICENSE") or f.target.endswith("NOTICE") for f in hits)


def test_lic009_skips_lockfile_dependencies_without_license_field(tmp_path: Path):
    _write(tmp_path, "LICENSE", "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n")
    lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/left-pad": {"version": "1.3.0"},
        },
    }
    _write(tmp_path, "package-lock.json", json.dumps(lock))
    hits = _ids(scan_license(tmp_path), "LIC009")
    assert not any("left-pad" in f.message for f in hits)
