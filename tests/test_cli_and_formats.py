"""Tests for CLI flags, rule registry, --fail-on exit codes, SARIF 2.1.0, and OCSF 1.3.0."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap import __version__
from remmap.cli import main
from remmap.formatters import format_result
from remmap.rules import RULES, list_rules
from remmap.scanners.snowflake import scan_snowflake


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out.strip()
    assert out == f"remmap {__version__}"
    try:
        import tomllib
    except ImportError:  # Python 3.10
        from remmap import _vendor_tomli as tomllib
    project = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert __version__ == tomllib.loads(project)["project"]["version"]


def test_rule_registry_counts_and_integrity():
    assert len(RULES) >= 98
    snw_rules = list_rules("snowflake")
    assert len(snw_rules) == 28
    for r in RULES.values():
        assert r.rule_id
        assert r.title
        assert r.description
        assert r.remediation
        assert r.help_uri.startswith("https://remmap.com/tools#rule-")


def test_rules_subcommand_text_and_json(capsys):
    assert main(["rules", "--scanner", "snowflake"]) == 0
    out = capsys.readouterr().out
    assert "SNW001" in out
    assert "SNW028" in out

    assert main(["rules", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == len(RULES)
    assert any(r["rule_id"] == "SNW004" and "ASI02" in r["owasp_agentic"] and "MCP02" in r["owasp_mcp"] for r in data)


def test_sarif_2_1_0_compliance(tmp_path: Path):
    sql = tmp_path / "snowflake_bad.sql"
    sql.write_text("GRANT ROLE ACCOUNTADMIN TO USER alice;\n", encoding="utf-8")
    res = scan_snowflake(sql)
    sarif = json.loads(format_result(res, "sarif"))

    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "RemMap"
    assert driver["version"] == __version__
    assert any(r["id"] == "SNW001" and r["helpUri"].startswith("https://remmap.com/") for r in driver["rules"])
    results = sarif["runs"][0]["results"]
    assert len(results) >= 1
    r0 = results[0]
    assert r0["ruleId"] == "SNW001"
    assert r0["level"] == "error"
    assert r0["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert "ASI02" in r0["properties"]["owasp_agentic"]


def test_ocsf_1_3_0_compliance(tmp_path: Path):
    sql = tmp_path / "snowflake_rss.sql"
    sql.write_text("CREATE MCP SERVER analytics_mcp FROM SPECIFICATION 'tools: *';\n", encoding="utf-8")
    res = scan_snowflake(sql)
    ocsf_lines = [line for line in format_result(res, "ocsf").splitlines() if line.strip()]
    assert len(ocsf_lines) >= 2

    for line in ocsf_lines:
        ev = json.loads(line)
        assert ev["class_uid"] == 2001
        assert ev["class_name"] == "Security Finding"
        assert ev["category_uid"] == 2
        assert ev["activity_id"] == 1
        assert ev["type_uid"] == 200101
        assert ev["metadata"]["version"] == "1.3.0"
        assert ev["metadata"]["product"]["name"] == "RemMap"
        assert ev["severity_id"] in (1, 2, 3, 4, 5)
        assert ev["finding"]["uid"]
        assert ev["finding"]["src_url"].startswith("https://remmap.com/")
        assert ev["resources"][0]["name"] == "snowflake_rss.sql"
        assert ev["analytic"]["uid"].startswith("SNW")


@pytest.mark.parametrize("fmt", ["text", "json", "jsonl", "sarif", "ocsf"])
def test_cli_all_formats_and_output_file(tmp_path: Path, fmt: str):
    sql = tmp_path / "bad.sql"
    sql.write_text("ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'ANY_REGION';\n", encoding="utf-8")
    out_file = tmp_path / f"out.{fmt}"
    rc = main(["snowflake", str(sql), "--format", fmt, "--output", str(out_file)])
    assert rc == 0
    content = out_file.read_text(encoding="utf-8")
    assert "SNW009" in content


def test_fail_on_exit_codes(tmp_path: Path, capsys):
    sql = tmp_path / "med.sql"
    sql.write_text("ALTER TABLE prod.orders SET DATA_RETENTION_TIME_IN_DAYS = 0;\n", encoding="utf-8")
    # SNW024 is medium severity
    assert main(["snowflake", str(sql), "--fail-on", "none"]) == 0
    assert main(["snowflake", str(sql), "--fail-on", "critical"]) == 0
    assert main(["snowflake", str(sql), "--fail-on", "high"]) == 0
    assert main(["snowflake", str(sql), "--fail-on", "medium"]) == 1
    assert main(["snowflake", str(sql), "--fail-on", "low"]) == 1
    capsys.readouterr()


def test_missing_target_returns_exit_2(tmp_path: Path, capsys):
    rc = main(["snowflake", str(tmp_path / "does-not-exist.sql")])
    assert rc == 2
    capsys.readouterr()
