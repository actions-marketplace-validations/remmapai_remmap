"""Comprehensive tests for all 28 Snowflake AI & Security Posture rules (SNW001 - SNW028)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remmap.scanners.snowflake import scan_snowflake


def _ids(path: Path) -> set[str]:
    return {f.rule_id for f in scan_snowflake(path).findings}


@pytest.mark.parametrize(
    ("rule_id", "filename", "content"),
    [
        ("SNW001", "a.sql", "GRANT ROLE ACCOUNTADMIN TO USER bob;"),
        ("SNW001", "a.tf", 'resource "snowflake_grant_account_role" "x" { role_name = "ACCOUNTADMIN" }'),
        ("SNW002", "a.sql", "CREATE USER admin1 DEFAULT_ROLE = ACCOUNTADMIN PASSWORD = 'x';"),
        ("SNW003", "a.sql", "CREATE NETWORK POLICY np ALLOWED_IP_LIST = ('0.0.0.0/0');"),
        ("SNW004", "a.sql", "CREATE MCP SERVER my_mcp FROM SPECIFICATION 'name: test';"),
        ("SNW004", "b.sql", "ALTER SESSION SET RESTRICTED_SESSION_SCOPE = FALSE;"),
        ("SNW005", "a.sql", "GRANT DATABASE ROLE SNOWFLAKE.CORTEX_USER TO ROLE PUBLIC;"),
        ("SNW006", "a.sql", "GRANT USAGE ON MCP SERVER prod.ai.mcp1 TO ROLE PUBLIC;"),
        ("SNW006", "b.sql", "CREATE MCP SERVER prod_mcp FROM SPECIFICATION 'tools: *';"),
        ("SNW007", "a.sql", "CREATE CORTEX SEARCH SERVICE cs ON ssn, email AS SELECT ssn, email FROM customers;"),
        ("SNW008", "a.sql", "CREATE SEMANTIC VIEW sales_sv TABLES (orders);"),
        ("SNW009", "a.sql", "ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'ANY_REGION';"),
        ("SNW010", "a.sql", "CREATE PROCEDURE cortex_agent_tool() RETURNS STRING EXECUTE AS OWNER AS 'SELECT 1';"),
        ("SNW011", "a.sql", "CREATE STAGE ext_s3 URL='s3://bucket/' CREDENTIALS=(AWS_KEY_ID='AKIA123' AWS_SECRET_KEY='xyz');"),
        ("SNW012", "a.sql", "CREATE STAGE ext_s3 URL='s3://bucket/' ENCRYPTION = (TYPE = 'NONE');"),
        ("SNW013", "a.sql", "CREATE STORAGE INTEGRATION si STORAGE_ALLOWED_LOCATIONS = ('s3://*/');"),
        ("SNW014", "a.sql", "ALTER SCANNER PACKAGE SNOWFLAKE.TRUST_CENTER.CIS_BENCHMARKS SET ENABLED = FALSE;"),
        ("SNW016", "a.sql", "CREATE USER svc_mcp_bot TYPE = SERVICE PASSWORD = 'SuperSecretPassword123';"),
        ("SNW017", "a.sql", "CREATE USER jane PASSWORD = 'HardcodedPassword123!';"),
        ("SNW018", "a.sql", "CREATE SECURITY INTEGRATION oauth1 TYPE = OAUTH OAUTH_REFRESH_TOKEN_VALIDITY = 9999999;"),
        ("SNW019", "a.sql", "CREATE SECURITY INTEGRATION oauth2 TYPE = OAUTH BLOCKED_ROLES_LIST = ('SYSADMIN');"),
        ("SNW020", "a.sql", "CREATE NETWORK RULE egress_all MODE = EGRESS TYPE = HOST_PORT VALUE_LIST = ('0.0.0.0:443');"),
        ("SNW021", "a.sql", "CREATE EXTERNAL ACCESS INTEGRATION eai ALLOWED_AUTHENTICATION_SECRETS = ALL;"),
        ("SNW022", "a.sql", "GRANT ALL PRIVILEGES ON DATABASE prod TO ROLE CORTEX_AGENT_ROLE;"),
        ("SNW023", "a.sql", "GRANT SELECT ON TABLE prod.finance.ledger TO ROLE PUBLIC;"),
        ("SNW024", "a.sql", "ALTER DATABASE prod SET DATA_RETENTION_TIME_IN_DAYS = 0;"),
        ("SNW025", "a.sql", "ALTER ACCOUNT SET PREVENT_UNLOAD_TO_INLINE_URL = FALSE;"),
        ("SNW026", "a.sql", "ALTER ACCOUNT SET PERIODIC_DATA_REKEYING = FALSE;"),
        ("SNW028", "a.sql", "CREATE STREAMLIT exec_dash QUERY_WAREHOUSE = wh EXECUTE AS ACCOUNTADMIN;"),
    ],
)
def test_snowflake_sql_and_tf_rules(tmp_path: Path, rule_id: str, filename: str, content: str):
    f = tmp_path / filename
    f.write_text(content + "\n", encoding="utf-8")
    assert rule_id in _ids(f)


def test_snowflake_yaml_semantic_and_mcp(tmp_path: Path):
    sem = tmp_path / "cortex_semantic.yaml"
    sem.write_text(
        "semantic_model: sales\ntables:\n  - name: customers\n    columns:\n      - name: ssn\n      - name: email\n",
        encoding="utf-8",
    )
    ids = _ids(sem)
    assert "SNW007" in ids
    assert "SNW008" in ids

    mcp_yaml = tmp_path / "snowflake_mcp.yaml"
    mcp_yaml.write_text("mcp_server: prod_mcp\nrole: ACCOUNTADMIN\ntools:\n  - query_sales\n", encoding="utf-8")
    mcp_ids = _ids(mcp_yaml)
    assert "SNW004" in mcp_ids
    assert "SNW006" in mcp_ids


def test_snowflake_json_account_usage_and_trust_center(tmp_path: Path):
    dump = {
        "account_parameters": {
            "NETWORK_POLICY": "",
            "CORTEX_ENABLED_CROSS_REGION": "ANY_REGION",
            "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION": False,
            "PERIODIC_DATA_REKEYING": False,
        },
        "users": [
            {"name": "admin1", "roles": ["ACCOUNTADMIN"], "has_mfa": False, "last_success_login": "2024-01-01T00:00:00Z"},
            {"name": "admin2", "roles": ["ACCOUNTADMIN"], "has_mfa": True, "last_success_login": "2026-12-20T00:00:00Z"},
            {"name": "admin3", "roles": ["ACCOUNTADMIN"], "has_mfa": True, "last_success_login": "2026-12-20T00:00:00Z"},
            {"name": "svc_agent", "type": "SERVICE", "has_password": True, "has_rsa_public_key": False},
        ],
        "network_policies": [{"name": "open_all", "allowed_ip_list": ["0.0.0.0/0"]}],
        "mcp_servers": [{"name": "analytics_mcp", "role": "ACCOUNTADMIN", "tools": ["*"], "restricted_session_scope": False}],
        "trust_center": {
            "scanner_packages": [{"name": "CIS_BENCHMARKS", "state": "DISABLED"}],
            "findings": [{"id": "tc-1", "severity": "CRITICAL", "status": "OPEN"}],
        },
    }
    p = tmp_path / "account_usage_export.json"
    p.write_text(json.dumps(dump), encoding="utf-8")
    ids = _ids(p)
    for expected in ("SNW001", "SNW002", "SNW003", "SNW004", "SNW006", "SNW009", "SNW014", "SNW015", "SNW016", "SNW025", "SNW026", "SNW027"):
        assert expected in ids, f"Expected {expected} in {ids}"


def test_snowflake_hardened_config_has_zero_findings(tmp_path: Path):
    clean = tmp_path / "snowflake_hardened.sql"
    clean.write_text(
        """
        CREATE NETWORK POLICY corp_np ALLOWED_IP_LIST = ('203.0.113.10/32');
        ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'DISABLED';
        ALTER ACCOUNT SET REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION = TRUE;
        ALTER ACCOUNT SET PREVENT_UNLOAD_TO_INLINE_URL = TRUE;
        ALTER ACCOUNT SET PERIODIC_DATA_REKEYING = TRUE;
        CREATE STAGE secure_stage URL = 's3://corp-bucket/prefix/' STORAGE_INTEGRATION = corp_si ENCRYPTION = (TYPE = 'AWS_SSE_KMS');
        CREATE SECURITY INTEGRATION corp_oauth TYPE = OAUTH OAUTH_REFRESH_TOKEN_VALIDITY = 86400 BLOCKED_ROLES_LIST = ('ACCOUNTADMIN', 'SECURITYADMIN');
        CREATE MCP SERVER scoped_mcp RESTRICTED_SESSION_SCOPE = 'READ_ONLY_ANALYTICS' FROM SPECIFICATION 'tools: [list_metrics]';
        """,
        encoding="utf-8",
    )
    res = scan_snowflake(clean)
    assert res.findings == []
