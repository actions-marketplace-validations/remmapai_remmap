"""Snowflake AI & Security Posture Auditor (SNW001 - SNW028).

Supports offline static auditing of:
- Snowflake SQL / DDL exports (.sql)
- Snowflake Terraform configurations (.tf, .tfvars)
- ACCOUNT_USAGE / Trust Center / Cortex / Managed MCP JSON exports (.json)
- Cortex Analyst semantic models & Managed MCP YAML specs (.yml, .yaml)
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

SNOWFLAKE_EXTS = {".sql", ".tf", ".tfvars", ".json", ".yaml", ".yml"}

_SNOWFLAKE_YAML_HINT_RE = re.compile(
    r"(ACCOUNTADMIN|SECURITYADMIN|SNOWFLAKE\.|SNOWFLAKE_|CORTEX\s+SEARCH|CORTEX\s+AGENT|CORTEX\s+ANALYST|"
    r"snowflake_|RESTRICTED_SESSION_SCOPE|semantic_model|logical_tables|verified_queries)",
    re.IGNORECASE,
)

_PRIVILEGED_ROLES = {"ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN", "SYSADMIN"}
_PII_COL_RE = re.compile(
    r"\b(ssn|social_security|credit_card|card_number|cvv|email|email_address|phone|phone_number|dob|date_of_birth|passport|national_id|bank_account|routing_number|password|api_key|secret_key|access_token)\b",
    re.IGNORECASE,
)
_SERVICE_USER_RE = re.compile(r"(^|_)(svc|service|bot|agent|mcp|ci|etl|pipeline|automation)(_|$)", re.IGNORECASE)

_SNOWFLAKE_HINT_RE = re.compile(
    r"(ACCOUNTADMIN|SECURITYADMIN|SNOWFLAKE\.CORTEX|CORTEX\s+SEARCH|CORTEX\s+AGENT|CORTEX\s+ANALYST|"
    r"MCP\s+SERVER|STORAGE\s+INTEGRATION|EXTERNAL\s+ACCESS\s+INTEGRATION|NETWORK\s+POLICY|"
    r"NETWORK\s+RULE|TRUST_CENTER|SCANNER\s+PACKAGE|DATA_RETENTION_TIME_IN_DAYS|"
    r"REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION|PREVENT_UNLOAD_TO_INLINE_URL|"
    r"PERIODIC_DATA_REKEYING|DISABLE_USER_PRIVILEGE_GRANTS_TO_PUBLIC|CORTEX_ENABLED_CROSS_REGION|"
    r"RESTRICTED_SESSION_SCOPE|snowflake_|ACCOUNT_USAGE|OAUTH_REFRESH_TOKEN_VALIDITY|STREAMLIT\s+)",
    re.IGNORECASE,
)


def is_snowflake_file(path: Path, text: str | None = None) -> bool:
    """Heuristically determine whether a file contains Snowflake configuration or exports."""
    if path.suffix.lower() not in SNOWFLAKE_EXTS:
        return False
    name_l = path.name.lower()
    if any(k in name_l for k in ("snowflake", "cortex", "account_usage", "trust_center")):
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    if path.suffix.lower() in (".yaml", ".yml"):
        # Generic agent/plugin YAML (for example an "MCP server" dependency entry)
        # is not a Snowflake spec unless it carries Snowflake-specific markers.
        if _SNOWFLAKE_YAML_HINT_RE.search(text):
            return True
        return bool(
            re.search(r"(?m)^\s*(?:mcp_server|snowflake_mcp)\s*:", text)
            and re.search(r"(?mi)^\s*(?:tools|restricted_session_scope|session_scope|role)\s*:", text)
        )
    return bool(_SNOWFLAKE_HINT_RE.search(text))


def _scan_sql_or_tf(text: str, target_rel: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id: str, match: re.Match[str], message: str) -> None:
        ln = line_number_for_offset(text, match.start())
        findings.append(
            make_finding(
                rule_id,
                target_rel,
                message,
                line=ln,
                evidence=line_snippet(text, ln),
            )
        )

    # SNW001: Direct ACCOUNTADMIN grant to user or TF grant_account_role ACCOUNTADMIN
    for m in re.finditer(r'''GRANT\s+ROLE\s+["'\x60]?ACCOUNTADMIN["'\x60]?\s+TO\s+USER\b''', text, re.IGNORECASE):
        add("SNW001", m, "Direct GRANT ROLE ACCOUNTADMIN TO USER detected.")
    for m in re.finditer(r'''resource\s+"snowflake_grant_account_role"[\s\S]{0,400}?role_name\s*=\s*"ACCOUNTADMIN"''', text, re.IGNORECASE):
        add("SNW001", m, "Terraform snowflake_grant_account_role assigns ACCOUNTADMIN.")

    # SNW002: Privileged user without MFA or MFA disabled
    for m in re.finditer(
        r'''(?:CREATE|ALTER)\s+(?:OR\s+REPLACE\s+)?USER\s+[\w"\x60]+[^;]{0,500}?(?:DEFAULT_ROLE\s*=\s*['"]?(?:ACCOUNTADMIN|SECURITYADMIN|SYSADMIN)['"]?[^;]{0,300}?PASSWORD\s*=|MFA_ENROLLMENT\s*=\s*['"]?OPTIONAL['"]?)''',
        text,
        re.IGNORECASE,
    ):
        if not re.search(r'''EXT_AUTHN_DUO\s*=\s*TRUE|MFA_ENROLLMENT\s*=\s*['"]?REQUIRED['"]?''', m.group(0), re.IGNORECASE):
            add("SNW002", m, "Privileged Snowflake user or authentication policy lacks mandatory MFA.")

    # SNW003: Network policy allowing 0.0.0.0/0 or ::/0
    for m in re.finditer(
        r"(?:ALLOWED_IP_LIST|allowed_ip_list|VALUE_LIST|value_list)\s*=\s*[^;\n]{0,200}(?:0\.0\.0\.0/0|::/0)",
        text,
        re.IGNORECASE,
    ):
        if not re.search(r'''MODE\s*=\s*['"]?EGRESS['"]?''', text[max(0, m.start() - 200) : m.end() + 100], re.IGNORECASE):
            add("SNW003", m, "Snowflake network policy permits unrestricted 0.0.0.0/0 or ::/0 ingress.")

    # SNW004: Missing Restricted Session Scopes (RSS) on AI/Cortex/MCP role or session
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?(?:MCP\s+SERVER|AGENT|CORTEX\s+AGENT)\s+[\w."\x60]+[^;]*''',
        text,
        re.IGNORECASE,
    ):
        block = m.group(0)
        if not re.search(r"RESTRICTED_SESSION_SCOPE|SESSION_SCOPE", block, re.IGNORECASE):
            add("SNW004", m, "Cortex Agent or Managed MCP Server defined without Restricted Session Scopes (RSS).")
    for m in re.finditer(
        r'''RESTRICTED_SESSION_SCOPE\s*=\s*(?:FALSE|NONE|NULL|['"]?DISABLED['"]?)''',
        text,
        re.IGNORECASE,
    ):
        add("SNW004", m, "Restricted Session Scopes (RSS) explicitly disabled.")

    # SNW005: SNOWFLAKE.CORTEX_USER granted to PUBLIC or broad role
    for m in re.finditer(
        r'''GRANT\s+DATABASE\s+ROLE\s+SNOWFLAKE\.CORTEX_USER\s+TO\s+ROLE\s+["'\x60]?(PUBLIC|ANALYST|DEVELOPER|ALL_USERS|SYSADMIN)["'\x60]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW005", m, f"SNOWFLAKE.CORTEX_USER granted to overly broad role {m.group(1)}.")

    # SNW006: Managed MCP Server granted to PUBLIC, wildcard tools, or privileged execution role
    for m in re.finditer(
        r'''GRANT\s+(?:USAGE|ALL(?:\s+PRIVILEGES)?)\s+ON\s+MCP\s+SERVER\s+[\w."\x60]+\s+TO\s+ROLE\s+["'\x60]?PUBLIC["'\x60]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW006", m, "Managed MCP Server usage granted to PUBLIC role.")
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?MCP\s+SERVER[\s\S]{0,600}?(?:tools\s*:\s*\*|["']\*["']|ACCOUNTADMIN|SYSADMIN)''',
        text,
        re.IGNORECASE,
    ):
        add("SNW006", m, "Managed MCP Server uses wildcard tools or privileged ACCOUNTADMIN/SYSADMIN role.")

    # SNW007: Unmasked PII exposed to Cortex Search / Analyst / Agent
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?CORTEX\s+SEARCH\s+SERVICE[\s\S]{0,900}?;",
        text,
        re.IGNORECASE,
    ):
        block = m.group(0)
        pii = _PII_COL_RE.search(block)
        if pii and not re.search(r"MASKING\s+POLICY|SHA2\(|MD5\(|REDACTED", block, re.IGNORECASE):
            add("SNW007", m, f"Cortex Search Service indexes potentially unmasked PII column '{pii.group(1)}'.")

    # SNW008: Cortex semantic view/model missing Row Access Policy
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?SEMANTIC\s+VIEW[\s\S]{0,900}?;",
        text,
        re.IGNORECASE,
    ):
        block = m.group(0)
        if not re.search(r"ROW\s+ACCESS\s+POLICY", block, re.IGNORECASE):
            add("SNW008", m, "Cortex Semantic View defined without a Row Access Policy.")

    # SNW009: CORTEX_ENABLED_CROSS_REGION = 'ANY_REGION'
    for m in re.finditer(
        r'''CORTEX_ENABLED_CROSS_REGION\s*=\s*['"]?ANY_REGION['"]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW009", m, "CORTEX_ENABLED_CROSS_REGION is set to ANY_REGION without regional residency bounds.")

    # SNW010: Cortex Agent custom tool invoking EXECUTE AS OWNER procedure
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?PROCEDURE\s+[\w."\x60]*(?:AGENT|CORTEX|MCP|TOOL)[\w."\x60]*[\s\S]{0,500}?EXECUTE\s+AS\s+OWNER''',
        text,
        re.IGNORECASE,
    ):
        add("SNW010", m, "AI/MCP/Cortex stored procedure uses EXECUTE AS OWNER instead of EXECUTE AS CALLER.")

    # SNW011: External stage with inline credentials or unintegrated public bucket
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?STAGE[\s\S]{0,600}?(?:CREDENTIALS\s*=\s*\([^)]*(?:AWS_KEY_ID|AWS_SECRET_KEY|AZURE_SAS_TOKEN)|aws_key_id\s*=|azure_sas_token\s*=)",
        text,
        re.IGNORECASE,
    ):
        add("SNW011", m, "External stage embeds inline cloud credentials instead of using a STORAGE INTEGRATION.")

    # SNW012: External stage with ENCRYPTION = (TYPE = 'NONE')
    for m in re.finditer(
        r'''ENCRYPTION\s*=\s*\(\s*TYPE\s*=\s*['"]NONE['"]\s*\)''',
        text,
        re.IGNORECASE,
    ):
        add("SNW012", m, "External stage explicitly disables encryption (TYPE = 'NONE').")

    # SNW013: Wildcard STORAGE_ALLOWED_LOCATIONS
    for m in re.finditer(
        r'''(?:STORAGE_ALLOWED_LOCATIONS|storage_allowed_locations)\s*=\s*[^;\n]{0,200}['"](?:\*|(?:s3|gcs|azure)://\*/?)['"]''',
        text,
        re.IGNORECASE,
    ):
        add("SNW013", m, "STORAGE INTEGRATION permits wildcard bucket/container location.")

    # SNW014: Trust Center scanner package disabled
    for m in re.finditer(
        r"ALTER\s+SCANNER\s+PACKAGE[\s\S]{0,200}?SET\s+ENABLED\s*=\s*FALSE",
        text,
        re.IGNORECASE,
    ):
        add("SNW014", m, "Snowflake Trust Center scanner package explicitly disabled.")

    # SNW016: Service or AI/MCP user with password authentication
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?USER\s+["'\x60]?([\w-]+)["'\x60]?([^;]{0,500});''',
        text,
        re.IGNORECASE,
    ):
        uname, body = m.group(1), m.group(2)
        is_svc = bool(_SERVICE_USER_RE.search(uname) or re.search(r'''TYPE\s*=\s*['"]?SERVICE['"]?''', body, re.IGNORECASE))
        if is_svc and re.search(r"\bPASSWORD\s*=", body, re.IGNORECASE):
            add("SNW016", m, f"Service/AI user '{uname}' is configured with password authentication instead of key-pair/OAuth.")

    # SNW017: Hardcoded Snowflake password, private key, or OAuth client secret
    for m in re.finditer(
        r'''(?:\bPASSWORD\s*=\s*['"](?!\$\{|var\.)[^'"]{6,}['"]|-----BEGIN (?:RSA |ENCRYPTED )?PRIVATE KEY-----|OAUTH_CLIENT_SECRET\s*=\s*['"][^'"]{6,}['"]|snowflake_password\s*=\s*"(?!var\.)[^"]{6,}")''',
        text,
        re.IGNORECASE,
    ):
        add("SNW017", m, "Hardcoded Snowflake credential, private key, or OAuth secret detected.")

    # SNW018: OAuth refresh token validity > 90 days (7776000s)
    for m in re.finditer(r"(?:OAUTH_REFRESH_TOKEN_VALIDITY|oauth_refresh_token_validity)\s*=\s*(\d+)", text, re.IGNORECASE):
        if int(m.group(1)) > 7776000:
            add("SNW018", m, f"OAUTH_REFRESH_TOKEN_VALIDITY ({m.group(1)}s) exceeds 90 days (7776000s).")

    # SNW019: OAuth security integration fails to block ACCOUNTADMIN / SECURITYADMIN
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?SECURITY\s+INTEGRATION[\s\S]{0,800}?TYPE\s*=\s*['"]?OAUTH['"]?[\s\S]{0,800}?;''',
        text,
        re.IGNORECASE,
    ):
        block = m.group(0)
        blocked_m = re.search(r"BLOCKED_ROLES_LIST\s*=\s*\(([^)]*)\)", block, re.IGNORECASE)
        if not blocked_m or ("ACCOUNTADMIN" not in blocked_m.group(1).upper() or "SECURITYADMIN" not in blocked_m.group(1).upper()):
            add("SNW019", m, "OAuth security integration does not block both ACCOUNTADMIN and SECURITYADMIN in BLOCKED_ROLES_LIST.")

    # SNW020: Unrestricted egress network rule or External Access Integration
    for m in re.finditer(
        r'''CREATE\s+(?:OR\s+REPLACE\s+)?NETWORK\s+RULE[\s\S]{0,500}?MODE\s*=\s*['"]?EGRESS['"]?[\s\S]{0,400}?VALUE_LIST\s*=\s*\([^)]*(?:0\.0\.0\.0|['"]\*['"])[^)]*\)''',
        text,
        re.IGNORECASE,
    ):
        add("SNW020", m, "Egress Network Rule permits unrestricted 0.0.0.0 or wildcard outbound traffic.")

    # SNW021: External Access Integration allows ALL secrets or grants USAGE to PUBLIC
    for m in re.finditer(
        r"ALLOWED_AUTHENTICATION_SECRETS\s*=\s*ALL\b",
        text,
        re.IGNORECASE,
    ):
        add("SNW021", m, "External Access Integration permits ALLOWED_AUTHENTICATION_SECRETS = ALL.")
    for m in re.finditer(
        r'''GRANT\s+USAGE\s+ON\s+INTEGRATION\s+[\w."\x60]+\s+TO\s+ROLE\s+["'\x60]?PUBLIC["'\x60]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW021", m, "Integration usage granted directly to PUBLIC role.")

    # SNW022: GRANT ALL PRIVILEGES or OWNERSHIP to PUBLIC or broad AI role
    for m in re.finditer(
        r'''GRANT\s+(?:ALL(?:\s+PRIVILEGES)?|OWNERSHIP)\s+ON\s+[\w\s."\x60]+?\s+TO\s+ROLE\s+["'\x60]?(PUBLIC|\w*(?:AGENT|CORTEX|MCP|ANALYST)\w*)["'\x60]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW022", m, f"Overly permissive GRANT ALL/OWNERSHIP to role {m.group(1)}.")

    # SNW023: Direct object privileges granted to PUBLIC role
    for m in re.finditer(
        r'''GRANT\s+(?:SELECT|INSERT|UPDATE|DELETE|USAGE|CREATE\s+\w+)\s+ON\s+(?:DATABASE|SCHEMA|TABLE|VIEW|STAGE|WAREHOUSE)\s+[\w."\x60]+\s+TO\s+ROLE\s+["'\x60]?PUBLIC["'\x60]?''',
        text,
        re.IGNORECASE,
    ):
        add("SNW023", m, "Direct object privilege granted to PUBLIC role.")

    # SNW024: DATA_RETENTION_TIME_IN_DAYS = 0
    for m in re.finditer(r"(?:DATA_RETENTION_TIME_IN_DAYS|data_retention_time_in_days)\s*=\s*0\b", text, re.IGNORECASE):
        add("SNW024", m, "Time Travel disabled (DATA_RETENTION_TIME_IN_DAYS = 0).")

    # SNW025: Inline stage URL exfiltration guard disabled
    for m in re.finditer(
        r"(?:REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION|PREVENT_UNLOAD_TO_INLINE_URL)\s*=\s*FALSE\b",
        text,
        re.IGNORECASE,
    ):
        add("SNW025", m, f"Account exfiltration protection parameter disabled: {m.group(0)}.")

    # SNW026: Periodic rekeying or public grant guard disabled
    for m in re.finditer(
        r"(?:PERIODIC_DATA_REKEYING|DISABLE_USER_PRIVILEGE_GRANTS_TO_PUBLIC)\s*=\s*FALSE\b",
        text,
        re.IGNORECASE,
    ):
        add("SNW026", m, f"Account security parameter disabled: {m.group(0)}.")

    # SNW028: Notebook or Streamlit running with privileged role
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:STREAMLIT|NOTEBOOK)[\s\S]{0,500}?(?:ACCOUNTADMIN|SECURITYADMIN)",
        text,
        re.IGNORECASE,
    ):
        add("SNW028", m, "Snowflake Notebook or Streamlit app references ACCOUNTADMIN/SECURITYADMIN.")

    return findings


def _scan_yaml_semantic_or_mcp(text: str, target_rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"\b(?:tables|logical_tables|verified_queries|semantic_model)\s*:", text, re.IGNORECASE):
        for m in _PII_COL_RE.finditer(text):
            ln = line_number_for_offset(text, m.start())
            if not re.search(r"masking_policy|masked\s*:\s*true", text, re.IGNORECASE):
                findings.append(
                    make_finding(
                        "SNW007",
                        target_rel,
                        f"Cortex Analyst semantic model exposes potentially unmasked PII column '{m.group(1)}'.",
                        line=ln,
                        evidence=line_snippet(text, ln),
                    )
                )
                break
        if not re.search(r"row_access_policy", text, re.IGNORECASE):
            findings.append(
                make_finding(
                    "SNW008",
                    target_rel,
                    "Cortex Analyst semantic model does not declare a row_access_policy.",
                    line=1,
                )
            )
    openapi_doc = bool(re.search(r"(?m)^(?:openapi|swagger)\s*:", text))
    snowflake_specific = bool(re.search(r"(?i)SNOWFLAKE|CORTEX|RESTRICTED_SESSION_SCOPE", text))
    if openapi_doc and not snowflake_specific:
        pass
    elif re.search(r"(?m)^\s*(?:mcp_server|snowflake_mcp)\s*:", text, re.IGNORECASE) or (
        re.search(r"(?m)^\s*tools\s*:", text, re.IGNORECASE) and _SNOWFLAKE_YAML_HINT_RE.search(text)
    ):
        if not re.search(r"restricted_session_scope|session_scope", text, re.IGNORECASE):
            findings.append(
                make_finding(
                    "SNW004",
                    target_rel,
                    "Snowflake Managed MCP YAML specification omits restricted_session_scope (RSS).",
                    line=1,
                )
            )
        for m in re.finditer(r'''role\s*:\s*['"]?(ACCOUNTADMIN|SECURITYADMIN|SYSADMIN|PUBLIC)['"]?''', text, re.IGNORECASE):
            ln = line_number_for_offset(text, m.start())
            findings.append(
                make_finding(
                    "SNW006",
                    target_rel,
                    f"Managed MCP YAML spec uses overly broad role '{m.group(1)}'.",
                    line=ln,
                    evidence=line_snippet(text, ln),
                )
            )
    return findings


def _scan_json_export(data: Any, target_rel: str) -> list[Finding]:
    """Audit Snowflake ACCOUNT_USAGE, Trust Center, Cortex, or MCP JSON dumps."""
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []

    params = data.get("account_parameters") or data.get("parameters") or {}
    if isinstance(params, dict):
        if not params.get("NETWORK_POLICY") and "NETWORK_POLICY" in params:
            findings.append(
                make_finding("SNW003", target_rel, "Account-level NETWORK_POLICY is unset.")
            )
        if str(params.get("CORTEX_ENABLED_CROSS_REGION", "")).upper() == "ANY_REGION":
            findings.append(
                make_finding("SNW009", target_rel, "Account parameter CORTEX_ENABLED_CROSS_REGION is set to ANY_REGION.")
            )
        if params.get("REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION") is False:
            findings.append(
                make_finding("SNW025", target_rel, "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION is FALSE.")
            )
        if params.get("PREVENT_UNLOAD_TO_INLINE_URL") is False:
            findings.append(
                make_finding("SNW025", target_rel, "PREVENT_UNLOAD_TO_INLINE_URL is FALSE.")
            )
        if params.get("PERIODIC_DATA_REKEYING") is False:
            findings.append(
                make_finding("SNW026", target_rel, "PERIODIC_DATA_REKEYING is FALSE.")
            )
        if params.get("DISABLE_USER_PRIVILEGE_GRANTS_TO_PUBLIC") is False:
            findings.append(
                make_finding("SNW026", target_rel, "DISABLE_USER_PRIVILEGE_GRANTS_TO_PUBLIC is FALSE.")
            )

    users = data.get("users") or []
    now = datetime.now(timezone.utc)
    if isinstance(users, list):
        active_accountadmins: list[str] = []
        for u in users:
            if not isinstance(u, dict):
                continue
            uname = str(u.get("name") or u.get("login_name") or "unknown")
            disabled = bool(u.get("disabled", False))
            if disabled:
                continue
            roles = {str(r).upper() for r in (u.get("roles") or [])}
            default_role = str(u.get("default_role") or "").upper()
            if default_role:
                roles.add(default_role)
            is_priv = bool(roles & _PRIVILEGED_ROLES)
            if "ACCOUNTADMIN" in roles:
                active_accountadmins.append(uname)
            has_mfa = u.get("has_mfa")
            ext_duo = u.get("ext_authn_duo")
            if is_priv and (has_mfa is False or ext_duo is False):
                findings.append(
                    make_finding("SNW002", target_rel, f"Privileged user '{uname}' does not have MFA enabled.", evidence=f"user={uname}, roles={sorted(roles)}")
                )
            utype = str(u.get("type") or "").upper()
            is_svc = utype == "SERVICE" or bool(_SERVICE_USER_RE.search(uname))
            if is_svc and u.get("has_password") is True and not u.get("has_rsa_public_key"):
                findings.append(
                    make_finding("SNW016", target_rel, f"Service/AI user '{uname}' uses password auth without RSA key-pair.", evidence=f"user={uname}")
                )
            last_login = u.get("last_success_login")
            if is_priv and isinstance(last_login, str) and last_login:
                try:
                    dt = datetime.fromisoformat(last_login.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if now - dt > timedelta(days=90):
                        findings.append(
                            make_finding("SNW027", target_rel, f"Privileged user '{uname}' has not logged in for >90 days (last: {last_login}).", evidence=f"user={uname}")
                        )
                except ValueError:
                    pass
        if len(active_accountadmins) > 2:
            findings.append(
                make_finding(
                    "SNW001",
                    target_rel,
                    f"ACCOUNTADMIN sprawl: {len(active_accountadmins)} active users hold ACCOUNTADMIN ({', '.join(active_accountadmins[:5])}).",
                    evidence=f"count={len(active_accountadmins)}",
                )
            )

    net_policies = data.get("network_policies") or []
    if isinstance(net_policies, list):
        for np in net_policies:
            if not isinstance(np, dict):
                continue
            allowed = np.get("allowed_ip_list") or []
            if isinstance(allowed, str):
                allowed = [x.strip() for x in allowed.split(",")]
            if any(ip in ("0.0.0.0/0", "::/0") for ip in allowed):
                findings.append(
                    make_finding("SNW003", target_rel, f"Network policy '{np.get('name', 'unknown')}' allows 0.0.0.0/0 or ::/0.")
                )

    mcp_servers = data.get("mcp_servers") or []
    if isinstance(mcp_servers, list):
        for srv in mcp_servers:
            if not isinstance(srv, dict):
                continue
            sname = str(srv.get("name", "unknown"))
            if not srv.get("restricted_session_scope"):
                findings.append(
                    make_finding("SNW004", target_rel, f"Managed MCP Server '{sname}' does not enforce Restricted Session Scopes (RSS).")
                )
            role = str(srv.get("role", "")).upper()
            tools = srv.get("tools") or []
            if role in ("ACCOUNTADMIN", "SYSADMIN", "PUBLIC") or "*" in tools:
                findings.append(
                    make_finding("SNW006", target_rel, f"Managed MCP Server '{sname}' has overly broad role '{role}' or wildcard tools.")
                )

    ai_roles = data.get("ai_roles") or data.get("cortex_roles") or []
    if isinstance(ai_roles, list):
        for r in ai_roles:
            if isinstance(r, dict) and not r.get("restricted_session_scope"):
                findings.append(
                    make_finding("SNW004", target_rel, f"AI/Cortex role '{r.get('name', 'unknown')}' lacks Restricted Session Scopes (RSS).")
                )

    trust_center = data.get("trust_center") or {}
    if isinstance(trust_center, dict):
        for pkg in trust_center.get("scanner_packages") or []:
            if isinstance(pkg, dict) and str(pkg.get("state", "")).upper() == "DISABLED":
                findings.append(
                    make_finding("SNW014", target_rel, f"Trust Center scanner package '{pkg.get('name', 'unknown')}' is DISABLED.")
                )
        open_crit = [
            f for f in (trust_center.get("findings") or [])
            if isinstance(f, dict)
            and str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
            and str(f.get("status", "OPEN")).upper() == "OPEN"
        ]
        if open_crit:
            findings.append(
                make_finding("SNW015", target_rel, f"Trust Center reports {len(open_crit)} unresolved critical/high finding(s).")
            )

    return findings


def scan_snowflake(target: str | Path) -> ScanResult:
    """Run the Snowflake AI & Security Posture Auditor on a file or directory."""
    result = ScanResult(subcommand="snowflake", target=str(target), scanners_run=["snowflake"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if path.suffix.lower() not in SNOWFLAKE_EXTS:
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_snowflake_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        ext = path.suffix.lower()
        if ext in (".sql", ".tf", ".tfvars"):
            result.findings.extend(_scan_sql_or_tf(text, rel))
        elif ext in (".yml", ".yaml"):
            result.findings.extend(_scan_yaml_semantic_or_mcp(text, rel))
        elif ext == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            result.findings.extend(_scan_json_export(parsed, rel))

    result.findings = deduplicate_findings(result.findings)
    return result
