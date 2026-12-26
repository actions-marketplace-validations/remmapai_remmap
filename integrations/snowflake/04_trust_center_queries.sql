-- ============================================================================
-- RemMap Trust Center-Compatible SQL Detection Queries
-- File: 04_trust_center_queries.sql
-- ============================================================================

USE DATABASE SECURITY_LAKE;
USE SCHEMA REMMAP;

-- Detection 1: Critical AI / MCP / Snowflake findings in the last 24 hours
SELECT
    EVENT_TIME,
    RULE_ID,
    SCANNER,
    SEVERITY,
    TITLE,
    RESOURCE_NAME,
    RAW_OCSF:remediation:desc::VARCHAR AS REMEDIATION
FROM REMMAP_OCSF_FINDINGS
WHERE SEVERITY_ID >= 4
  AND EVENT_TIME >= DATEADD('hour', -24, CURRENT_TIMESTAMP())
ORDER BY SEVERITY_ID DESC, EVENT_TIME DESC;

-- Detection 2: AI/MCP roles missing Restricted Session Scopes (SNW004) or broad MCP grants (SNW006)
SELECT
    EVENT_TIME,
    RULE_ID,
    TITLE,
    RESOURCE_NAME,
    RAW_OCSF:finding:desc::VARCHAR AS DETAIL
FROM REMMAP_OCSF_FINDINGS
WHERE RULE_ID IN ('SNW004', 'SNW006', 'SNW007')
  AND EVENT_TIME >= DATEADD('day', -7, CURRENT_TIMESTAMP())
ORDER BY EVENT_TIME DESC;

-- Detection 3: Live Snowflake ACCOUNT_USAGE check for privileged users without MFA
-- (Run with SECURITYADMIN or ACCOUNT_USAGE viewer role)
/*
SELECT
    NAME AS USER_NAME,
    DEFAULT_ROLE,
    HAS_PASSWORD,
    EXT_AUTHN_DUO,
    LAST_SUCCESS_LOGIN
FROM SNOWFLAKE.ACCOUNT_USAGE.USERS
WHERE DELETED_ON IS NULL
  AND DISABLED = FALSE
  AND HAS_PASSWORD = TRUE
  AND COALESCE(EXT_AUTHN_DUO, FALSE) = FALSE
  AND UPPER(COALESCE(DEFAULT_ROLE, '')) IN ('ACCOUNTADMIN', 'SECURITYADMIN', 'SYSADMIN');
*/

-- Detection 4: Live Snowflake ACCOUNT_USAGE check for active ACCOUNTADMIN sprawl (>2 users)
/*
SELECT
    GRANTEE_NAME AS USER_NAME,
    GRANTED_BY,
    CREATED_ON
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS
WHERE DELETED_ON IS NULL
  AND ROLE = 'ACCOUNTADMIN'
ORDER BY CREATED_ON DESC;
*/
