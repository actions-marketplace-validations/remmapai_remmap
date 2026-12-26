-- ============================================================================
-- RemMap OCSF 1.3.0 Security Data Lake Schema for Snowflake
-- File: 01_schema.sql
-- ============================================================================

CREATE DATABASE IF NOT EXISTS SECURITY_LAKE;
CREATE SCHEMA IF NOT EXISTS SECURITY_LAKE.REMMAP;

USE DATABASE SECURITY_LAKE;
USE SCHEMA REMMAP;

CREATE TABLE IF NOT EXISTS REMMAP_OCSF_FINDINGS (
    INGESTED_AT      TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    SOURCE_FILE      VARCHAR(1024),
    EVENT_TIME       TIMESTAMP_NTZ,
    FINDING_UID      VARCHAR(64),
    CLASS_UID        NUMBER(10, 0),
    CATEGORY_UID     NUMBER(10, 0),
    ACTIVITY_ID      NUMBER(10, 0),
    SEVERITY_ID      NUMBER(3, 0),
    SEVERITY         VARCHAR(32),
    STATUS           VARCHAR(32),
    RULE_ID          VARCHAR(32),
    SCANNER          VARCHAR(64),
    TITLE            VARCHAR(512),
    RESOURCE_NAME    VARCHAR(1024),
    OWASP_AGENTIC    ARRAY,
    OWASP_MCP        ARRAY,
    CWE_IDS          ARRAY,
    RAW_OCSF         VARIANT NOT NULL
)
CLUSTER BY (TO_DATE(EVENT_TIME), SEVERITY_ID, SCANNER)
COMMENT = 'OCSF 1.3.0 Security Findings (class_uid=2001) emitted by RemMap CLI';
