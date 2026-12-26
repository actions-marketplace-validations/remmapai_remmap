-- ============================================================================
-- RemMap OCSF 1.3.0 Ingestion: File Format, Stage, COPY INTO & Snowpipe
-- File: 02_ingest_snowpipe.sql
-- ============================================================================

USE DATABASE SECURITY_LAKE;
USE SCHEMA REMMAP;

CREATE FILE FORMAT IF NOT EXISTS REMMAP_OCSF_JSONL_FMT
    TYPE = 'JSON'
    STRIP_OUTER_ARRAY = FALSE
    IGNORE_UTF8_ERRORS = FALSE
    COMPRESSION = 'AUTO';

-- Internal stage for direct PUT / CI upload (zero external cloud setup required)
CREATE STAGE IF NOT EXISTS REMMAP_OCSF_INTERNAL_STAGE
    FILE_FORMAT = REMMAP_OCSF_JSONL_FMT
    ENCRYPTION = (TYPE = 'SNOWFLAKE_SSE');

-- Example 1: Batch load from internal stage after running:
--   remmap scan . --format ocsf --output findings.ocsf.jsonl
--   snow stage copy findings.ocsf.jsonl @SECURITY_LAKE.REMMAP.REMMAP_OCSF_INTERNAL_STAGE
COPY INTO REMMAP_OCSF_FINDINGS (
    SOURCE_FILE,
    EVENT_TIME,
    FINDING_UID,
    CLASS_UID,
    CATEGORY_UID,
    ACTIVITY_ID,
    SEVERITY_ID,
    SEVERITY,
    STATUS,
    RULE_ID,
    SCANNER,
    TITLE,
    RESOURCE_NAME,
    OWASP_AGENTIC,
    OWASP_MCP,
    CWE_IDS,
    RAW_OCSF
)
FROM (
    SELECT
        METADATA$FILENAME::VARCHAR,
        TRY_TO_TIMESTAMP_NTZ($1:time_dt::VARCHAR),
        $1:finding:uid::VARCHAR,
        $1:class_uid::NUMBER,
        $1:category_uid::NUMBER,
        $1:activity_id::NUMBER,
        $1:severity_id::NUMBER,
        $1:severity::VARCHAR,
        $1:status::VARCHAR,
        $1:analytic:uid::VARCHAR,
        $1:unmapped:scanner::VARCHAR,
        $1:finding:title::VARCHAR,
        $1:resources[0]:name::VARCHAR,
        $1:unmapped:owasp_agentic::ARRAY,
        $1:unmapped:owasp_mcp::ARRAY,
        $1:unmapped:cwe::ARRAY,
        $1
    FROM @REMMAP_OCSF_INTERNAL_STAGE
)
FILE_FORMAT = (FORMAT_NAME = REMMAP_OCSF_JSONL_FMT)
ON_ERROR = 'ABORT_STATEMENT';

-- Example 2: External Stage + Snowpipe Auto-Ingest Template
-- Replace <YOUR_STORAGE_INTEGRATION> and <YOUR_BUCKET_PREFIX> before enabling.
/*
CREATE STAGE IF NOT EXISTS REMMAP_OCSF_EXTERNAL_STAGE
    URL = 's3://<YOUR_BUCKET_PREFIX>/remmap-ocsf/'
    STORAGE_INTEGRATION = <YOUR_STORAGE_INTEGRATION>
    FILE_FORMAT = REMMAP_OCSF_JSONL_FMT;

CREATE PIPE IF NOT EXISTS REMMAP_OCSF_PIPE
    AUTO_INGEST = TRUE
AS
COPY INTO REMMAP_OCSF_FINDINGS (
    SOURCE_FILE, EVENT_TIME, FINDING_UID, CLASS_UID, CATEGORY_UID, ACTIVITY_ID,
    SEVERITY_ID, SEVERITY, STATUS, RULE_ID, SCANNER, TITLE, RESOURCE_NAME,
    OWASP_AGENTIC, OWASP_MCP, CWE_IDS, RAW_OCSF
)
FROM (
    SELECT
        METADATA$FILENAME::VARCHAR,
        TRY_TO_TIMESTAMP_NTZ($1:time_dt::VARCHAR),
        $1:finding:uid::VARCHAR,
        $1:class_uid::NUMBER,
        $1:category_uid::NUMBER,
        $1:activity_id::NUMBER,
        $1:severity_id::NUMBER,
        $1:severity::VARCHAR,
        $1:status::VARCHAR,
        $1:analytic:uid::VARCHAR,
        $1:unmapped:scanner::VARCHAR,
        $1:finding:title::VARCHAR,
        $1:resources[0]:name::VARCHAR,
        $1:unmapped:owasp_agentic::ARRAY,
        $1:unmapped:owasp_mcp::ARRAY,
        $1:unmapped:cwe::ARRAY,
        $1
    FROM @REMMAP_OCSF_EXTERNAL_STAGE
)
FILE_FORMAT = (FORMAT_NAME = REMMAP_OCSF_JSONL_FMT);
*/
