# RemMap Snowflake Security Data Lake Pack

Ingest RemMap **OCSF 1.3.0 Security Findings** (`class_uid: 2001`) directly into Snowflake for SIEM-on-Snowflake posture tracking, OWASP Agentic Top 10 / MCP Top 10 rollups, and Trust Center-compatible detections.

## Quick Start

1. Generate OCSF 1.3.0 JSONL findings with RemMap:
   ```bash
   remmap scan . --format ocsf --output findings.ocsf.jsonl
   # Or audit Snowflake SQL/Terraform/ACCOUNT_USAGE exports specifically:
   remmap snowflake ./snowflake-infra --format ocsf --output snowflake.ocsf.jsonl
   ```

2. Run the SQL scripts in order inside Snowflake:
   - `01_schema.sql` — Creates `SECURITY_LAKE.REMMAP.REMMAP_OCSF_FINDINGS` with clustered projected columns + full `RAW_OCSF VARIANT`.
   - `02_ingest_snowpipe.sql` — Creates `REMMAP_OCSF_JSONL_FMT`, internal stage, `COPY INTO`, and Snowpipe auto-ingest template.
   - `03_posture_views.sql` — Creates severity, OWASP Agentic Top 10 (`ASI01`–`ASI10`), and OWASP MCP Top 10 (`MCP01`–`MCP10`) rollup views + Dynamic Table template.
   - `04_trust_center_queries.sql` — Ready-to-run Trust Center-compatible detection queries for critical AI/MCP/Snowflake posture gaps.
