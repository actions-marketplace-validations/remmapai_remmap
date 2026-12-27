"""Copy-paste host log-agent handoff snippets for 'remmap watch'.

RemMap writes events locally (OCSF 1.3.0 + OTel GenAI JSONL or local syslog)
and leaves remote forwarding to the log agent already on the host.
Handoff configs always use an absolute path because most agents do not expand
'~' and often run as a service account.
"""

from __future__ import annotations

from pathlib import Path

AGENTS = (
    "splunk",
    "elastic",
    "fluentbit",
    "wazuh",
    "datadog",
    "otel",
    "sentinel",
    "opensearch",
    "snowflake",
)


def resolve_handoff_path(ocsf_path: str) -> str:
    return str(Path(ocsf_path).expanduser().resolve())


def render_handoff_snippet(agent: str, ocsf_path: str) -> str:
    a = agent.lower()
    path = resolve_handoff_path(ocsf_path)
    if a == "splunk":
        monitor = path.replace("\\", "/")
        return f"""# Splunk Universal Forwarder — inputs.conf
# Use the absolute path. Splunk does not expand '~'.
[monitor://{monitor}]
disabled = false
sourcetype = remmap:ocsf:json
index = ai_security
crcSalt = <SOURCE>
recursive = false
followTail = 0
"""
    if a == "elastic":
        return f"""# Elastic Agent / Filebeat — filebeat.yml
filebeat.inputs:
  - type: filestream
    id: remmap-watch-ocsf
    enabled: true
    paths:
      - {path}
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
          overwrite_keys: true
    fields:
      event.dataset: remmap.watch
      event.module: remmap
processors:
  - add_host_metadata: ~
output.elasticsearch:
  hosts: ["https://elasticsearch:9200"]
  index: "remmap-ocsf-%{{+yyyy.MM.dd}}"
"""
    if a == "fluentbit":
        return f"""# Fluent Bit — fluent-bit.conf
[SERVICE]
    Flush             5
    Log_Level         info

[INPUT]
    Name              tail
    Path              {path}
    Tag               remmap.ai.ocsf
    Parser            json
    Refresh_Interval  5
    Read_from_Head    Off
    Skip_Long_Lines   On

[OUTPUT]
    Name              stdout
    Match             remmap.ai.ocsf
    Format            json_lines
"""
    if a == "wazuh":
        return f"""<!-- Wazuh Agent — ossec.conf fragment -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>{path}</location>
  </localfile>
</ossec_config>
"""
    if a == "datadog":
        return f"""# Datadog Agent — conf.d/remmap.d/conf.yaml
logs:
  - type: file
    path: {path}
    service: remmap-watch
    source: ocsf
    sourcecategory: ai-security
"""
    if a == "otel":
        return f"""# OpenTelemetry Collector — filelog receiver
receivers:
  filelog/remmap:
    include:
      - {path}
    start_at: end
    operators:
      - type: json_parser
processors:
  resource:
    attributes:
      - key: service.name
        value: remmap-watch
        action: upsert
exporters:
  logging:
    verbosity: basic
service:
  pipelines:
    logs:
      receivers: [filelog/remmap]
      processors: [resource]
      exporters: [logging]
"""
    if a == "sentinel":
        return f"""# Microsoft Sentinel / Azure Monitor Agent
# Collect the local JSONL file with a custom text/JSON log table.
# Replace WORKSPACE_RESOURCE_ID with your Log Analytics workspace resource ID.
{{
  "properties": {{
    "dataSources": {{
      "logFiles": [
        {{
          "name": "remmapWatchOcsf",
          "streams": ["Custom-RemMapWatch_CL"],
          "filePatterns": ["{path}"],
          "format": "text"
        }}
      ]
    }},
    "destinations": {{
      "logAnalytics": [
        {{
          "workspaceResourceId": "WORKSPACE_RESOURCE_ID",
          "name": "la-destination"
        }}
      ]
    }},
    "dataFlows": [
      {{
        "streams": ["Custom-RemMapWatch_CL"],
        "destinations": ["la-destination"]
      }}
    ]
  }}
}}
"""
    if a == "opensearch":
        return f"""# OpenSearch Data Prepper — pipelines.yaml
remmap-watch:
  source:
    file:
      path: "{path}"
      record_type: "event"
      format: "json"
  sink:
    - opensearch:
        hosts: ["https://opensearch:9200"]
        index: "remmap-ocsf-ai"
"""
    if a == "snowflake":
        return f"""-- Snowflake ingest of local RemMap Watch OCSF JSONL
-- Create the table/stage first with integrations/snowflake/01_schema.sql
-- and integrations/snowflake/02_ingest_snowpipe.sql, then:
PUT file://{path} @REMMAP_OCSF_STAGE AUTO_COMPRESS=TRUE OVERWRITE=FALSE;
COPY INTO REMMAP_OCSF_FINDINGS
  FROM @REMMAP_OCSF_STAGE
  FILE_FORMAT=(TYPE=JSON)
  MATCH_BY_COLUMN_NAME=CASE_INSENSITIVE;
"""
    raise ValueError(f"Unknown agent '{agent}'. Choose from: {', '.join(AGENTS)}, all")


def render_all_handoffs(ocsf_path: str) -> str:
    blocks = [render_handoff_snippet(a, ocsf_path).rstrip() for a in AGENTS]
    return "\n\n".join(blocks) + "\n"
