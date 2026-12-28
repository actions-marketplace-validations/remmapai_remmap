"""Copy-paste host log-agent handoff snippets for 'remmap watch'.

RemMap writes events locally (OCSF 1.3.0 + OTel GenAI JSONL or local syslog)
and leaves remote forwarding to the log agent already on the host.
Handoff configs always use an absolute path because most agents do not expand
'~' and often run as a service account.
"""

from __future__ import annotations

import json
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


def _snowflake_put_uri(path: str) -> str:
    resolved = Path(path)
    posix = resolved.as_posix()
    if posix.startswith("/"):
        return f"file://{posix}"
    # Windows: file://C:/path/file.jsonl
    return "file://" + posix.replace("\\", "/")


def render_handoff_snippet(agent: str, ocsf_path: str) -> str:
    a = agent.lower()
    path = resolve_handoff_path(ocsf_path)
    if a == "splunk":
        monitor = path.replace("\\", "/")
        stanza = monitor if monitor.startswith("/") else f"/{monitor}"
        return f"""# Splunk Universal Forwarder — inputs.conf + props.conf
# Use the absolute path. Splunk does not expand '~'.
# inputs.conf monitor paths that start at root need three slashes: [monitor:///absolute/path]
[monitor://{stanza}]
disabled = false
sourcetype = remmap:ocsf:json
index = ai_security
crcSalt = <SOURCE>
recursive = false
followTail = 0

# props.conf — INDEXED_EXTRACTIONS belongs here, not in inputs.conf.
# Do not also set KV_MODE = json for this sourcetype.
[remmap:ocsf:json]
INDEXED_EXTRACTIONS = JSON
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
        # YAML configuration (Fluent Bit 3.2+). Classic fluent-bit.conf rejects a
        # [PARSER] section in the main file, and YAML configs are detected by the
        # .yaml/.yml file extension, so the snippet names fluent-bit.yaml.
        return f"""# Fluent Bit - fluent-bit.yaml (YAML configuration, Fluent Bit 3.2+)
# Save as fluent-bit.yaml and start with: fluent-bit -c fluent-bit.yaml
# Self-contained: the json parser is defined inline in the top-level parsers section.
service:
  flush: 5
  log_level: info

parsers:
  - name: json
    format: json

pipeline:
  inputs:
    - name: tail
      path: {json.dumps(path)}
      tag: remmap.ai.ocsf
      parser: json
      refresh_interval: 5
      read_from_head: false
      skip_long_lines: true
  outputs:
    - name: stdout
      match: remmap.ai.ocsf
      format: json_lines
"""
    if a == "wazuh":
        return f"""<!-- Wazuh Agent — ossec.conf fragment -->
<!-- Merge this localfile block into the agent ossec.conf. log_format json
     is required for single-line JSON files. -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>{path}</location>
  </localfile>
</ossec_config>
"""
    if a == "datadog":
        return f"""# Datadog Agent — conf.d/remmap.d/conf.yaml
# Log collection also requires logs_enabled: true in datadog.yaml.
logs:
  - type: file
    path: {path}
    service: remmap-watch
    source: ocsf
    sourcecategory: ai-security
"""
    if a == "otel":
        return f"""# OpenTelemetry Collector — filelog receiver
# Collector v0.111.0+ uses the debug exporter; logging was removed.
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
  debug:
    verbosity: basic
service:
  pipelines:
    logs:
      receivers: [filelog/remmap]
      processors: [resource]
      exporters: [debug]
"""
    if a == "sentinel":
        return f"""# Microsoft Sentinel / Azure Monitor Agent data collection rule
# Custom JSON logs require flat, non-nested objects. RemMap Watch OCSF events
# are nested, so collect them as text lines and parse after ingest.
# Replace WORKSPACE_RESOURCE_ID with your Log Analytics workspace resource ID.
{{
  "properties": {{
    "streamDeclarations": {{
      "Custom-RemMapWatch_CL": {{
        "columns": [
          {{"name": "TimeGenerated", "type": "datetime"}},
          {{"name": "RawData", "type": "string"}},
          {{"name": "FilePath", "type": "string"}}
        ]
      }}
    }},
    "dataSources": {{
      "logFiles": [
        {{
          "name": "remmapWatchOcsf",
          "streams": ["Custom-RemMapWatch_CL"],
          "filePatterns": [{json.dumps(path)}],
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
        "destinations": ["la-destination"],
        "transformKql": "source",
        "outputStream": "Custom-RemMapWatch_CL"
      }}
    ]
  }}
}}
"""
    if a == "opensearch":
        return f"""# OpenSearch Data Prepper — pipelines.yaml
# tail: true continuously reads appended JSONL. codec ndjson parses one object per line.
remmap-watch:
  source:
    file:
      path: "{path}"
      record_type: "event"
      tail: true
      codec:
        ndjson:
  sink:
    - opensearch:
        hosts: ["https://opensearch:9200"]
        index: "remmap-ocsf-ai"
"""
    if a == "snowflake":
        put_uri = _snowflake_put_uri(path)
        quoted = f"'{put_uri}'" if (" " in put_uri or "$" in put_uri) else put_uri
        return f"""-- Snowflake ingest of local RemMap Watch OCSF JSONL
-- Create the table/stage first with integrations/snowflake/01_schema.sql
-- and integrations/snowflake/02_ingest_snowpipe.sql.
-- PUT requires a client that supports local file upload (SnowSQL / drivers), not a worksheet.
-- Watch events are Detection Findings (class_uid 2004); load the full event into RAW_OCSF.
PUT {quoted} @REMMAP_OCSF_INTERNAL_STAGE AUTO_COMPRESS=TRUE OVERWRITE=FALSE;
COPY INTO REMMAP_OCSF_FINDINGS (RAW_OCSF)
  FROM (
    SELECT $1
    FROM @REMMAP_OCSF_INTERNAL_STAGE
  )
  FILE_FORMAT = (FORMAT_NAME = REMMAP_OCSF_JSONL_FMT)
  ON_ERROR = 'ABORT_STATEMENT';
"""
    raise ValueError(f"Unknown agent '{agent}'. Choose from: {', '.join(AGENTS)}, all")


def render_all_handoffs(ocsf_path: str) -> str:
    blocks = [render_handoff_snippet(a, ocsf_path).rstrip() for a in AGENTS]
    return "\n\n".join(blocks) + "\n"
