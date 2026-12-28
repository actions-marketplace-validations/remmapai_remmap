# RemMap SIEM & Host Log-Agent Handoff Templates

`remmap watch` writes AI and agent events locally as **OCSF 1.3.0 + OTel GenAI JSONL**. RemMap does not forward logs remotely.

Most host agents do **not** expand `~` and often run as a service account. Generate configs with the real absolute output path:

```bash
remmap watch status
remmap watch handoff --agent all
remmap watch handoff --agent splunk
```

The files in this directory are syntax templates. Replace `ABSOLUTE_OCSF_JSONL_PATH` with the path printed by `remmap watch status`, or use `remmap watch handoff` which fills that path in.

| File | Agent |
|---|---|
| `splunk-inputs.conf` | Splunk Universal Forwarder (`inputs.conf`; pair with `props.conf` `INDEXED_EXTRACTIONS = JSON`) |
| `filebeat.yml` | Elastic Agent / Filebeat |
| `fluent-bit.yaml` | Fluent Bit (YAML configuration) |
| `wazuh-ossec.xml` | Wazuh Agent |
| `datadog-conf.yaml` | Datadog Agent |
| `otel-collector.yaml` | OpenTelemetry Collector |
| `../snowflake/` | Snowflake SQL pack |

## Elastic Common Schema (ECS 8.11.0) JSONL

RemMap supports native Elastic Common Schema 8.11.0 JSONL output for both CI scans and local `remmap watch` host capture (local files only; no built-in remote forwarding):

```bash
# One-shot repository scan -> ECS JSONL
remmap scan . --format ecs --output remmap-ecs.jsonl

# Optional local watch output -> ECS JSONL alongside OCSF 1.3.0
remmap watch config --ecs-path ~/.remmap/watch-ecs.jsonl
remmap watch --once
```
