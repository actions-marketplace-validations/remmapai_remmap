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
