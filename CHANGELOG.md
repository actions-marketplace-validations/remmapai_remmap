# Changelog

## 0.4.0 - 2026-12-27

### Added

- `remmap doctor` is the zero-config entry point for local security and optimization discovery.
- `remmap optimize`, `remmap runtime`, `remmap fix`, `remmap init`, and `remmap optimize --ai`.
- Optional `remmap watch` host event capture, off by default, writing local OCSF JSONL or local syslog.
- `HOK001` detects agent hook scripts that interpolate an MCP server name, hook stdin, or tool input into a shell command.

### Changed

- `remmap scan` and the GitHub Action stay security-only. Optimization findings are reported by `optimize` and `doctor`.
- `OPT-PROMPT-001` applies to always-loaded instruction files, not on-demand `SKILL.md` files.
- `OPT-MCP-006` reports explicitly open schemas and unbounded command or query strings.
- Skill and MCP rules ignore documented anti-patterns, defensive pipe-to-shell warnings, placeholder secrets, and scheduling examples.
- Optimize rules focus on always-loaded prompt bloat, duplicate or contradictory instructions, MCP schema size, cache-prefix breakage, unbounded tool output, and missing loop or timeout caps.

## 0.3.0 - 2026-12-27

### Added

- remmap a2a audits A2A Agent Cards and multi-agent manifests (A2A001-A2A010), including A2A v1 cards that publish endpoints in supportedInterfaces and bind authentication with securityRequirements.
- remmap gateway audits LiteLLM-style LLM gateway and router configs (GWY001-GWY006) for hardcoded credentials, disabled TLS verification, explicitly empty proxy authentication, cleartext upstreams, wildcard CORS, and prompt logging without redaction.
- remmap guardrails audits NeMo Guardrails-style configs (GRD001-GRD003) for explicitly empty input or output rail flows, an empty rails section, and prompt-injection detection set to false.
- The unified remmap scan pass and the GitHub Action subcommand input run the new scanners.
- remmap guardrails also audits cloud provider guardrail configuration (GRD004-GRD010): Amazon Bedrock Guardrails in Terraform and CloudFormation, Google Cloud Model Armor templates and floor settings in Terraform and JSON/YAML exports, and Azure AI content filter policies in Terraform, Bicep, and ARM. It reports prompt attack filters that are not enforced on input, content filters disabled on both input and output, sensitive information filters that take no action, Model Armor prompt injection and jailbreak filters set to DISABLED, Model Armor inspect-only or disabled enforcement, and Azure AI content filters that are disabled or annotate only. Values supplied through variables, references, or conditional expressions are treated as unresolved and are not reported.

### Improved

- Findings now carry their MITRE ATLAS technique IDs.
- map_framework ranks direct rule-ID matches ahead of framework-tag matches before the result cap, so a specific rule is not pushed out by newer rules that share a framework tag.
- Gateway checks ignore environment references, documentation placeholders, short demo sk- tokens, and demo database passwords, and skip test, fixture, and workflow paths.
- Cleartext HTTP to a single-label service name or an internal DNS suffix is treated as local for gateway upstreams.
- Guardrails checks no longer treat dialog-only, tool-call, or nested provider settings as missing input or output rails.
