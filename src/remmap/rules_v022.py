"""v0.22.0 scanner rules and OWASP Agentic AI Top 10 / EU AI Act metadata enrichment."""

from __future__ import annotations

from dataclasses import replace

from remmap.models import RuleMetadata, Severity

OWASP_AGENTIC_TOP10: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

EU_AI_ACT_ARTICLES: dict[str, str] = {
    "Art. 9": "Risk Management System",
    "Art. 10": "Data and Data Governance",
    "Art. 11": "Technical Documentation",
    "Art. 12": "Record-Keeping and Logging",
    "Art. 13": "Transparency and Provision of Information",
    "Art. 14": "Human Oversight",
    "Art. 15": "Accuracy, Robustness and Cybersecurity",
}

V022_RULES: dict[str, RuleMetadata] = {
    "BGP025": RuleMetadata(
        rule_id="BGP025",
        scanner="bgp",
        title="Missing BGPsec (RFC 8205) or ASPA path-validation configuration",
        description=(
            "Router has eBGP peers configured without BGPsec (RFC 8205) or ASPA "
            "path-validation directives. While RPKI ROAs protect origin validation, "
            "path-level validation mitigates AS-path spoofing and route leaks."
        ),
        severity=Severity.INFO,
        remediation=(
            "Adopt RPKI ASPA verification or RFC 8205 BGPsec where supported by peers "
            "and routing software, alongside strict RFC 9234 roles and prefix filters."
        ),
        cwe=("CWE-345",),
        eu_ai_act=("Art. 15",),
    ),
    "MDL038": RuleMetadata(
        rule_id="MDL038",
        scanner="model",
        title="Hugging Face trust_remote_code=True Remote Code Execution Risk",
        description=(
            "Python code invokes a Hugging Face loader (from_pretrained, load_dataset, "
            "or pipeline) with trust_remote_code=True, allowing arbitrary Python code "
            "from a remote model repository to execute at load time."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Remove trust_remote_code=True or pin to a verified 40-character commit SHA "
            "after auditing all custom modeling Python files in the repository."
        ),
        cwe=("CWE-94", "CWE-829"),
        owasp_agentic=("ASI04", "ASI05"),
        mitre_atlas=("AML.T0010",),
        eu_ai_act=("Art. 15",),
    ),
    "MDL039": RuleMetadata(
        rule_id="MDL039",
        scanner="model",
        title="Unpinned Hugging Face from_pretrained() Without Commit SHA revision=",
        description=(
            "Python code loads a remote Hugging Face Hub model via from_pretrained() "
            "without pinning revision= to an immutable 40-character Git commit SHA, "
            "exposing builds to silent upstream weight or config tampering."
        ),
        severity=Severity.MEDIUM,
        remediation=(
            "Pass revision='<40-char-commit-sha>' to from_pretrained() so model weights "
            "and tokenizer configs are reproducibly pinned."
        ),
        cwe=("CWE-829", "CWE-494"),
        owasp_agentic=("ASI04",),
        mitre_atlas=("AML.T0010",),
        eu_ai_act=("Art. 15", "Art. 11"),
    ),
    "MDL040": RuleMetadata(
        rule_id="MDL040",
        scanner="model",
        title="Insecure torch.load() Without weights_only=True",
        description=(
            "Python code calls torch.load() with weights_only=False or without "
            "explicitly setting weights_only=True, permitting arbitrary Python code "
            "execution during pickle deserialization of untrusted checkpoints."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Pass weights_only=True to torch.load(), or migrate model weights to "
            "SafeTensors (.safetensors)."
        ),
        cwe=("CWE-502",),
        owasp_agentic=("ASI04", "ASI05"),
        mitre_atlas=("AML.T0010",),
        eu_ai_act=("Art. 15",),
    ),
}

_SCANNER_OWASP_AGENTIC_DEFAULTS: dict[str, tuple[str, ...]] = {
    "mcp": ("ASI02", "ASI04"),
    "mcp_auth": ("ASI03", "ASI07"),
    "xmcp": ("ASI07", "ASI02"),
    "mcp_conformance": ("ASI02", "ASI07"),
    "mcp_monitor": ("ASI04", "ASI08"),
    "model": ("ASI04",),
    "skill": ("ASI01", "ASI04"),
    "hooks": ("ASI02", "ASI05"),
    "a2a": ("ASI07",),
    "gateway": ("ASI03", "ASI08"),
    "guardrails": ("ASI01", "ASI02"),
    "trace": ("ASI01", "ASI06"),
    "redteam": ("ASI01", "ASI05"),
    "runtime": ("ASI05", "ASI10"),
    "deps": ("ASI04",),
    "sbom": ("ASI04",),
    "secrets": ("ASI03",),
}

_RULE_OWASP_AGENTIC_OVERRIDES: dict[str, tuple[str, ...]] = {
    "MDL011": ("ASI04", "ASI05"),
    "MDL012": ("ASI04", "ASI05"),
    "MDL013": ("ASI04", "ASI05"),
    "MDL014": ("ASI04", "ASI05"),
    "MDL018": ("ASI04", "ASI05"),
    "MDL020": ("ASI04", "ASI05"),
    "MDL021": ("ASI04", "ASI05"),
    "MDL025": ("ASI04", "ASI05"),
    "MDL033": ("ASI04", "ASI05"),
    "MDL034": ("ASI04", "ASI05"),
    "MDL037": ("ASI01", "ASI04"),
}

_SCANNER_EU_AI_ACT_DEFAULTS: dict[str, tuple[str, ...]] = {
    "mcp": ("Art. 14", "Art. 15"),
    "mcp_auth": ("Art. 15",),
    "xmcp": ("Art. 15",),
    "mcp_conformance": ("Art. 15",),
    "mcp_monitor": ("Art. 12", "Art. 15"),
    "model": ("Art. 15",),
    "skill": ("Art. 15",),
    "hooks": ("Art. 14", "Art. 15"),
    "a2a": ("Art. 15",),
    "gateway": ("Art. 12", "Art. 15"),
    "guardrails": ("Art. 14", "Art. 15"),
    "trace": ("Art. 12", "Art. 15"),
    "telemetry": ("Art. 12", "Art. 13"),
    "redteam": ("Art. 9", "Art. 15"),
    "runtime": ("Art. 12", "Art. 14"),
    "deps": ("Art. 15",),
    "sbom": ("Art. 11", "Art. 15"),
    "license": ("Art. 11",),
    "secrets": ("Art. 15",),
    "network": ("Art. 15",),
    "bgp": ("Art. 15",),
    "rpki": ("Art. 15",),
    "firewall": ("Art. 15",),
    "dns": ("Art. 15",),
    "dnssec": ("Art. 15",),
    "tls": ("Art. 15",),
    "dmarc": ("Art. 15",),
    "infra": ("Art. 15",),
    "iam": ("Art. 15",),
    "k8s_iac": ("Art. 15",),
    "ci": ("Art. 15",),
    "container": ("Art. 15",),
    "api": ("Art. 15",),
    "snowflake": ("Art. 10", "Art. 15"),
    "site": ("Art. 13", "Art. 15"),
    "llms": ("Art. 13",),
    "schema": ("Art. 13",),
    "crawl_log": ("Art. 12",),
    "compliance": ("Art. 9", "Art. 11"),
    "triage": ("Art. 12",),
    "optimize": ("Art. 15",),
}


def enrich_compliance_metadata(rules: dict[str, RuleMetadata]) -> None:
    """Populate missing OWASP Agentic Top 10 and EU AI Act metadata on rules in-place."""
    for rid, meta in list(rules.items()):
        new_owasp = meta.owasp_agentic
        if not new_owasp:
            if rid in _RULE_OWASP_AGENTIC_OVERRIDES:
                new_owasp = _RULE_OWASP_AGENTIC_OVERRIDES[rid]
            elif meta.scanner in _SCANNER_OWASP_AGENTIC_DEFAULTS:
                new_owasp = _SCANNER_OWASP_AGENTIC_DEFAULTS[meta.scanner]

        new_eu = meta.eu_ai_act
        if not new_eu and meta.scanner in _SCANNER_EU_AI_ACT_DEFAULTS:
            new_eu = _SCANNER_EU_AI_ACT_DEFAULTS[meta.scanner]

        if new_owasp != meta.owasp_agentic or new_eu != meta.eu_ai_act:
            rules[rid] = replace(meta, owasp_agentic=new_owasp, eu_ai_act=new_eu)
