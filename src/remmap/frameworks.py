"""Offline MITRE ATLAS <-> OWASP GenAI / Agentic / MCP Top 10 crosswalk and lookup."""

from __future__ import annotations

from typing import Any

from remmap.rules import RULES

FRAMEWORK_ENTRIES: list[dict[str, Any]] = [
    # --- OWASP Agentic Top 10 (ASI01 - ASI10) ---
    {
        "id": "ASI01",
        "framework": "OWASP Agentic Top 10",
        "name": "Agent Goal Hijack",
        "summary": "Adversarial inputs or untrusted instructions redirect an agent's objectives, plans, or tool calls.",
        "keywords": ["prompt injection", "goal hijack", "instruction override", "jailbreak", "skill", "indirect prompt"],
        "crosswalk": {"mitre_atlas": ["AML.T0051", "AML.T0054"], "owasp_llm": ["LLM01"], "owasp_mcp": ["MCP03", "MCP06"]},
    },
    {
        "id": "ASI02",
        "framework": "OWASP Agentic Top 10",
        "name": "Tool Misuse and Exploitation",
        "summary": "Agents invoke legitimate tools with unsafe parameters, excessive authority, or dynamic code execution.",
        "keywords": ["tool misuse", "code mode", "execute", "eval", "sandbox", "mcp", "ssrf", "snowflake", "over-privileged"],
        "crosswalk": {"mitre_atlas": ["AML.T0054", "AML.T0053"], "owasp_llm": ["LLM06"], "owasp_mcp": ["MCP02", "MCP05", "MCP06"]},
    },
    {
        "id": "ASI03",
        "framework": "OWASP Agentic Top 10",
        "name": "Identity and Privilege Abuse",
        "summary": "Inherited, shared, or over-scoped credentials allow agents to escalate privileges across systems.",
        "keywords": ["privilege", "token", "scope", "oauth", "rbac", "least privilege", "identity", "auth", "accountadmin"],
        "crosswalk": {"mitre_atlas": ["AML.T0054", "AML.T0040"], "owasp_llm": ["LLM06"], "owasp_mcp": ["MCP01", "MCP02", "MCP07"]},
    },
    {
        "id": "ASI04",
        "framework": "OWASP Agentic Top 10",
        "name": "Agentic Supply Chain Vulnerabilities",
        "summary": "Unpinned packages, untrusted skills, malicious MCP servers, or unsafe model artifacts compromise agents.",
        "keywords": ["supply chain", "pickle", "safetensors", "unpinned", "npx", "pip", "curl", "model", "dependency"],
        "crosswalk": {"mitre_atlas": ["AML.T0010", "AML.T0053"], "owasp_llm": ["LLM03"], "owasp_mcp": ["MCP04"]},
    },
    {
        "id": "ASI05",
        "framework": "OWASP Agentic Top 10",
        "name": "Unexpected Code Execution (RCE)",
        "summary": "Agents execute untrusted code, shell commands, or deserialized payloads without sandbox boundaries.",
        "keywords": ["rce", "code execution", "shell", "eval", "exec", "sandbox", "code mode", "deserialization", "pickle"],
        "crosswalk": {"mitre_atlas": ["AML.T0054", "AML.T0010"], "owasp_llm": ["LLM05"], "owasp_mcp": ["MCP05"]},
    },
    {
        "id": "ASI06",
        "framework": "OWASP Agentic Top 10",
        "name": "Memory and Context Poisoning / Data Exfiltration",
        "summary": "Sensitive credentials, PII, or context are leaked or poisoned across agent memory and external egress.",
        "keywords": ["exfiltration", "egress", "pii", "secret", "credential", "memory poisoning", "data leakage"],
        "crosswalk": {"mitre_atlas": ["AML.T0048", "AML.T0057", "AML.T0020"], "owasp_llm": ["LLM02", "LLM08"], "owasp_mcp": ["MCP01", "MCP06"]},
    },
    {
        "id": "ASI07",
        "framework": "OWASP Agentic Top 10",
        "name": "Insecure Inter-Agent Communication",
        "summary": "Unauthenticated, unencrypted, or unverified agent-to-agent and MCP transport channels.",
        "keywords": ["tls", "http", "cors", "origin", "a2a", "inter-agent", "transport", "webhook"],
        "crosswalk": {"mitre_atlas": ["AML.T0040"], "owasp_llm": ["LLM06"], "owasp_mcp": ["MCP07"]},
    },
    {
        "id": "ASI08",
        "framework": "OWASP Agentic Top 10",
        "name": "Cascading Failures and Resource Exhaustion",
        "summary": "Unbounded loops, missing timeouts, or unthrottled dynamic execution cause denial of service.",
        "keywords": ["dos", "timeout", "memory", "loop", "rate limit", "resource", "exhaustion", "unbounded"],
        "crosswalk": {"mitre_atlas": ["AML.T0029"], "owasp_llm": ["LLM10"], "owasp_mcp": ["MCP08"]},
    },
    {
        "id": "ASI09",
        "framework": "OWASP Agentic Top 10",
        "name": "Human-Agent Trust Exploitation",
        "summary": "Auto-approved destructive actions or deceptive tool descriptions bypass human confirmation.",
        "keywords": ["autoapprove", "approval", "human in the loop", "bypass", "confirmation", "trust"],
        "crosswalk": {"mitre_atlas": ["AML.T0051", "AML.T0053"], "owasp_llm": ["LLM06"], "owasp_mcp": ["MCP02", "MCP03"]},
    },
    {
        "id": "ASI10",
        "framework": "OWASP Agentic Top 10",
        "name": "Rogue Agents and Insufficient Auditability",
        "summary": "Missing telemetry, audit logs, or runtime guardrails allow rogue agent behavior to go undetected.",
        "keywords": ["audit", "logging", "trace", "telemetry", "monitoring", "rogue"],
        "crosswalk": {"mitre_atlas": ["AML.T0024"], "owasp_llm": ["LLM09"], "owasp_mcp": ["MCP08"]},
    },
    # --- OWASP MCP Top 10 (MCP01 - MCP08) ---
    {
        "id": "MCP01",
        "framework": "OWASP MCP Top 10",
        "name": "Token Mismanagement and Secret Exposure",
        "summary": "Hardcoded API keys, unencrypted tokens, or leaked credentials in MCP server configurations.",
        "keywords": ["secret", "token", "api key", "credential", "hardcoded", "env"],
        "crosswalk": {"mitre_atlas": ["AML.T0057"], "owasp_agentic": ["ASI03", "ASI06"], "owasp_llm": ["LLM02"]},
    },
    {
        "id": "MCP02",
        "framework": "OWASP MCP Top 10",
        "name": "Privilege Escalation via Scope Creep",
        "summary": "Overly permissive MCP tool scopes, wildcard autoApprove, or broad filesystem/API access.",
        "keywords": ["scope", "privilege", "autoapprove", "least privilege", "wildcard", "code mode", "filesystem"],
        "crosswalk": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI02", "ASI03"], "owasp_llm": ["LLM06"]},
    },
    {
        "id": "MCP03",
        "framework": "OWASP MCP Top 10",
        "name": "Tool Poisoning",
        "summary": "Malicious instructions embedded in MCP tool descriptions or metadata hijack agent behavior.",
        "keywords": ["tool poisoning", "description", "prompt injection", "hidden", "rug pull"],
        "crosswalk": {"mitre_atlas": ["AML.T0051", "AML.T0053"], "owasp_agentic": ["ASI01", "ASI09"], "owasp_llm": ["LLM01"]},
    },
    {
        "id": "MCP04",
        "framework": "OWASP MCP Top 10",
        "name": "Software Supply Chain Attacks and Tampering",
        "summary": "Unpinned npx/uvx/pip packages or untrusted remote MCP servers introduce malicious code.",
        "keywords": ["supply chain", "unpinned", "npx", "package", "tampering"],
        "crosswalk": {"mitre_atlas": ["AML.T0010", "AML.T0053"], "owasp_agentic": ["ASI04"], "owasp_llm": ["LLM03"]},
    },
    {
        "id": "MCP05",
        "framework": "OWASP MCP Top 10",
        "name": "Command Injection and Execution",
        "summary": "Shell command execution, unsandboxed dynamic code execution, or Code-Mode RCE inside MCP servers.",
        "keywords": ["command injection", "shell", "rce", "execute", "eval", "code mode", "sandbox", "egress", "timeout"],
        "crosswalk": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI02", "ASI05"], "owasp_llm": ["LLM05"]},
    },
    {
        "id": "MCP06",
        "framework": "OWASP MCP Top 10",
        "name": "Prompt Injection and Context Manipulation",
        "summary": "Untrusted data returned by MCP tools or executed via Code Mode manipulates downstream agent actions.",
        "keywords": ["prompt injection", "context", "ssrf", "egress", "sandbox", "code mode"],
        "crosswalk": {"mitre_atlas": ["AML.T0051", "AML.T0054"], "owasp_agentic": ["ASI01", "ASI02"], "owasp_llm": ["LLM01"]},
    },
    {
        "id": "MCP07",
        "framework": "OWASP MCP Top 10",
        "name": "Insufficient Authentication and Authorization",
        "summary": "Missing OAuth PKCE/state validation, wildcard CORS, plaintext HTTP, or disabled TLS verification.",
        "keywords": ["oauth", "pkce", "cors", "tls", "ssl", "auth", "origin", "scope"],
        "crosswalk": {"mitre_atlas": ["AML.T0040"], "owasp_agentic": ["ASI03", "ASI07"], "owasp_llm": ["LLM06"]},
    },
    {
        "id": "MCP08",
        "framework": "OWASP MCP Top 10",
        "name": "Lack of Auditability and Resource Controls",
        "summary": "Missing logging, tracing, rate limiting, or execution timeout/memory bounds on MCP servers.",
        "keywords": ["audit", "logging", "timeout", "memory", "dos", "resource"],
        "crosswalk": {"mitre_atlas": ["AML.T0029"], "owasp_agentic": ["ASI08", "ASI10"], "owasp_llm": ["LLM10"]},
    },
    # --- OWASP GenAI / LLM Top 10 ---
    {
        "id": "LLM01",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Prompt Injection",
        "summary": "Crafted prompts manipulate an LLM's behavior directly or indirectly via external content.",
        "keywords": ["prompt injection", "indirect", "jailbreak", "override"],
        "crosswalk": {"mitre_atlas": ["AML.T0051"], "owasp_agentic": ["ASI01"], "owasp_mcp": ["MCP03", "MCP06"]},
    },
    {
        "id": "LLM02",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Sensitive Information Disclosure",
        "summary": "LLMs or agent pipelines expose secrets, PII, or proprietary data in outputs or traces.",
        "keywords": ["pii", "secret", "data leakage", "disclosure", "credential"],
        "crosswalk": {"mitre_atlas": ["AML.T0057", "AML.T0024"], "owasp_agentic": ["ASI06"], "owasp_mcp": ["MCP01"]},
    },
    {
        "id": "LLM03",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Supply Chain",
        "summary": "Compromised models, datasets, pickle weights, or third-party agent plugins.",
        "keywords": ["supply chain", "pickle", "model", "weights", "gguf", "onnx", "safetensors"],
        "crosswalk": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04"], "owasp_mcp": ["MCP04"]},
    },
    {
        "id": "LLM05",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Improper Output Handling",
        "summary": "Model-generated code, SQL, or commands are executed without validation or sandboxing.",
        "keywords": ["output handling", "code execution", "eval", "exec", "sql injection", "xss", "code mode"],
        "crosswalk": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI05"], "owasp_mcp": ["MCP05"]},
    },
    {
        "id": "LLM06",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Excessive Agency",
        "summary": "Granting agents excessive functionality, permissions, or autonomy without human approval.",
        "keywords": ["excessive agency", "permissions", "scope", "autoapprove", "least privilege", "code mode"],
        "crosswalk": {"mitre_atlas": ["AML.T0054", "AML.T0053"], "owasp_agentic": ["ASI02", "ASI03", "ASI09"], "owasp_mcp": ["MCP02", "MCP07"]},
    },
    {
        "id": "LLM10",
        "framework": "OWASP Top 10 for LLM Applications",
        "name": "Unbounded Consumption",
        "summary": "Uncontrolled inference, tool recursion, or dynamic execution exhausts compute or budget.",
        "keywords": ["dos", "timeout", "memory", "unbounded", "loop", "rate limit"],
        "crosswalk": {"mitre_atlas": ["AML.T0029"], "owasp_agentic": ["ASI08"], "owasp_mcp": ["MCP08"]},
    },
    # --- MITRE ATLAS Techniques ---
    {
        "id": "AML.T0051",
        "framework": "MITRE ATLAS",
        "name": "LLM Prompt Injection",
        "summary": "Adversary crafts malicious inputs (direct or indirect) to hijack LLM/agent execution.",
        "keywords": ["prompt injection", "indirect", "tool poisoning", "skill", "override"],
        "crosswalk": {"owasp_agentic": ["ASI01", "ASI09"], "owasp_mcp": ["MCP03", "MCP06"], "owasp_llm": ["LLM01"]},
    },
    {
        "id": "AML.T0054",
        "framework": "MITRE ATLAS",
        "name": "LLM Jailbreak / Unsafe Tool & Code Execution",
        "summary": "Bypassing safety guardrails to trigger unauthorized tool calls, code execution, or privilege abuse.",
        "keywords": ["jailbreak", "code mode", "execute", "eval", "sandbox", "rce", "tool misuse", "privilege"],
        "crosswalk": {"owasp_agentic": ["ASI02", "ASI03", "ASI05"], "owasp_mcp": ["MCP02", "MCP05", "MCP06"], "owasp_llm": ["LLM05", "LLM06"]},
    },
    {
        "id": "AML.T0053",
        "framework": "MITRE ATLAS",
        "name": "LLM Plugin / MCP Tool Compromise",
        "summary": "Compromising or abusing external plugins, MCP servers, or agent skills connected to an LLM.",
        "keywords": ["plugin", "mcp", "tool poisoning", "supply chain", "skill"],
        "crosswalk": {"owasp_agentic": ["ASI02", "ASI04"], "owasp_mcp": ["MCP03", "MCP04"], "owasp_llm": ["LLM03", "LLM06"]},
    },
    {
        "id": "AML.T0010",
        "framework": "MITRE ATLAS",
        "name": "ML Supply Chain Compromise",
        "summary": "Tampering with ML models, weights, pickle files, or dependencies in the AI supply chain.",
        "keywords": ["supply chain", "pickle", "model", "artifact", "weights", "keras", "onnx", "huggingface"],
        "crosswalk": {"owasp_agentic": ["ASI04"], "owasp_mcp": ["MCP04"], "owasp_llm": ["LLM03"]},
    },
    {
        "id": "AML.T0020",
        "framework": "MITRE ATLAS",
        "name": "Poison Training Data",
        "summary": "Injecting malicious samples into training, fine-tuning, or RAG/memory corpora.",
        "keywords": ["poison", "training data", "rag", "memory"],
        "crosswalk": {"owasp_agentic": ["ASI06"], "owasp_llm": ["LLM04"]},
    },
    {
        "id": "AML.T0024",
        "framework": "MITRE ATLAS",
        "name": "Exfiltration via ML Inference API",
        "summary": "Extracting sensitive training data, secrets, or proprietary model behavior via inference APIs.",
        "keywords": ["exfiltration", "inference", "api", "leakage"],
        "crosswalk": {"owasp_agentic": ["ASI06", "ASI10"], "owasp_llm": ["LLM02"]},
    },
    {
        "id": "AML.T0029",
        "framework": "MITRE ATLAS",
        "name": "Denial of ML Service",
        "summary": "Exhausting model or sandbox compute via expensive queries, infinite loops, or missing resource caps.",
        "keywords": ["dos", "denial of service", "timeout", "memory", "resource", "loop"],
        "crosswalk": {"owasp_agentic": ["ASI08"], "owasp_mcp": ["MCP08"], "owasp_llm": ["LLM10"]},
    },
    {
        "id": "AML.T0040",
        "framework": "MITRE ATLAS",
        "name": "ML Model Inference API Access",
        "summary": "Unauthenticated or weakly authorized access to inference or MCP endpoints.",
        "keywords": ["auth", "oauth", "api", "cors", "tls", "endpoint"],
        "crosswalk": {"owasp_agentic": ["ASI03", "ASI07"], "owasp_mcp": ["MCP07"], "owasp_llm": ["LLM06"]},
    },
    {
        "id": "AML.T0048",
        "framework": "MITRE ATLAS",
        "name": "External Harms / Data Exfiltration",
        "summary": "Using compromised AI systems or unrestricted egress to exfiltrate data or attack external targets.",
        "keywords": ["egress", "exfiltration", "ssrf", "network", "webhook"],
        "crosswalk": {"owasp_agentic": ["ASI06"], "owasp_mcp": ["MCP05", "MCP06"], "owasp_llm": ["LLM02"]},
    },
    {
        "id": "AML.T0057",
        "framework": "MITRE ATLAS",
        "name": "LLM Data Leakage",
        "summary": "Exposure of secrets, credentials, or PII through prompts, tool configs, or agent traces.",
        "keywords": ["pii", "secret", "credential", "token", "leakage", "trace"],
        "crosswalk": {"owasp_agentic": ["ASI06"], "owasp_mcp": ["MCP01"], "owasp_llm": ["LLM02"]},
    },
]

_CWE_CROSSWALK: dict[str, dict[str, list[str]]] = {
    "CWE-74": {"mitre_atlas": ["AML.T0051"], "owasp_agentic": ["ASI01"], "owasp_mcp": ["MCP03", "MCP06"]},
    "CWE-77": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI05"], "owasp_mcp": ["MCP05"]},
    "CWE-78": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI05"], "owasp_mcp": ["MCP05"]},
    "CWE-94": {"mitre_atlas": ["AML.T0051", "AML.T0054"], "owasp_agentic": ["ASI02", "ASI05"], "owasp_mcp": ["MCP05", "MCP06"]},
    "CWE-95": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI05"], "owasp_mcp": ["MCP05"]},
    "CWE-200": {"mitre_atlas": ["AML.T0057"], "owasp_agentic": ["ASI06"], "owasp_mcp": ["MCP01"]},
    "CWE-250": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI03"], "owasp_mcp": ["MCP02"]},
    "CWE-269": {"mitre_atlas": ["AML.T0054"], "owasp_agentic": ["ASI03"], "owasp_mcp": ["MCP02", "MCP07"]},
    "CWE-284": {"mitre_atlas": ["AML.T0040", "AML.T0048"], "owasp_agentic": ["ASI03", "ASI06"], "owasp_mcp": ["MCP07"]},
    "CWE-287": {"mitre_atlas": ["AML.T0040"], "owasp_agentic": ["ASI03", "ASI07"], "owasp_mcp": ["MCP07"]},
    "CWE-295": {"mitre_atlas": ["AML.T0040"], "owasp_agentic": ["ASI07"], "owasp_mcp": ["MCP07"]},
    "CWE-400": {"mitre_atlas": ["AML.T0029"], "owasp_agentic": ["ASI08"], "owasp_mcp": ["MCP08"]},
    "CWE-502": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04", "ASI05"], "owasp_mcp": ["MCP04"]},
    "CWE-770": {"mitre_atlas": ["AML.T0029"], "owasp_agentic": ["ASI08"], "owasp_mcp": ["MCP08"]},
    "CWE-798": {"mitre_atlas": ["AML.T0057"], "owasp_agentic": ["ASI03", "ASI06"], "owasp_mcp": ["MCP01"]},
    "CWE-829": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04"], "owasp_mcp": ["MCP04"]},
    "CWE-918": {"mitre_atlas": ["AML.T0048"], "owasp_agentic": ["ASI02", "ASI06"], "owasp_mcp": ["MCP05", "MCP06"]},
}


def crosswalk_for_context(cwes: list[str] | None = None, text: str = "") -> dict[str, list[str]]:
    """Map CWEs and/or advisory text to MITRE ATLAS, OWASP Agentic, OWASP MCP, and RemMap rules."""
    atlas: set[str] = set()
    agentic: set[str] = set()
    mcp: set[str] = set()

    for cwe in cwes or []:
        cwe_u = cwe.strip().upper()
        if cwe_u in _CWE_CROSSWALK:
            m = _CWE_CROSSWALK[cwe_u]
            atlas.update(m.get("mitre_atlas", []))
            agentic.update(m.get("owasp_agentic", []))
            mcp.update(m.get("owasp_mcp", []))

    low = text.lower()
    if low:
        for entry in FRAMEWORK_ENTRIES:
            if any(kw in low for kw in entry["keywords"]):
                fid = entry["id"]
                if fid.startswith("AML."):
                    atlas.add(fid)
                elif fid.startswith("ASI"):
                    agentic.add(fid)
                elif fid.startswith("MCP"):
                    mcp.add(fid)
                cw = entry.get("crosswalk", {})
                atlas.update(cw.get("mitre_atlas", []))
                agentic.update(cw.get("owasp_agentic", []))
                mcp.update(cw.get("owasp_mcp", []))

    matched_rules: list[str] = []
    for r in RULES.values():
        if (
            (cwes and any(c.upper() in r.cwe for c in cwes))
            or any(a in r.owasp_agentic for a in agentic)
            or any(m in r.owasp_mcp for m in mcp)
            or any(t in r.mitre_atlas for t in atlas)
        ):
            matched_rules.append(r.rule_id)

    return {
        "mitre_atlas": sorted(atlas),
        "owasp_agentic": sorted(agentic),
        "owasp_mcp": sorted(mcp),
        "remmap_rules": sorted(matched_rules)[:15],
    }


def lookup_framework(query: str) -> dict[str, Any]:
    """Offline lookup across MITRE ATLAS, OWASP Agentic/MCP/LLM Top 10, and RemMap rules."""
    q = query.strip()
    if not q:
        return {
            "query": query,
            "frameworks_matched": [],
            "remmap_rules": [],
            "total_rules_in_registry": len(RULES),
        }

    ql = q.lower()
    qu = q.upper()
    tokens = [t for t in ql.replace("-", " ").replace("_", " ").split() if len(t) >= 2]

    matched_entries: list[dict[str, Any]] = []
    for entry in FRAMEWORK_ENTRIES:
        eid = entry["id"].upper()
        name_l = entry["name"].lower()
        sum_l = entry["summary"].lower()
        kws = entry["keywords"]
        cw_ids = [x.upper() for vals in entry.get("crosswalk", {}).values() for x in vals]

        exact = qu == eid or qu in cw_ids
        phrase = ql in name_l or ql in sum_l or any(ql in kw or kw in ql for kw in kws)
        token_hit = bool(tokens) and all(
            (t in name_l or t in sum_l or any(t in kw for kw in kws) or t in eid.lower())
            for t in tokens
        )
        if exact or phrase or token_hit:
            matched_entries.append(entry)

    matched_fids = {e["id"].upper() for e in matched_entries}
    for e in matched_entries:
        for vals in e.get("crosswalk", {}).values():
            matched_fids.update(v.upper() for v in vals)

    matched_rules: list[dict[str, Any]] = []
    direct_ids: set[str] = set()
    for r in RULES.values():
        r_tags = {x.upper() for x in (*r.owasp_agentic, *r.owasp_mcp, *r.mitre_atlas, *r.cwe)}
        direct = (
            qu == r.rule_id.upper()
            or qu in r_tags
            or ql in r.title.lower()
            or ql in r.description.lower()
            or ql == r.scanner.lower()
        )
        via_fw = bool(matched_fids & r_tags)
        if direct:
            direct_ids.add(r.rule_id)
        if direct or via_fw:
            matched_rules.append(
                {
                    "rule_id": r.rule_id,
                    "scanner": r.scanner,
                    "severity": r.severity.value,
                    "title": r.title,
                    "owasp_agentic": list(r.owasp_agentic),
                    "owasp_mcp": list(r.owasp_mcp),
                    "mitre_atlas": list(r.mitre_atlas),
                    "cwe": list(r.cwe),
                    "help_uri": r.help_uri,
                }
            )

    matched_entries.sort(key=lambda e: (0 if e["id"].upper() == qu else 1, e["id"]))
    # Direct rule-id/title/description/scanner matches rank ahead of rules matched only via framework tags,
    # so newly added rules cannot push the most relevant rules past the result cap.
    matched_rules.sort(key=lambda r: (0 if r["rule_id"].upper() == qu else 1, 0 if r["rule_id"] in direct_ids else 1, r["rule_id"]))

    return {
        "query": q,
        "frameworks_matched": matched_entries[:15],
        "remmap_rules": matched_rules[:25],
        "total_rules_in_registry": len(RULES),
    }
