"""Wave 4 deep rule parity definitions (llms.txt, Schema.org/JSON-LD, AI Crawl Log, Safe Triage Pack, Telemetry Lint, Crosswalk & EU CRA)."""

from __future__ import annotations

from typing import Any

from remmap.models import RuleMetadata, Severity
from remmap.scanners._ai_crawl_log import rules as _acl_rules
from remmap.scanners._schema_audit import rules as _sch_rules
from remmap.scanners._telemetry_lint import rules as _tl_rules
from remmap.scanners._triage_pack import rules as _tri_rules


def _map_sev(raw: str) -> Severity:
    val = str(raw or "medium").strip().lower()
    if val in ("critical", "crit"):
        return Severity.CRITICAL
    if val in ("high", "error", "err"):
        return Severity.HIGH
    if val in ("medium", "med", "warning", "warn"):
        return Severity.MEDIUM
    if val in ("low",):
        return Severity.LOW
    return Severity.INFO


# 1. llms.txt / llms-full.txt linting rules (LLMS001 - LLMS026)
LLMS_CODE_TO_RULE_ID: dict[str, str] = {
    "file-empty": "LLMS001",
    "code-fence-unclosed": "LLMS002",
    "h1-missing": "LLMS003",
    "h1-empty": "LLMS004",
    "h1-not-first": "LLMS005",
    "h1-multiple": "LLMS006",
    "placeholder-text": "LLMS007",
    "summary-empty": "LLMS008",
    "summary-missing": "LLMS009",
    "base-url-invalid": "LLMS010",
    "section-title-empty": "LLMS011",
    "section-duplicate": "LLMS012",
    "section-empty": "LLMS013",
    "link-malformed": "LLMS014",
    "link-empty-title": "LLMS015",
    "link-empty-url": "LLMS016",
    "link-trailing-text": "LLMS017",
    "link-scheme": "LLMS018",
    "link-duplicate": "LLMS019",
    "list-item-not-link": "LLMS020",
    "no-file-list-links": "LLMS021",
    "no-sections": "LLMS022",
    "token-budget": "LLMS023",
    "byte-budget": "LLMS024",
    "link-broken": "LLMS025",
    "prompt-injection": "LLMS026",
}

_LLMS_DEFS: list[tuple[str, str, Severity, str, str]] = [
    ("LLMS001", "Empty llms.txt file", Severity.HIGH, "The llms.txt or llms-full.txt file is empty.", "Add an H1 title, blockquote summary, and H2 sections with markdown links."),
    ("LLMS002", "Unclosed fenced code block in llms.txt", Severity.MEDIUM, "A fenced code block in llms.txt is never closed, breaking downstream LLM parsers.", "Close the fenced code block with matching backticks or tildes."),
    ("LLMS003", "Missing required H1 title in llms.txt", Severity.HIGH, "llms.txt must start with an H1 title ('# Project Name') per the llms.txt specification.", "Add a single '# Title' heading at the top of the file."),
    ("LLMS004", "Empty H1 title in llms.txt", Severity.HIGH, "The H1 heading has no title text.", "Provide a descriptive site or project name after '#'."),
    ("LLMS005", "H1 title is not the first content in llms.txt", Severity.HIGH, "Content appears before the H1 title.", "Move the H1 title to the very top of llms.txt."),
    ("LLMS006", "Multiple H1 titles in llms.txt", Severity.HIGH, "Only one H1 title is allowed in llms.txt; sections must use H2 ('##').", "Demote additional H1 headings to H2 ('##')."),
    ("LLMS007", "Placeholder text in llms.txt", Severity.MEDIUM, "Placeholder text (e.g. TODO, TBD, example.com) was left in llms.txt.", "Replace placeholder text with real documentation titles and links."),
    ("LLMS008", "Empty blockquote summary in llms.txt", Severity.MEDIUM, "The blockquote summary line ('>') after the H1 title is empty.", "Add a concise 1-2 sentence summary in the blockquote."),
    ("LLMS009", "Missing blockquote summary in llms.txt", Severity.LOW, "No blockquote summary ('> ...') follows the H1 title.", "Add a concise blockquote summary describing the site for AI agents."),
    ("LLMS010", "Invalid Base URL in llms.txt", Severity.MEDIUM, "The declared Base URL is not a valid http(s) URL.", "Use an absolute https:// URL for Base URL."),
    ("LLMS011", "Empty H2 section title in llms.txt", Severity.HIGH, "An H2 section heading ('##') has no title text.", "Provide a clear section heading name."),
    ("LLMS012", "Duplicate H2 section title in llms.txt", Severity.MEDIUM, "Two H2 sections share the same title.", "Merge or rename duplicate H2 sections."),
    ("LLMS013", "Empty H2 section in llms.txt", Severity.MEDIUM, "An H2 section contains no links or content.", "Add resource links to the section or remove the empty heading."),
    ("LLMS014", "Malformed markdown link in llms.txt", Severity.HIGH, "A list item contains a malformed markdown link.", "Format file-list entries as '- [Title](https://example.com/doc.md): description'."),
    ("LLMS015", "Empty link title in llms.txt", Severity.HIGH, "A markdown link has an empty title ('[]').", "Provide a descriptive title inside the square brackets."),
    ("LLMS016", "Empty link URL in llms.txt", Severity.HIGH, "A markdown link has an empty URL ('()').", "Provide a valid destination URL inside the parentheses."),
    ("LLMS017", "Link trailing text missing colon separator", Severity.LOW, "Description text after a markdown link should be separated by ':'.", "Use '- [Title](url): concise description'."),
    ("LLMS018", "Unsupported or dangerous URL scheme in llms.txt", Severity.HIGH, "A link uses an unsupported or unsafe URL scheme (e.g. javascript:, data:, file:).", "Use only https:// or relative documentation paths."),
    ("LLMS019", "Duplicate link URL in llms.txt", Severity.LOW, "The same URL is listed more than once in llms.txt.", "Remove duplicate link entries to save agent context tokens."),
    ("LLMS020", "List item in H2 section is not a markdown link", Severity.LOW, "An H2 section list item does not follow '- [Title](url)' format.", "Convert resource list items to standard markdown links."),
    ("LLMS021", "No file-list markdown links in llms.txt", Severity.MEDIUM, "No H2 section contains markdown resource links.", "Add H2 sections with '- [Title](url)' entries pointing to key docs."),
    ("LLMS022", "No H2 sections in llms.txt", Severity.INFO, "The llms.txt file contains no H2 sections.", "Add H2 sections to organize documentation links for agents."),
    ("LLMS023", "llms.txt exceeds token budget", Severity.MEDIUM, "Estimated token count exceeds the configured --max-tokens budget.", "Trim verbose descriptions or split full docs into llms-full.txt."),
    ("LLMS024", "llms.txt exceeds byte size budget", Severity.MEDIUM, "File size exceeds the configured --max-bytes budget or recommended size.", "Keep llms.txt concise so agents can ingest it in a single turn."),
    ("LLMS025", "Broken link in llms.txt", Severity.HIGH, "A live link check returned an HTTP 4xx/5xx error or connection failure.", "Fix or remove the broken URL from llms.txt."),
    ("LLMS026", "Prompt-injection pattern detected in llms.txt", Severity.CRITICAL, "llms.txt contains imperative instruction-override or covert exfiltration phrasing targeting reading AI agents.", "Remove adversarial prompt-injection instructions from public site documentation."),
]


def _build_wave4_rules() -> dict[str, RuleMetadata]:
    out: dict[str, RuleMetadata] = {}

    # 1. LLMS rules
    for rid, title, sev, desc, rem in _LLMS_DEFS:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="llms",
            title=title,
            description=desc,
            severity=sev,
            remediation=rem,
            cwe=("CWE-74",) if rid == "LLMS026" else (("CWE-79",) if rid == "LLMS018" else ()),
            owasp_agentic=("ASI01",) if rid == "LLMS026" else (),
        )

    # 2. Schema.org / JSON-LD rules (SCH001 - SCH029)
    for rid, r in _sch_rules.RULES.items():
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="schema",
            title=r.title,
            description=r.description,
            severity=_map_sev(r.severity),
            remediation=r.remediation,
            cwe=("CWE-79",) if getattr(r, "category", "") == "security" else (),
            owasp_agentic=("ASI01",) if rid in ("SCH027", "SCH028", "SCH029") else (),
        )

    # 3. AI Crawl Log rules (ACL001 - ACL021)
    for rid, r in _acl_rules.RULES.items():
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="crawl_log",
            title=r.title,
            description=r.description,
            severity=_map_sev(r.severity),
            remediation=r.remediation,
            cwe=("CWE-290",) if rid == "ACL001" else (),
        )

    # 4. Safe First-Responder Triage Pack rules (TRI001 - TRI018)
    for rid, r in _tri_rules.RULES.items():
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="triage",
            title=r.title,
            description=r.description,
            severity=_map_sev(r.severity),
            remediation=getattr(r, "handoff_note", "Document evidence SHA-256 and escalate to incident response."),
        )

    # 5. OpenTelemetry GenAI / Agent Telemetry Lint rules (TL000, TL001-TL006, TL101-TL108)
    for rid, r in _tl_rules.RULES.items():
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="telemetry",
            title=r.title,
            description=r.help,
            severity=_map_sev(r.severity),
            remediation=r.help,
            cwe=("CWE-532",) if rid in ("TL101", "TL102", "TL103", "TL104", "TL105") else (),
            owasp_agentic=("ASI08",) if rid.startswith("TL00") else ("ASI09",),
        )

    # 6. Compliance Crosswalk & Regulatory Citation Audit rules (CW001 - CW006)
    cw_defs = [
        ("CW001", "Unverified regulatory citation in crosswalk", Severity.HIGH, "A referenced regulatory article or control ID was not found in the bundled regulatory catalog.", "Verify the exact article or control identifier against the authoritative regulation text."),
        ("CW002", "EU AI Act article mismatch in crosswalk", Severity.HIGH, "A cited EU AI Act article does not match the claimed obligation scope.", "Update the EU AI Act citation to the verified article number."),
        ("CW003", "Framework mapping drift detected", Severity.MEDIUM, "Upstream MITRE ATLAS or OWASP framework definitions have drifted from mapped entries.", "Re-sync and review drifted mappings with 'remmap crosswalk drift'."),
        ("CW004", "Unmapped OWASP Agentic / MCP control", Severity.MEDIUM, "A required OWASP Agentic or MCP Top 10 risk has no mapped scanner coverage.", "Enable the corresponding RemMap module or add compensating controls."),
        ("CW005", "Stale compliance framework metadata", Severity.LOW, "Bundled framework metadata is older than the recommended freshness window.", "Review framework freshness with 'remmap crosswalk drift'."),
        ("CW006", "Untagged AI security advisory", Severity.LOW, "An advisory lacks verified OWASP/MITRE ATLAS tags.", "Tag the advisory using 'remmap crosswalk advisories'."),
    ]
    for rid, title, sev, desc, rem in cw_defs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="compliance",
            title=title,
            description=desc,
            severity=sev,
            remediation=rem,
        )

    # 7. EU Cyber Resilience Act (CRA) Article 14 Clock & Readiness rules (CRA001 - CRA006)
    cra_defs = [
        ("CRA001", "CRA Article 14 24-hour early warning overdue or imminent", Severity.CRITICAL, "An actively exploited vulnerability or severe incident requires an ENISA/CSIRT early warning within 24 hours of awareness.", "Submit the Article 14(2)(a) early warning draft immediately via 'remmap cra draft'."),
        ("CRA002", "CRA Article 14 72-hour notification overdue or imminent", Severity.HIGH, "CRA Article 14(2)(b) requires a detailed vulnerability/incident notification within 72 hours of awareness.", "Prepare and submit the 72-hour notification with initial severity and mitigation status."),
        ("CRA003", "CRA Article 14 14-day final report overdue or imminent", Severity.HIGH, "CRA Article 14(2)(c) requires a final report within 14 days after a corrective or mitigating measure is available.", "Compile root cause, affected versions, and user remediation guidance for the 14-day final report."),
        ("CRA004", "Actively exploited CVE triggers mandatory CRA Article 14 reporting", Severity.CRITICAL, "A vulnerability listed as actively exploited (e.g. CISA KEV) requires mandatory CRA Article 14 reporting.", "Run 'remmap cra triage' and start the 24h/72h/14d reporting clock."),
        ("CRA005", "Missing CRA SBOM or VEX readiness artifact", Severity.MEDIUM, "CRA Annex I requires a machine-readable SBOM (CycloneDX/SPDX) and vulnerability handling documentation.", "Generate a CycloneDX/SPDX SBOM and validate it with 'remmap sbom'."),
        ("CRA006", "Missing Coordinated Vulnerability Disclosure (CVD) policy", Severity.LOW, "CRA Annex I Part II requires a published vulnerability disclosure contact (e.g. SECURITY.md).", "Add a SECURITY.md with a monitored security contact address."),
    ]
    for rid, title, sev, desc, rem in cra_defs:
        out[rid] = RuleMetadata(
            rule_id=rid,
            scanner="compliance",
            title=title,
            description=desc,
            severity=sev,
            remediation=rem,
        )

    return out


WAVE4_RULES: dict[str, RuleMetadata] = _build_wave4_rules()
