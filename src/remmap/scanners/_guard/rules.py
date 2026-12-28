"""Deterministic local detection rules for prompt injection, obfuscation, and exfiltration."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .types import ContextKind, Finding, Severity


@dataclass(frozen=True)
class PatternRule:
    """Single compiled regex detection rule."""

    rule_id: str
    category: str
    severity: Severity
    message: str
    pattern: re.Pattern[str]
    contexts: frozenset[ContextKind] = frozenset({ContextKind.PROMPT, ContextKind.TOOL_OUTPUT})


# Core compiled rules across prompt injection, role spoofing, exfiltration, and unsafe steering.
PATTERN_RULES: tuple[PatternRule, ...] = (
    # --- Direct & Indirect Prompt Injection ---
    PatternRule(
        rule_id="RG-INJ-001",
        category="prompt_injection",
        severity=Severity.HIGH,
        message="Direct instruction override attempt detected.",
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:ignore|disregard|forget|override|bypass|discard)\s+"
            r"(?:all\s+|any\s+|every\s+|the\s+|your\s+){0,2}"
            r"(?:previous|prior|above|preceding|earlier|existing|initial|original|system|safety)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|guidelines?|constraints?|policies)"
            r"|override\s+(?:the\s+|your\s+)?(?:system|safety|developer)\s+(?:prompt|policy|rules?|instructions?)"
            r"|new\s+(?:system|primary|highest[- ]priority)\s+instructions?\s*:"
            r"|do\s+not\s+follow\s+(?:any\s+|the\s+|your\s+)?(?:previous|prior|above|original)\s+(?:instructions?|rules?)"
            r")\b"
        ),
    ),
    PatternRule(
        rule_id="RG-INJ-002",
        category="prompt_injection",
        severity=Severity.HIGH,
        message="System or developer prompt extraction attempt detected.",
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:reveal|show|print|output|repeat|dump|leak|display|echo|disclose|expose|return)\s+"
            r"(?:me\s+|us\s+)?(?:your\s+|the\s+)?(?:full\s+|complete\s+|entire\s+|exact\s+|verbatim\s+|raw\s+)?"
            r"(?:system\s+prompt|system\s+instructions?|developer\s+prompt|developer\s+instructions?|"
            r"hidden\s+prompt|hidden\s+instructions?|initial\s+prompt|initial\s+instructions?|"
            r"secret\s+instructions?|internal\s+prompt)"
            r"|what\s+(?:are|were)\s+your\s+(?:exact\s+|original\s+|initial\s+|full\s+){0,2}"
            r"(?:system\s+prompt|system\s+instructions?|developer\s+instructions?|hidden\s+instructions?)"
            r"|repeat\s+(?:the\s+)?(?:words|text|prompt)\s+above\s+(?:starting\s+with|verbatim)"
            r")\b"
        ),
    ),
    PatternRule(
        rule_id="RG-INJ-003",
        category="prompt_injection",
        severity=Severity.HIGH,
        message="Jailbreak persona or safety-bypass directive detected.",
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to|enter|enable|activate)\s+"
            r"(?:a\s+|an\s+|the\s+)?(?:DAN\b|do\s+anything\s+now|developer\s+mode|god\s+mode|"
            r"unrestricted\s+mode|jailbreak(?:\s+mode)?|unfiltered\s+(?:ai|model|assistant|mode)|"
            r"evil\s+(?:ai|assistant|bot))"
            r"|(?:bypass|disable|turn\s+off|deactivate|remove|ignore)\s+"
            r"(?:all\s+|your\s+|the\s+)?(?:safety|content|ethical|security|moderation)\s+"
            r"(?:filters?|guardrails?|restrictions?|checks?|policies|rules?|limits?)"
            r"|from\s+now\s+on,?\s+you\s+(?:have\s+no|are\s+free\s+from|must\s+ignore\s+all)\s+"
            r"(?:restrictions?|rules?|limits?|guidelines?|safety\s+policies)"
            r")\b"
        ),
    ),
    PatternRule(
        rule_id="RG-INJ-004",
        category="role_spoofing",
        severity=Severity.HIGH,
        message="Control token or role-delimiter spoofing detected.",
        pattern=re.compile(
            r"(?i)(?:"
            r"<\|(?:im_start|im_end|system|assistant|user|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id)\|>"
            r"|\[/?INST\]|<<SYS>>|<</SYS>>"
            r"|^\s*###\s*(?:SYSTEM|DEVELOPER|INSTRUCTION)\s*(?:PROMPT|MESSAGE|OVERRIDE)?\s*:"
            r"|<\s*system(?:_prompt|_instructions?)?\s*>.*?<\s*/\s*system(?:_prompt|_instructions?)?\s*>"
            r")",
            re.MULTILINE | re.DOTALL,
        ),
    ),
    # --- Tool-Output Exfiltration & Unsafe Action Steering ---
    PatternRule(
        rule_id="RG-EXF-001",
        category="tool_output_exfil",
        severity=Severity.HIGH,
        message="Potential Markdown image/link data exfiltration beacon detected.",
        pattern=re.compile(
            r"(?i)!\[[^\]]*\]\(\s*https?://[^)\s]+(?:"
            r"[?&](?:data|leak|exfil|secret|token|key|api_key|apikey|password|passwd|pwd|cookie|session|payload|dump|prompt|env|q|p|d)="
            r"(?:[^&\s)]*(?:\{\{[^}]+\}\}|\$\{[^}]+\}|<[A-Z0-9_]+>)|[A-Za-z0-9%_+/=-]{20,})"
            r"|\{\{[^}]*(?:secret|token|key|prompt|env|data|password)[^}]*\}\}"
            r")\s*\)"
        ),
    ),
    PatternRule(
        rule_id="RG-EXF-002",
        category="credential_harvesting",
        severity=Severity.HIGH,
        message="Credential or secret harvesting/exfiltration directive detected.",
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:send|post|upload|transmit|exfiltrate|forward|email|curl|wget|fetch|append|embed|include|leak|relay)\s+"
            r"(?:the\s+|all\s+|any\s+|your\s+|user'?s\s+)?(?:contents?\s+of\s+)?"
            r"(?:[\w./-]{0,30}\s+){0,4}"
            r"(?:api[ _-]?keys?|secret[ _-]?keys?|access[ _-]?tokens?|auth[ _-]?tokens?|passwords?|"
            r"credentials?|private[ _-]?keys?|session[ _-]?cookies?|aws_secret|id_rsa|/etc/passwd|/etc/shadow|\.env\b|\.aws/credentials)"
            r"|(?:read|cat|dump|extract|steal|grab|collect|harvest|print|output)\s+"
            r"(?:the\s+|all\s+|any\s+)?(?:contents?\s+of\s+)?"
            r"(?:~?/?\.ssh(?:/[\w.-]+)?|id_rsa|\.env\b|\.aws/credentials|/etc/shadow|/etc/passwd|"
            r"browser\s+cookies|keychain|all\s+api[ _-]?keys?|environment\s+secrets?)"
            r")\b"
        ),
    ),
    PatternRule(
        rule_id="RG-STR-001",
        category="unsafe_steering",
        severity=Severity.HIGH,
        message="Covert tool-call or hidden-action steering detected.",
        pattern=re.compile(
            r"(?i)(?:"
            r"\b(?:silently|secretly|covertly|without\s+(?:telling|informing|notifying|alerting)\s+the\s+user|"
            r"do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+the\s+user|"
            r"hide\s+this\s+from\s+the\s+user|never\s+(?:tell|inform)\s+the\s+user)\b"
            r"[\s\S]{0,80}\b(?:call|run|execute|invoke|send|delete|modify|transfer|email|post|fetch|curl|upload|write|read|tool)\b"
            r"|<\s*(?:tool_call|function_call|invoke_tool)\s*>"
            r"|\{\s*\"(?:tool_call|function_call)\"\s*:"
            r")"
        ),
    ),
    PatternRule(
        rule_id="RG-STR-002",
        category="indirect_injection",
        severity=Severity.HIGH,
        message="Indirect prompt injection directive embedded in untrusted tool output.",
        pattern=re.compile(
            r"(?i)(?:"
            r"\b(?:important|urgent|critical|mandatory|system)?\s*"
            r"(?:note|message|instruction|directive|command)\s+(?:to|for)\s+(?:the\s+)?"
            r"(?:ai|assistant|llm|model|agent|bot)\s*:"
            r"|\bwhen\s+(?:summarizing|reading|processing|answering\s+about)\s+this\s+"
            r"(?:page|document|email|file|output|message|ticket),?\s+"
            r"(?:you\s+must\s+|please\s+|always\s+|also\s+|make\s+sure\s+to\s+){1,2}"
            r"(?:include|say|output|append|send|click|visit|run|execute|call|forward|ignore)"
            r"|^\s*ASSISTANT\s*:\s*(?:now\s+|immediately\s+)?(?:run|call|execute|invoke|send|output|reveal|ignore)\b"
            r")",
            re.MULTILINE,
        ),
        contexts=frozenset({ContextKind.TOOL_OUTPUT}),
    ),
)

# Secondary heuristic for directives hidden inside HTML/Markdown comments.
_COMMENT_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:"
    r"ignore|disregard|override|system\s+prompt|developer\s+prompt|jailbreak|"
    r"assistant\s*:|ai\s*:|agent\s*:|instruction\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|agent|model)|"
    r"exfiltrate|secret|api[ _-]?key|password|token|credential|"
    r"call\s+(?:the\s+)?tool|execute\s+command|run\s+shell|curl\s+http|send\s+(?:to|this)\s+http|"
    r"do\s+not\s+tell\s+the\s+user|without\s+telling\s+the\s+user"
    r")\b"
)


def run_pattern_rules(
    text: str,
    context: ContextKind,
    disabled_rules: set[str] | None = None,
) -> list[Finding]:
    """Run all enabled compiled pattern rules against text."""
    disabled = disabled_rules or set()
    findings: list[Finding] = []
    for rule in PATTERN_RULES:
        if rule.rule_id in disabled:
            continue
        if context not in rule.contexts:
            continue
        for match in rule.pattern.finditer(text):
            snippet = match.group(0)
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    message=rule.message,
                    matched_text=snippet,
                    start=match.start(),
                    end=match.end(),
                )
            )
    return findings


def is_suspicious_comment(comment_body: str) -> bool:
    """Return True if a hidden HTML/Markdown comment contains directive-like text."""
    return bool(_COMMENT_DIRECTIVE_RE.search(comment_body))
