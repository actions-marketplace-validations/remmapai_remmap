"""Email-to-agent pipeline checks (A2A025 - A2A027).

Inbound email is attacker-controlled input that reaches an agent which may hold
send, forward, or delete tools. These deterministic checks look for three
precise patterns in Python and JS/TS agent source:

- A2A025: inbound email content (subject, body, text, html, thread history)
  interpolated into a model prompt or instruction message without an
  untrusted-content delimiter or wrapper.
- A2A026: an agent driven by inbound email that is given outbound side-effect
  tools (send / reply / forward / delete email) with no approval gate,
  recipient allowlist, or draft-only human review.
- A2A027: an inbound email handler that calls a model and sends an automatic
  reply without mail-loop protection (Auto-Submitted / auto-reply header
  checks or a reply rate cap).
"""

from __future__ import annotations

import re

from remmap.models import Finding
from remmap.rules import make_finding

EMAIL_CODE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

_INBOUND_RE = re.compile(
    r'(?:from|import|require)\s*\(?\s*["\'](?:postal-mime|mailparser)|new\s+PostalMime\s*\(|simpleParser\s*\(|\bMailParser\s*\(|'
    r"(?:\bimport\s+imaplib\b|\bfrom\s+imaplib\b|\bimaplib\.)|\bimapflow\b|\bImapFlow\b|users\.messages\.(?:get|list)\s*\(|"
    r"\basync\s+email\s*\(|(?<![\w.])email\s*\(\s*message\b|\bForwardableEmailMessage\b|"
    r"\breceiveEmail\b|\bonNewEmail\b|\bhandleNewEmail\b|\bon_new_email\b|\bhandle_new_email\b|"
    r"\bemail\.received\b",
    re.IGNORECASE,
)

_LLM_RE = re.compile(
    r"\bgenerateText\s*\(|\bstreamText\s*\(|\bgenerateObject\s*\(|"
    r"chat\.completions\.create\s*\(|\bresponses\.create\s*\(|\.messages\.create\s*\(|"
    r"\bgenerateContent\s*\(|\bai\.run\s*\(|\bworkersai\s*\(|\.invoke\s*\(|"
    r"\bAgent\s*\(|\brun\s*\(\s*agent\b|\bRunner\.run\s*\(",
)

_DELIM_RE = re.compile(
    r"untrusted|<\s*/?\s*(?:email|mail|inbound|external)[_-]?(?:content|body|data|message)?\s*>|"
    r"\bbegin[_ -]?(?:email|mail|untrusted)\b|\bend[_ -]?(?:email|mail|untrusted)\b|"
    r"wrap[_]?untrusted|fence|delimit|nonce|<<<|>>>",
    re.IGNORECASE,
)

_EMAIL_FIELD_RE = re.compile(
    r"(?:\b\w*(?:email|mail|parsed|message|msg|thread)\w*(?:\.\w+)*\.(?:subject|text|html|body|textBody|htmlBody|textAsHtml|snippet|body_text|bodyText)\b)|"
    r"(?:\b(?:email|mail|parsed|message|msg|thread)(?:Data|data)?\.(?:subject|sender|from)\b)|"
    r"(?:\b(?:email|mail|thread|parsed|inbound|incoming)[_]?[A-Z_]?\w*(?:Body|body|Subject|subject|Text|text|Html|html|Content|content|Context|context)\b)|"
    r"(?:\b(?:subject|body|html|text|bodyText|body_text|snippet)\b)",
)

_QUALIFIED_EMAIL_RE = re.compile(r"email|mail|parsed|message|msg|thread|subject|inbound|incoming", re.IGNORECASE)

_PROMPT_CONTEXT_RE = re.compile(
    r"prompt|instruction|system|messages?\b|content\s*:|role\s*:|\binput\s*:|you are|draft|reply|respond|answer|classif|summari|new email|email body|thread",
    re.IGNORECASE,
)

_JS_INTERP_RE = re.compile(r"\$\{([^}]{1,200})\}")
_PY_INTERP_RE = re.compile(r"(?<!\$)\{([^{}!]{1,200})(?:![rsa])?(?::[^{}]*)?\}")
_CONCAT_RE = re.compile(
    r"(?:prompt|Prompt|system|System|instruction|Instruction|content|messages)\w*\s*(?:\+=|=)\s*[^;\n]{0,200}?\+\s*([\w.]+)"
    r"|\+\s*((?:\w+\.)*(?:email|mail|thread)\w*(?:Body|body|Subject|subject|Text|text|Html|html|Content|content))\b"
    r"|\.format\(([^)]{0,200})\)|%\s*\(?\s*((?:\w+\.)*(?:email|mail)\w*(?:body|subject|text))",
)

_SIDE_EFFECT_TOOL_RE = re.compile(
    r"""(?:server\.tool\s*\(\s*|registerTool\s*\(\s*|tool\s*\(\s*\{\s*name\s*:\s*|name\s*:\s*|["'])"""
    r"""["']?(send_email|send_reply|sendEmail|sendReply|reply_email|replyEmail|reply_to_email|forward_email|forwardEmail|delete_email|deleteEmail|send_mail|sendMail)["']?"""
    r"""|\bdef\s+(send_email|send_reply|reply_email|forward_email|delete_email|send_mail)\s*\(|"""
    r"""|(?:^|[\s{,])(send_email|send_reply|sendEmail|sendReply|reply_email|replyEmail|forward_email|forwardEmail|delete_email|deleteEmail|send_mail|sendMail)\s*:\s*(?:tool|defineTool)\s*\(|"""
    r"""\btool(?:Send|Reply|Forward|Delete)(?:Email|Reply|Mail)?\b(?=\s*[,}\)])""",
)

_TOOLS_TO_MODEL_RE = re.compile(r"\btools\s*[:=]|\btools\s*\)|\btools\b\s*,")

_GATE_RE = re.compile(
    r"needsApproval|needs_approval|requireApproval|require_approval|human[_-]?approval|"
    r"human[_-]?in[_-]?the[_-]?loop|\bHITL\b|approval[_-]?required|requestApproval|"
    r"allowed[_]?recipients|recipient[_]?allow_?list|allowed[_]?domains|domain[_]?allow_?list|"
    r"\ballowlist|white_?list|confirm(?:ation)?[_-]?required|requiresConfirmation|"
    r"draft[_ -]?only|Drafts folder|does not send|DOES NOT send|cannot send|can only draft|ONLY draft|"
    r"save[sd]? (?:a |the )?draft|for (?:the )?(?:operator|human|user) to review",
    re.IGNORECASE,
)

_AUTO_SEND_RE = re.compile(
    r"\bmessage\.(?:reply|forward)\s*\(|\b(?:sendEmail|send_email|sendReply|send_reply|replyToEmail|forwardEmail|forward_email)\s*\(|"
    r"\btool(?:SendReply|SendEmail|ForwardEmail)\s*\(|\.send_message\s*\(|\.sendmail\s*\(",
)

_LOOP_GUARD_RE = re.compile(
    r"auto-submitted|auto_submitted|autosubmitted|x-auto-response-suppress|x-autoreply|x-autorespond|"
    r"precedence|is_?auto_?(?:reply|submitted|generated)|auto_?reply_?(?:loop|guard|detect)|"
    r"rate[_-]?limit|ratelimit|max_?(?:replies|auto_?replies)|reply_?(?:cap|limit|cooldown)|"
    r"\bmailer-daemon\b|no-?reply",
    re.IGNORECASE,
)


def _strip_comment_lines(text: str) -> str:
    out = []
    for ln in text.splitlines():
        s = ln.lstrip()
        if s.startswith(("//", "#", "/*", "*")) or "make_finding(" in ln or "re.compile(" in ln:
            out.append("")
        else:
            out.append(ln)
    return "\n".join(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _enclosing_literal(text: str, pos: int) -> str:
    start = max(0, pos - 600)
    end = min(len(text), pos + 300)
    return text[start:end]



def _in_chat_transcript_log(text: str, pos: int) -> bool:
    """True when the interpolation builds a stored chat transcript entry, not model input.

    Chat history entries carry both a createdAt stamp and a UI parts array and
    are persisted for display.
    """
    window = text[max(0, pos - 500):min(len(text), pos + 500)]
    return "createdAt" in window and "parts:" in window and "persistMessages" in text[pos:pos + 1500]


def _scan_untrusted_prompt(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if _DELIM_RE.search(text):
        return findings
    seen: set[int] = set()
    candidates: list[tuple[int, str]] = []
    for m in _JS_INTERP_RE.finditer(text):
        candidates.append((m.start(), m.group(1)))
    for m in _PY_INTERP_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        prefix = text[line_start:m.start()]
        if re.search(r"(?:\bf|\bfr|\brf)[\"']", prefix) or ".format(" in text[m.end():m.end() + 40]:
            candidates.append((m.start(), m.group(1)))
    for m in _CONCAT_RE.finditer(text):
        expr = next((g for g in m.groups() if g), "")
        candidates.append((m.start(), expr))
    for pos, expr in sorted(candidates):
        if not _EMAIL_FIELD_RE.search(expr):
            continue
        if not _QUALIFIED_EMAIL_RE.search(expr):
            continue
        window = _enclosing_literal(text, pos)
        if not _PROMPT_CONTEXT_RE.search(window):
            continue
        if _in_chat_transcript_log(text, pos):
            continue
        line = _line_of(text, pos)
        if line in seen:
            continue
        seen.add(line)
        findings.append(
            make_finding(
                "A2A025",
                rel,
                f"Inbound email content '{expr.strip()[:60]}' is interpolated into a model prompt or instruction message without an untrusted-content delimiter.",
                line=line,
                evidence=expr.strip()[:120],
            )
        )
        break
    return findings


def _scan_side_effect_tools(rel: str, text: str) -> list[Finding]:
    if not _TOOLS_TO_MODEL_RE.search(text) or _GATE_RE.search(text):
        return []
    m = _SIDE_EFFECT_TOOL_RE.search(text)
    if not m:
        return []
    name = next((g for g in m.groups() if g), m.group(0))
    return [
        make_finding(
            "A2A026",
            rel,
            f"Agent reachable from inbound email is given outbound side-effect tool '{name}' without an approval gate, recipient allowlist, or draft-only review.",
            line=_line_of(text, m.start()),
            evidence=m.group(0).strip()[:120],
        )
    ]


def _scan_auto_reply_loop(rel: str, text: str) -> list[Finding]:
    if _LOOP_GUARD_RE.search(text):
        return []
    m = _AUTO_SEND_RE.search(text)
    if not m:
        return []
    return [
        make_finding(
            "A2A027",
            rel,
            "Inbound email handler calls a model and sends an automatic reply without mail-loop protection (Auto-Submitted / auto-reply header check or reply rate cap).",
            line=_line_of(text, m.start()),
            evidence=m.group(0).strip()[:120],
        )
    ]


def scan_email_agent_code(rel: str, text: str) -> list[Finding]:
    """Run A2A025-A2A027 on one Python/JS/TS source file."""
    if not _INBOUND_RE.search(text) or not _LLM_RE.search(text):
        return []
    code = _strip_comment_lines(text)
    findings = _scan_untrusted_prompt(rel, code)
    findings.extend(_scan_side_effect_tools(rel, code))
    findings.extend(_scan_auto_reply_loop(rel, code))
    return findings


def is_email_agent_source(path_suffix: str, text: str) -> bool:
    return path_suffix.lower() in EMAIL_CODE_SUFFIXES and bool(_INBOUND_RE.search(text))
