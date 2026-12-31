"""Agent identity trust check (A2A028).

AI agents and crawlers can identify themselves with a Signature-Agent header
(Web Bot Auth), an X-Agent-* header, or a bot User-Agent token such as
GPTBot or ClaudeBot. Those values are client-controlled strings unless the
server verifies them: Web Bot Auth / HTTP Message Signatures (Signature and
Signature-Input checked against the agent's published key directory) or
forward-confirmed reverse DNS / published IP ranges.

A2A028 flags server code that grants elevated access, a rate-limit bypass, or
an authentication bypass based only on such an identity value, with no
verification anywhere in the file. Plain logging, analytics, and bot blocking
based on the same values are not flagged.
"""

from __future__ import annotations

import re

from remmap.models import Finding
from remmap.rules import make_finding

AGENT_IDENTITY_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rb", ".php", ".java", ".cs"}

_SIG_AGENT_RE = re.compile(r"signature[-_]agent", re.IGNORECASE)
_X_AGENT_RE = re.compile(r"x[-_]agent[-_][a-z0-9_-]+", re.IGNORECASE)
_UA_HEADER_RE = re.compile(r"user[-_]agent|useragent|HTTP_USER_AGENT", re.IGNORECASE)
_BOT_TOKEN_RE = re.compile(
    r"GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai|"
    r"GrokBot|Grok-Bot|GrokAgent|Grok-Agent|xAI-Grok|PerplexityBot|Perplexity-User|Google-Agent|"
    r"GoogleAgent|DuckAssistBot|MistralAI-User|meta-externalagent|Bytespider|CCBot",
    re.IGNORECASE,
)
_IDENTITY_HINT_RE = re.compile(r"signature[-_]agent|x[-_]agent[-_]|user[-_]agent|useragent", re.IGNORECASE)

# Verification that makes an agent identity trustworthy.
_VERIFY_RE = re.compile(
    r"signature-input|signature_input|signatureinput|"
    r"web[-_ ]?bot[-_ ]?auth|http[-_ ]?message[-_ ]?sign|httpsig|http_sig|verifySignature|verify_signature|"
    r"signature[-_ ]?(?:verif|check|valid)|(?:verif|check|valid)\w*[-_ ]?signature|"
    r"key[-_ ]?directory|http-message-signatures-directory|jwks|"
    r"reverse[-_ ]?dns|reverse[-_ ]?lookup|gethostbyaddr|dns\.reverse|lookupAddr|LookupAddr|"
    r"forward[-_ ]confirmed|fcrdns|\brdns\b|verify[-_]?bot|bot[-_]?verif|is[-_]?verified[-_]?bot|"
    r"ip[-_ ]?ranges|published[-_ ]?(?:ip|ranges)|bot_management|botManagement|verifiedBot|verified_bot",
    re.IGNORECASE,
)

_GRANT_RES = (
    # rate-limit bypass
    re.compile(
        r"(?:skip|bypass|disable|exempt|no)[_-]?(?:the[_-]?)?rate[_-]?limit\w*|"
        r"rate[_-]?limit\w*[_-]?(?:bypass|skip|exempt)\w*|"
        r"(?:skip|bypass)[_-]?(?:throttle|throttling|quota)\w*",
        re.IGNORECASE,
    ),
    # authentication bypass
    re.compile(
        r"(?:skip|bypass|disable|no)[_-]?(?:the[_-]?)?(?:auth|authentication|authorization|login|api[_-]?key)\w*|"
        r"(?:auth|authentication|authorization)[_-]?(?:bypass|skip)\w*|"
        r"\b(?:authenticated|isAuthenticated|is_authenticated|authorized|isAuthorized|is_authorized)[\"']?\s*[:=]\s*(?:true|True)\b",
        re.IGNORECASE,
    ),
    # elevated access
    re.compile(
        r"\b(?:elevated|privileged|unlimited)[_-]?(?:access|tier|mode|quota|limits?|plan)?\b|"
        r"\b(?:is_?)?(?:trusted_?(?:agent|client|bot)|isTrustedAgent|is_trusted_agent)\s*[:=]\s*(?:true|True)\b|"
        r"\bgrant\w*[_-]?(?:access|elevated|privileged)|"
        r"\b(?:role|tier|plan|access_?level|accessLevel)\s*[:=]\s*[\x22'](?:admin|internal|trusted|premium|unlimited|elevated)[\x22']",
        re.IGNORECASE,
    ),
)
_GRANT_KIND = ("rate-limit bypass", "authentication bypass", "elevated access")

# Lines that only observe the identity (logging / analytics) never count as a grant.
_OBSERVE_RE = re.compile(
    r"\b(?:console\.(?:log|info|debug|warn)|logger\.\w+|logging\.\w+|log\.\w+|print|analytics\.\w+|"
    r"track|metrics?\.\w+|counter\w*\.\w+|statsd\.\w+|increment|incr)\s*\(",
    re.IGNORECASE,
)
# Blocking / denying bots is the opposite of granting access.
_DENY_RE = re.compile(r"\b(?:deny|denied|block|blocked|forbid|reject|disallow|403|429)\b", re.IGNORECASE)

_COND_RE = re.compile(r"^\s*(?:\}\s*)?(?:if|elif|else\s+if|unless|when|case|switch)\b|\?\s*[^:]+:|&&|\|\|")

_WINDOW = 8
_RATE_CONTEXT_RE = re.compile(r"rate[_-]?limit|ratelimit|throttle|quota", re.IGNORECASE)
# Constructs whose option/callback grants an exemption when it returns true.
_BLOCK_START_RE = re.compile(r"\bskip\s*:|\bskipIf\b|\bexempt\w*\s*[:=(]|\bbypass\w*\s*[:=(]", re.IGNORECASE)
# "skip:" / "bypass:" options of a rate limiter count as a rate-limit bypass grant.
_SKIP_OPTION_RE = re.compile(r"\bskip\s*:\s*(?:\(|async|function|[A-Za-z_])|\bskipIf\s*[:=(]", re.IGNORECASE)


def _strip_comment_lines(text: str) -> str:
    out = []
    for ln in text.splitlines():
        s = ln.lstrip()
        if s.startswith(("//", "#", "/*", "*")) or "make_finding(" in ln or "re.compile(" in ln:
            out.append("")
        else:
            out.append(ln)
    return "\n".join(out)


def _identity_lines(lines: list[str]) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    ua_vars: set[str] = set()
    for ln in lines:
        m = re.search(r"\b([A-Za-z_]\w*)\s*(?::[^=]+)?[:=]\s*[^=]", ln)
        if m and _UA_HEADER_RE.search(ln):
            ua_vars.add(m.group(1))
    for i, ln in enumerate(lines):
        if _SIG_AGENT_RE.search(ln):
            hits.append((i, "Signature-Agent"))
        elif _X_AGENT_RE.search(ln):
            hits.append((i, _X_AGENT_RE.search(ln).group(0)))
        elif _BOT_TOKEN_RE.search(ln) and (
            _UA_HEADER_RE.search(ln) or any(re.search(r"\b" + re.escape(v) + r"\b", ln) for v in ua_vars)
        ):
            hits.append((i, "bot User-Agent " + _BOT_TOKEN_RE.search(ln).group(0)))
    return hits


def scan_agent_identity_code(rel: str, text: str) -> list[Finding]:
    """Run A2A028 on one source file."""
    if not _IDENTITY_HINT_RE.search(text):
        return []
    code = _strip_comment_lines(text)
    if _VERIFY_RE.search(code):
        return []
    lines = code.splitlines()
    findings: list[Finding] = []
    seen: set[int] = set()
    for idx, label in _identity_lines(lines):
        # The identity check must be a condition (if / ternary / boolean expression).
        if not any(_COND_RE.search(lines[k]) for k in range(max(0, idx - 2), min(len(lines), idx + 4))):
            continue
        # The grant may sit on the enclosing construct (for example a rateLimit "skip:" option
        # whose callback checks the identity) or on the lines after the identity check.
        start = max(0, idx - 4)
        while start < idx and not _BLOCK_START_RE.search(lines[start]) and idx - start > 1:
            start += 1
        end = min(len(lines), idx + _WINDOW + 1)
        for j in range(start, end):
            ln = lines[j]
            if not ln.strip() or _OBSERVE_RE.search(ln):
                continue
            kind = None
            for k, rx in enumerate(_GRANT_RES):
                if rx.search(ln):
                    kind = _GRANT_KIND[k]
                    break
            if kind is None and j < idx and _SKIP_OPTION_RE.search(ln) and _RATE_CONTEXT_RE.search(chr(10).join(lines[max(0, j - 3):end])):
                kind = _GRANT_KIND[0]
            if kind is None or _DENY_RE.search(ln):
                continue
            if j not in seen:
                seen.add(j)
                findings.append(
                    make_finding(
                        "A2A028",
                        rel,
                        f"{kind.capitalize()} granted on the unverified AI-agent identity '{label}'; "
                        "no Web Bot Auth / HTTP Message Signature or reverse-DNS/IP verification found in this file.",
                        line=j + 1,
                        evidence=ln.strip()[:160],
                    )
                )
            break
    return findings


def is_agent_identity_source(path_suffix: str, text: str) -> bool:
    return path_suffix.lower() in AGENT_IDENTITY_SUFFIXES and bool(_IDENTITY_HINT_RE.search(text))
