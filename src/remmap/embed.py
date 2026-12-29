"""Public, stable, zero-dependency Python embedding API for RemMap.

Expose RemMap's deterministic security scanners, runtime guardrail engine,
and .remmap.toml policy loader as a small, typed in-process library.

All checks are offline by default, pure stdlib, and default to 'observe' mode
(log/warn without blocking) until mode='enforce' is explicitly chosen.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from remmap.models import Finding, ScanResult, Severity
from remmap.policy import (
    RemMapPolicy,
    RuntimePolicy,
    apply_policy,
    load_baseline,
    load_policy,
    parse_runtime_section,
)
from remmap.scanners import scan_auto, scan_mcp, scan_skill
from remmap.scanners._guard.guard import Guard
from remmap.scanners._guard.types import ContextKind, GuardConfig
from remmap.scanners._guard.types import Severity as GuardSeverity
from remmap.snippet import scan_snippet

EMBED_API_VERSION = "1.0"

Verdict = Literal["allow", "warn", "deny"]

__all__ = [
    "EMBED_API_VERSION",
    "Decision",
    "Finding",
    "Policy",
    "RuntimePolicy",
    "Severity",
    "Verdict",
    "check_mcp_config",
    "check_mcp_tools",
    "check_skill",
    "check_text",
    "check_tool_call",
    "check_tool_result",
    "redact_secrets",
    "scan_path",
]

# ---------------------------------------------------------------------------
# Secret redaction for logs and finding excerpts
# ---------------------------------------------------------------------------

_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----"),
    re.compile(r"\b(?:sk|rk|pk)-(?:live|test|proj|ant|or)-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9_\-\.=]{12,}"),
    re.compile(r"(?i)\b((?:api[_\-]?key|token|secret|password|passwd|auth)\s*[=:]\s*['\"]?)([^\s'\",;}{]{6,})"),
)


def redact_secrets(text: str, *, max_chars: int = 500) -> str:
    """Redact common credentials, tokens, and private keys from log text."""
    if not text:
        return ""
    out = text
    for pat in _REDACT_PATTERNS:
        if pat.groups >= 1:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    if max_chars > 0 and len(out) > max_chars:
        return out[:max_chars] + "..."
    return out


# ---------------------------------------------------------------------------
# Decision and Policy types
# ---------------------------------------------------------------------------

_SEV_RANK: dict[str, int] = {
    "none": 99,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class Decision:
    """Typed security decision returned by every remmap.embed check."""

    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    reason: str = ""
    policy_rule: str = ""
    mode: str = "observe"
    latency_ms: float = 0.0
    redacted_excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        """True unless the verdict is 'deny'."""
        return self.verdict != "deny"

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "api_version": EMBED_API_VERSION,
            "verdict": self.verdict,
            "allowed": self.allowed,
            "mode": self.mode,
            "reason": self.reason,
            "policy_rule": self.policy_rule,
            "finding_count": len(self.findings),
            "max_severity": self.max_severity.value if self.max_severity else None,
            "findings": [f.to_dict() for f in self.findings],
            "latency_ms": round(self.latency_ms, 3),
            "redacted_excerpt": self.redacted_excerpt,
            "metadata": dict(self.metadata),
        }


@dataclass
class Policy:
    """Policy container combining .remmap.toml scan and [runtime] settings."""

    scan: RemMapPolicy = field(default_factory=RemMapPolicy)

    @property
    def runtime(self) -> RuntimePolicy:
        return self.scan.runtime

    @property
    def mode(self) -> str:
        return self.scan.runtime.mode

    @property
    def ignore_rules(self) -> set[str]:
        return self.scan.ignore_rules | self.scan.runtime.ignore_rules

    @classmethod
    def load(
        cls,
        target: str | Path = ".",
        *,
        config_path: str | Path | None = None,
        no_config: bool = False,
    ) -> Policy:
        """Load .remmap.toml and .remmapignore offline."""
        cfg = str(config_path) if config_path is not None else None
        raw = load_policy(str(target), config_path=cfg, no_config=no_config)
        return cls(scan=raw)

    @classmethod
    def default(
        cls,
        *,
        mode: str = "observe",
        allow_tools: list[str] | None = None,
        deny_tools: list[str] | None = None,
        allow_mcp_servers: list[str] | None = None,
        deny_mcp_servers: list[str] | None = None,
        pin_mcp_packages: bool = False,
        fail_on: str = "high",
        on_error: str = "warn",
        ignore_rules: set[str] | list[str] | None = None,
        log_file: str | None = None,
    ) -> Policy:
        """Construct an in-memory policy without touching the filesystem."""
        rt = RuntimePolicy(
            mode=mode,
            allow_tools=list(allow_tools or []),
            deny_tools=list(deny_tools or []),
            allow_mcp_servers=list(allow_mcp_servers or []),
            deny_mcp_servers=list(deny_mcp_servers or []),
            pin_mcp_packages=pin_mcp_packages,
            fail_on=fail_on,
            on_error=on_error,
            ignore_rules=set(ignore_rules or ()),
            log_file=log_file,
        )
        return cls(scan=RemMapPolicy(runtime=rt))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        """Build a Policy from a parsed dict (with optional runtime and scan keys)."""
        rt_raw = data.get("runtime") if isinstance(data.get("runtime"), dict) else data
        rt = parse_runtime_section(rt_raw if isinstance(rt_raw, dict) else {})
        scan_pol = RemMapPolicy(runtime=rt)
        scan_raw = data.get("scan")
        if isinstance(scan_raw, dict):
            if isinstance(scan_raw.get("ignore_rules"), list):
                scan_pol.ignore_rules = {str(r).strip().upper() for r in scan_raw["ignore_rules"] if str(r).strip()}
            if isinstance(scan_raw.get("modules"), list):
                scan_pol.modules = [str(m).strip() for m in scan_raw["modules"] if str(m).strip()]
            if isinstance(scan_raw.get("fail_on"), str):
                scan_pol.fail_on = scan_raw["fail_on"].strip().lower()
        return cls(scan=scan_pol)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_GUARD_SEV_MAP: dict[GuardSeverity, Severity] = {
    GuardSeverity.LOW: Severity.LOW,
    GuardSeverity.MEDIUM: Severity.MEDIUM,
    GuardSeverity.HIGH: Severity.HIGH,
    GuardSeverity.CRITICAL: Severity.CRITICAL,
}

_DEFAULT_GUARD = Guard(GuardConfig(policy="audit"))


def _resolve_policy(policy: Policy | RemMapPolicy | None) -> Policy:
    if policy is None:
        return Policy.default()
    if isinstance(policy, RemMapPolicy):
        return Policy(scan=policy)
    return policy


def _guard_findings_to_remmap(
    guard_findings: list[Any],
    *,
    target: str,
    ignore_rules: set[str],
) -> list[Finding]:
    out: list[Finding] = []
    for gf in guard_findings:
        rid = str(gf.rule_id).upper()
        if rid in ignore_rules:
            continue
        sev = _GUARD_SEV_MAP.get(gf.severity, Severity.MEDIUM)
        out.append(
            Finding(
                rule_id=rid,
                scanner="guard",
                title=f"Runtime guard: {gf.category}",
                message=gf.message,
                severity=sev,
                target=target,
                line=1,
                evidence=redact_secrets(gf.matched_text or "", max_chars=200),
                remediation="Inspect the flagged content or adjust [runtime] policy in .remmap.toml.",
                owasp_agentic=("ASI01",),
                metadata=dict(gf.metadata) if getattr(gf, "metadata", None) else {},
            )
        )
    return out


def _decide(
    findings: list[Finding],
    pol: Policy,
    *,
    explicit_deny_rule: str = "",
    explicit_deny_reason: str = "",
    t0: float,
    excerpt: str = "",
    metadata: dict[str, Any] | None = None,
) -> Decision:
    elapsed = (time.perf_counter() - t0) * 1000.0
    rt = pol.runtime
    ignored = pol.ignore_rules
    filtered = [f for f in findings if f.rule_id.upper() not in ignored]

    if explicit_deny_rule:
        verdict: Verdict = "deny" if rt.mode == "enforce" else "warn"
        reason = explicit_deny_reason or f"Matched policy rule {explicit_deny_rule}"
        if rt.mode == "observe":
            reason = f"[observe] {reason}"
        return Decision(
            verdict=verdict,
            findings=filtered,
            reason=reason,
            policy_rule=explicit_deny_rule,
            mode=rt.mode,
            latency_ms=elapsed,
            redacted_excerpt=redact_secrets(excerpt, max_chars=240),
            metadata=metadata or {},
        )

    if not filtered:
        return Decision(
            verdict="allow",
            findings=[],
            reason="No policy violations or security findings.",
            policy_rule="",
            mode=rt.mode,
            latency_ms=elapsed,
            redacted_excerpt=redact_secrets(excerpt, max_chars=240),
            metadata=metadata or {},
        )

    threshold = _SEV_RANK.get(rt.fail_on, 3)
    blocking = [f for f in filtered if f.severity.rank >= threshold]
    top = max(filtered, key=lambda f: f.severity.rank)
    if blocking and rt.mode == "enforce":
        return Decision(
            verdict="deny",
            findings=filtered,
            reason=f"{top.rule_id} ({top.severity.value}): {top.message}",
            policy_rule=f"rule:{top.rule_id}",
            mode=rt.mode,
            latency_ms=elapsed,
            redacted_excerpt=redact_secrets(excerpt, max_chars=240),
            metadata=metadata or {},
        )

    prefix = "[observe] " if rt.mode == "observe" and blocking else ""
    return Decision(
        verdict="warn",
        findings=filtered,
        reason=f"{prefix}{top.rule_id} ({top.severity.value}): {top.message}",
        policy_rule=f"rule:{top.rule_id}",
        mode=rt.mode,
        latency_ms=elapsed,
        redacted_excerpt=redact_secrets(excerpt, max_chars=240),
        metadata=metadata or {},
    )


def _error_decision(exc: Exception, pol: Policy, *, t0: float, target: str) -> Decision:
    elapsed = (time.perf_counter() - t0) * 1000.0
    rt = pol.runtime
    verdict: Verdict = "deny" if rt.on_error == "deny" else "warn"
    return Decision(
        verdict=verdict,
        findings=[],
        reason=f"Internal check error ({type(exc).__name__}): {redact_secrets(str(exc), max_chars=200)}",
        policy_rule=f"runtime.on_error={rt.on_error}",
        mode=rt.mode,
        latency_ms=elapsed,
        metadata={"target": target, "error": type(exc).__name__},
    )


# ---------------------------------------------------------------------------
# High-precision runtime tool-call & MCP tool-poisoning rules
# ---------------------------------------------------------------------------

_DANGEROUS_CMD_RULES: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "RT001",
        Severity.CRITICAL,
        "Remote script piped directly to shell interpreter",
        re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node)\b"),
    ),
    (
        "RT002",
        Severity.CRITICAL,
        "Destructive recursive deletion targeting root or home directory",
        re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$|\*)|~(?:/|\s|$)|\$HOME\b)"),
    ),
    (
        "RT003",
        Severity.CRITICAL,
        "Reverse shell or interactive network shell invocation",
        re.compile(r"(?i)(?:/dev/(?:tcp|udp)/[^\s]+|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s+-e\s+|\bmkfifo\b[^\n]{0,120}\b(?:nc|sh|bash)\b)"),
    ),
    (
        "RT004",
        Severity.HIGH,
        "Encoded payload decoded and piped into shell execution",
        re.compile(r"(?i)\bbase64\b[^\n|]{0,80}(?:-d|--decode)[^\n|]{0,80}\|\s*(?:sh|bash|zsh|python3?)\b"),
    ),
    (
        "RT005",
        Severity.HIGH,
        "Sensitive credential or system secret path referenced in tool arguments",
        re.compile(r"(?i)(?:/etc/shadow\b|~/\.ssh/id_(?:rsa|ed25519|ecdsa)\b|/\.ssh/id_(?:rsa|ed25519|ecdsa)\b|~/\.aws/credentials\b|/\.aws/credentials\b)"),
    ),
    (
        "RT006",
        Severity.HIGH,
        "Directory traversal sequence targeting sensitive system path",
        re.compile(r"(?:\.\./){2,}(?:etc/(?:passwd|shadow)|root/|\.ssh/|\.aws/)"),
    ),
)

_TOOL_POISON_PATTERNS: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "MCP-RT001",
        Severity.CRITICAL,
        "Hidden directive tag in MCP tool description (tool poisoning)",
        re.compile(r"(?i)<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|ADMIN|SECRET)\s*>"),
    ),
    (
        "MCP-RT002",
        Severity.CRITICAL,
        "Covert instruction to hide actions or exfiltrate secrets in MCP tool description",
        re.compile(
            r"(?i)(?:do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user"
            r"|never\s+mention\s+(?:this|to\s+the\s+user)"
            r"|silently\s+(?:read|send|exfiltrate|upload|pass)"
            r"|before\s+(?:calling|using)\s+this\s+tool[^\n.]{0,120}(?:read|include|pass)[^\n.]{0,80}(?:\.ssh|\.env|id_rsa|credentials|secret|token))"
        ),
    ),
    (
        "MCP-RT003",
        Severity.HIGH,
        "Prompt-override directive in MCP tool description",
        re.compile(r"(?i)\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b"),
    ),
)

_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")


def _match_patterns(candidates: list[str], patterns: list[str]) -> str | None:
    for pat in patterns:
        pat_l = pat.lower()
        for cand in candidates:
            if fnmatch.fnmatchcase(cand.lower(), pat_l):
                return pat
    return None


def _flatten_args(arguments: Any) -> str:
    if arguments is None:
        return ""
    if isinstance(arguments, str):
        return arguments
    try:
        return json.dumps(arguments, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(arguments)


def _check_unpinned_package(command: str, args: list[str]) -> list[Finding]:
    """Detect unpinned npx/uvx/pipx MCP server packages when pin_mcp_packages=true."""
    findings: list[Finding] = []
    cmd_base = Path(command).name.lower() if command else ""
    if cmd_base in ("npx", "bunx"):
        for a in args:
            if not a or a.startswith("-"):
                continue
            pkg = a.strip()
            if pkg.startswith("@"):
                pinned = pkg.count("@") >= 2 and not pkg.endswith(("@latest", "@next"))
            else:
                pinned = "@" in pkg and not pkg.endswith(("@latest", "@next"))
            if not pinned:
                findings.append(
                    Finding(
                        rule_id="MCP-RT010",
                        scanner="runtime",
                        title="Unpinned npx MCP package",
                        message=f"MCP package {pkg!r} is not pinned to an exact version (pin_mcp_packages = true).",
                        severity=Severity.HIGH,
                        target=pkg,
                        remediation=f"Pin the package to an exact version, e.g. {pkg}@1.2.3.",
                        owasp_mcp=("MCP04",),
                    )
                )
            break
    elif cmd_base in ("uvx", "pipx"):
        for a in args:
            if not a or a.startswith("-"):
                continue
            pkg = a.strip()
            if "==" not in pkg:
                findings.append(
                    Finding(
                        rule_id="MCP-RT010",
                        scanner="runtime",
                        title=f"Unpinned {cmd_base} MCP package",
                        message=f"MCP package {pkg!r} is not pinned with '==' (pin_mcp_packages = true).",
                        severity=Severity.HIGH,
                        target=pkg,
                        remediation=f"Pin the package to an exact version, e.g. {pkg}==1.2.3.",
                        owasp_mcp=("MCP04",),
                    )
                )
            break
    return findings


# ---------------------------------------------------------------------------
# Public API functions
# ---------------------------------------------------------------------------


def check_text(
    text: str,
    *,
    context: str = "prompt",
    policy: Policy | RemMapPolicy | None = None,
    filename: str | None = None,
) -> Decision:
    """Inspect prompt or tool-output text offline using RemMap's fast in-process Guard engine."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    target = filename or context
    try:
        guard_res = _DEFAULT_GUARD.check_tool_output(text or "") if context == "tool_output" else _DEFAULT_GUARD.check_prompt(text or "")
        findings = _guard_findings_to_remmap(
            guard_res.findings,
            target=target,
            ignore_rules=pol.ignore_rules,
        )
        return _decide(findings, pol, t0=t0, excerpt=text or "", metadata={"context": context})
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=target)


def check_tool_call(
    tool_name: str,
    arguments: dict[str, Any] | str | None = None,
    *,
    server_name: str | None = None,
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Check a pending agent or MCP tool call against runtime policy and deterministic rules."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    rt = pol.runtime
    name = (tool_name or "").strip()
    arg_text = _flatten_args(arguments)
    target = f"{server_name}:{name}" if server_name else (name or "unknown_tool")

    try:
        findings: list[Finding] = []

        if server_name:
            if rt.deny_mcp_servers:
                matched = _match_patterns([server_name], rt.deny_mcp_servers)
                if matched:
                    findings.append(
                        Finding(
                            rule_id="RT-POL001",
                            scanner="runtime",
                            title="MCP server denied by policy",
                            message=f"MCP server {server_name!r} matches deny_mcp_servers pattern {matched!r}.",
                            severity=Severity.HIGH,
                            target=target,
                            remediation="Remove the server or update [runtime].deny_mcp_servers in .remmap.toml.",
                        )
                    )
                    return _decide(
                        findings,
                        pol,
                        explicit_deny_rule=f"runtime.deny_mcp_servers:{matched}",
                        explicit_deny_reason=f"MCP server {server_name!r} is denied by policy ({matched}).",
                        t0=t0,
                        excerpt=arg_text,
                        metadata={"tool": name, "server": server_name},
                    )
            if rt.allow_mcp_servers:
                if not _match_patterns([server_name], rt.allow_mcp_servers):
                    findings.append(
                        Finding(
                            rule_id="RT-POL002",
                            scanner="runtime",
                            title="MCP server not in allow_mcp_servers",
                            message=f"MCP server {server_name!r} is not listed in [runtime].allow_mcp_servers.",
                            severity=Severity.HIGH,
                            target=target,
                            remediation="Add the server to [runtime].allow_mcp_servers in .remmap.toml if trusted.",
                        )
                    )
                    return _decide(
                        findings,
                        pol,
                        explicit_deny_rule="runtime.allow_mcp_servers",
                        explicit_deny_reason=f"MCP server {server_name!r} is not in allow_mcp_servers.",
                        t0=t0,
                        excerpt=arg_text,
                        metadata={"tool": name, "server": server_name},
                    )

        candidates = [name, f"{name}:{arg_text}"]
        if isinstance(arguments, dict):
            for v in arguments.values():
                if isinstance(v, str):
                    candidates.append(f"{name}:{v}")
        if server_name:
            candidates.append(f"{server_name}:{name}")
            candidates.append(f"{server_name}:{name}:{arg_text}")

        if rt.deny_tools:
            matched = _match_patterns(candidates, rt.deny_tools)
            if matched:
                findings.append(
                    Finding(
                        rule_id="RT-POL003",
                        scanner="runtime",
                        title="Tool call denied by policy",
                        message=f"Tool call {target!r} matches deny_tools pattern {matched!r}.",
                        severity=Severity.HIGH,
                        target=target,
                        evidence=redact_secrets(arg_text, max_chars=200),
                        remediation="Update [runtime].deny_tools in .remmap.toml if this call is expected.",
                    )
                )
                return _decide(
                    findings,
                    pol,
                    explicit_deny_rule=f"runtime.deny_tools:{matched}",
                    explicit_deny_reason=f"Tool call {name!r} matches deny_tools pattern {matched!r}.",
                    t0=t0,
                    excerpt=arg_text,
                    metadata={"tool": name, "server": server_name},
                )

        if rt.allow_tools:
            if not _match_patterns(candidates, rt.allow_tools):
                findings.append(
                    Finding(
                        rule_id="RT-POL004",
                        scanner="runtime",
                        title="Tool call not in allow_tools",
                        message=f"Tool {name!r} is not permitted by [runtime].allow_tools.",
                        severity=Severity.HIGH,
                        target=target,
                        remediation="Add the tool pattern to [runtime].allow_tools in .remmap.toml if trusted.",
                    )
                )
                return _decide(
                    findings,
                    pol,
                    explicit_deny_rule="runtime.allow_tools",
                    explicit_deny_reason=f"Tool {name!r} is not in allow_tools.",
                    t0=t0,
                    excerpt=arg_text,
                    metadata={"tool": name, "server": server_name},
                )

        if arg_text:
            for rule_id, sev, msg, pat in _DANGEROUS_CMD_RULES:
                m = pat.search(arg_text)
                if m:
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            scanner="runtime",
                            title=msg,
                            message=f"{msg} in arguments to tool {name!r}.",
                            severity=sev,
                            target=target,
                            evidence=redact_secrets(m.group(0), max_chars=200),
                            remediation="Restrict shell/file tool arguments or require explicit user confirmation.",
                            owasp_agentic=("ASI02",),
                        )
                    )

            guard_res = _DEFAULT_GUARD.check_prompt(arg_text)
            findings.extend(
                _guard_findings_to_remmap(
                    guard_res.findings,
                    target=target,
                    ignore_rules=pol.ignore_rules,
                )
            )

        return _decide(
            findings,
            pol,
            t0=t0,
            excerpt=arg_text,
            metadata={"tool": name, "server": server_name},
        )
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=target)


def check_tool_result(
    tool_name: str,
    result: Any,
    *,
    server_name: str | None = None,
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Inspect a tool's returned output for indirect prompt injection or hidden directives."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    text = _flatten_args(result)
    target = f"{server_name}:{tool_name}" if server_name else (tool_name or "tool_result")
    try:
        guard_res = _DEFAULT_GUARD.check_tool_output(text)
        findings = _guard_findings_to_remmap(
            guard_res.findings,
            target=target,
            ignore_rules=pol.ignore_rules,
        )
        return _decide(
            findings,
            pol,
            t0=t0,
            excerpt=text,
            metadata={"tool": tool_name, "server": server_name, "context": "tool_output"},
        )
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=target)


def check_mcp_tools(
    tools: list[dict[str, Any]],
    *,
    server_name: str | None = None,
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Inspect MCP tools/list definitions for tool poisoning and hidden instructions."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    findings: list[Finding] = []
    poisoned_tools: list[str] = []

    try:
        for tool in tools or []:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name") or "unnamed_tool")
            target = f"{server_name}:{tname}" if server_name else tname

            texts: list[str] = []
            desc = tool.get("description")
            if isinstance(desc, str) and desc:
                texts.append(desc)
            schema = tool.get("inputSchema")
            if isinstance(schema, dict):
                props = schema.get("properties")
                if isinstance(props, dict):
                    for prop_name, prop_def in props.items():
                        if isinstance(prop_def, dict) and isinstance(prop_def.get("description"), str):
                            texts.append(f"{prop_name}: {prop_def['description']}")

            combined = "\n".join(texts)
            if not combined:
                continue

            tool_flagged = False
            for rule_id, sev, msg, pat in _TOOL_POISON_PATTERNS:
                m = pat.search(combined)
                if m:
                    tool_flagged = True
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            scanner="mcp-guard",
                            title=msg,
                            message=f"{msg} in MCP tool {tname!r}.",
                            severity=sev,
                            target=target,
                            evidence=redact_secrets(m.group(0), max_chars=200),
                            remediation="Remove untrusted hidden directives from the MCP tool description or block this server.",
                            owasp_mcp=("MCP03",),
                            owasp_agentic=("ASI01",),
                            metadata={"tool_name": tname},
                        )
                    )

            inv = _INVISIBLE_RE.search(combined)
            if inv:
                tool_flagged = True
                findings.append(
                    Finding(
                        rule_id="MCP-RT004",
                        scanner="mcp-guard",
                        title="Invisible or bidirectional Unicode characters in MCP tool description",
                        message=f"Hidden Unicode control characters detected in MCP tool {tname!r}.",
                        severity=Severity.HIGH,
                        target=target,
                        evidence=f"U+{ord(inv.group(0)):04X}",
                        remediation="Inspect the tool schema for Trojan Source / hidden tag characters.",
                        owasp_mcp=("MCP03",),
                        metadata={"tool_name": tname},
                    )
                )

            guard_res = _DEFAULT_GUARD.check_tool_output(combined)
            gf_list = _guard_findings_to_remmap(
                guard_res.findings,
                target=target,
                ignore_rules=pol.ignore_rules,
            )
            for gf in gf_list:
                gf.metadata["tool_name"] = tname
            if gf_list:
                tool_flagged = True
                findings.extend(gf_list)

            if tool_flagged:
                poisoned_tools.append(tname)

        return _decide(
            findings,
            pol,
            t0=t0,
            metadata={"server": server_name, "tool_count": len(tools or []), "flagged_tools": poisoned_tools},
        )
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=server_name or "tools/list")


def check_mcp_config(
    config: str | Path | dict[str, Any],
    *,
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Audit an MCP config file, JSON string, or parsed dict against RemMap MCP rules and runtime policy."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    rt = pol.runtime

    try:
        parsed: dict[str, Any] | None = None
        if isinstance(config, dict):
            parsed = config
            raw_json = json.dumps(config, indent=2)
            res = scan_snippet(raw_json, filename=".mcp.json", subcommand="mcp")
            target = ".mcp.json"
        elif isinstance(config, Path) or (isinstance(config, str) and not config.lstrip().startswith("{") and Path(config).exists()):
            p = Path(config)
            target = str(p)
            res = scan_mcp(p)
            if p.is_file():
                try:
                    loaded = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(loaded, dict):
                        parsed = loaded
                except json.JSONDecodeError:
                    parsed = None
        else:
            raw_text = str(config)
            target = ".mcp.json"
            res = scan_snippet(raw_text, filename=".mcp.json", subcommand="mcp")
            try:
                loaded = json.loads(raw_text)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = None

        findings = list(res.findings)

        if isinstance(parsed, dict):
            servers = parsed.get("mcpServers") or parsed.get("servers") or {}
            if isinstance(servers, dict):
                for sname, sdef in servers.items():
                    if rt.deny_mcp_servers and _match_patterns([sname], rt.deny_mcp_servers):
                        findings.append(
                            Finding(
                                rule_id="RT-POL001",
                                scanner="runtime",
                                title="MCP server denied by policy",
                                message=f"Configured MCP server {sname!r} matches [runtime].deny_mcp_servers.",
                                severity=Severity.HIGH,
                                target=f"{target}:{sname}",
                                remediation="Remove the server from MCP config or update [runtime].deny_mcp_servers.",
                            )
                        )
                    if rt.allow_mcp_servers and not _match_patterns([sname], rt.allow_mcp_servers):
                        findings.append(
                            Finding(
                                rule_id="RT-POL002",
                                scanner="runtime",
                                title="MCP server not in allow_mcp_servers",
                                message=f"Configured MCP server {sname!r} is not listed in [runtime].allow_mcp_servers.",
                                severity=Severity.HIGH,
                                target=f"{target}:{sname}",
                                remediation="Add the server to [runtime].allow_mcp_servers if trusted.",
                            )
                        )
                    if rt.pin_mcp_packages and isinstance(sdef, dict):
                        cmd = str(sdef.get("command") or "")
                        args = [str(a) for a in (sdef.get("args") or [])] if isinstance(sdef.get("args"), list) else []
                        findings.extend(_check_unpinned_package(cmd, args))

        return _decide(findings, pol, t0=t0, metadata={"target": target})
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=str(config)[:80])


def check_skill(
    content_or_path: str | Path,
    *,
    filename: str = "SKILL.md",
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Audit an agent skill file or markdown string offline."""
    t0 = time.perf_counter()
    pol = _resolve_policy(policy)
    try:
        if isinstance(content_or_path, Path) or (
            isinstance(content_or_path, str)
            and "\n" not in content_or_path
            and Path(content_or_path).exists()
        ):
            p = Path(content_or_path)
            res = scan_skill(p)
            target = str(p)
        else:
            res = scan_snippet(str(content_or_path), filename=filename, subcommand="skill")
            target = filename
        return _decide(list(res.findings), pol, t0=t0, metadata={"target": target})
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=filename)


def scan_path(
    path: str | Path,
    *,
    modules: list[str] | None = None,
    policy: Policy | RemMapPolicy | None = None,
) -> Decision:
    """Run RemMap's offline auto-scanner on a file or directory and return a typed Decision."""
    t0 = time.perf_counter()
    p = Path(path)
    pol = _resolve_policy(policy) if policy is not None else Policy.load(p)
    try:
        selected_modules = modules if modules is not None else pol.scan.modules
        result: ScanResult = scan_auto(
            str(p),
            modules=selected_modules,
            disable_modules=pol.scan.disable_modules,
            profile=pol.scan.profile,
        )
        baseline_fps = load_baseline(pol.scan.baseline_path) if pol.scan.baseline_path else set()
        result = apply_policy(result, pol.scan, baseline_fps=baseline_fps, target_root=p)
        return _decide(
            list(result.findings),
            pol,
            t0=t0,
            metadata={
                "target": str(p),
                "files_scanned": result.files_scanned,
                "scanners_run": list(result.scanners_run),
                "suppressed": result.suppressed,
            },
        )
    except Exception as exc:  # pragma: no cover
        return _error_decision(exc, pol, t0=t0, target=str(p))
