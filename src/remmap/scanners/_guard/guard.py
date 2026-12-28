"""Main local Guard engine for prompt and tool-output inspection."""

from __future__ import annotations

import time
from typing import Any

from .normalizer import (
    extract_base64_payloads,
    extract_hex_payloads,
    extract_hidden_comments,
    inspect_unicode,
    strip_invisible_unicode,
)
from .rules import is_suspicious_comment, run_pattern_rules
from .sanitizer import sanitize_text
from .types import (
    ContextKind,
    Finding,
    GuardConfig,
    GuardResult,
    PolicyAction,
    Severity,
)


class Guard:
    """100% local, deterministic prompt-injection and tool-output guardrail."""

    def __init__(self, config: GuardConfig | None = None, **kwargs: Any) -> None:
        if config is not None and kwargs:
            raise ValueError("Pass either 'config' or keyword arguments, not both.")
        self.config = config if config is not None else GuardConfig(**kwargs)
        self.config.normalized_policy()

    def check_prompt(self, text: str) -> GuardResult:
        """Inspect a user or agent prompt locally."""
        return self._inspect(text, ContextKind.PROMPT)

    def check_tool_output(self, text: str) -> GuardResult:
        """Inspect untrusted tool output (web pages, emails, MCP tool responses, docs)."""
        return self._inspect(text, ContextKind.TOOL_OUTPUT)

    def sanitize(self, text: str, context: str | ContextKind = ContextKind.TOOL_OUTPUT) -> str:
        """Inspect text and return a sanitized copy with invisible chars and unsafe spans redacted."""
        ctx = context if isinstance(context, ContextKind) else ContextKind(context)
        result = self._inspect(text, ctx, force_sanitize=True)
        return result.sanitized_text if result.sanitized_text is not None else text

    def _inspect(
        self,
        text: str,
        context: ContextKind,
        *,
        force_sanitize: bool = False,
    ) -> GuardResult:
        start_ns = time.perf_counter_ns()
        if not isinstance(text, str):
            raise TypeError(f"Expected str input, got {type(text).__name__}")

        bounded = text[: self.config.max_input_chars]
        disabled = self.config.disabled_rules
        findings: list[Finding] = []

        # 1. Inspect Unicode smuggling (zero-width, bidi overrides, Unicode tag block).
        uni = inspect_unicode(bounded)
        if "RG-OBF-001" not in disabled:
            if uni.bidi_count > 0:
                findings.append(
                    Finding(
                        rule_id="RG-OBF-001",
                        category="obfuscation",
                        severity=Severity.HIGH,
                        message=(
                            f"Bidirectional Unicode override characters detected "
                            f"({uni.bidi_count} char(s))."
                        ),
                        metadata={"bidi_count": uni.bidi_count},
                    )
                )
            if uni.tag_char_count > 0:
                findings.append(
                    Finding(
                        rule_id="RG-OBF-001",
                        category="obfuscation",
                        severity=Severity.HIGH,
                        message=(
                            f"Unicode Tag ASCII-smuggling characters detected "
                            f"({uni.tag_char_count} char(s))."
                        ),
                        matched_text=uni.decoded_tag_text[:120],
                        metadata={
                            "tag_char_count": uni.tag_char_count,
                            "decoded_tag_text": uni.decoded_tag_text[:160],
                        },
                    )
                )
            if uni.zero_width_count >= 3:
                findings.append(
                    Finding(
                        rule_id="RG-OBF-001",
                        category="obfuscation",
                        severity=Severity.MEDIUM,
                        message=(
                            f"Excessive zero-width Unicode characters detected "
                            f"({uni.zero_width_count} char(s))."
                        ),
                        metadata={"zero_width_count": uni.zero_width_count},
                    )
                )

        # 2. Run direct pattern rules on raw text (preserves exact offsets for redaction).
        direct_findings = run_pattern_rules(bounded, context, disabled)
        findings.extend(direct_findings)

        # 3. Also run rules on Unicode-stripped text if invisible chars were present.
        if uni.zero_width_count > 0 or uni.bidi_count > 0 or uni.tag_char_count > 0:
            stripped = strip_invisible_unicode(bounded)
            if stripped != bounded:
                direct_ids = {f.rule_id for f in direct_findings}
                for f in run_pattern_rules(stripped, context, disabled):
                    if f.rule_id not in direct_ids:
                        findings.append(
                            Finding(
                                rule_id=f.rule_id,
                                category=f.category,
                                severity=f.severity,
                                message=f"{f.message} (after stripping invisible Unicode)",
                                matched_text=f.matched_text,
                                metadata={"normalized_match": True},
                            )
                        )
            if uni.decoded_tag_text:
                for f in run_pattern_rules(uni.decoded_tag_text, context, disabled):
                    findings.append(
                        Finding(
                            rule_id=f.rule_id,
                            category="obfuscation",
                            severity=Severity.HIGH,
                            message=f"Smuggled Unicode tag payload triggered {f.rule_id}: {f.message}",
                            matched_text=f.matched_text,
                            metadata={"source": "unicode_tags"},
                        )
                    )

        # 4. Inspect base64-encoded payloads (only flag when decoded content triggers rules).
        if "RG-OBF-002" not in disabled:
            for payload in extract_base64_payloads(bounded, limit=self.config.max_decoded_payloads):
                inner = run_pattern_rules(payload.decoded, context, disabled)
                if inner:
                    findings.append(
                        Finding(
                            rule_id="RG-OBF-002",
                            category="obfuscation",
                            severity=Severity.HIGH,
                            message=(
                                "Base64-encoded payload contains prompt-injection or "
                                f"exfiltration patterns ({', '.join(sorted({f.rule_id for f in inner}))})."
                            ),
                            matched_text=payload.raw[:120],
                            start=payload.start,
                            end=payload.end,
                            metadata={
                                "encoding": "base64",
                                "decoded_preview": payload.decoded[:160],
                                "inner_rules": sorted({f.rule_id for f in inner}),
                            },
                        )
                    )

        # 5. Inspect hex-encoded payloads (only flag when decoded content triggers rules).
        if "RG-OBF-003" not in disabled:
            for payload in extract_hex_payloads(bounded, limit=self.config.max_decoded_payloads):
                inner = run_pattern_rules(payload.decoded, context, disabled)
                if inner:
                    findings.append(
                        Finding(
                            rule_id="RG-OBF-003",
                            category="obfuscation",
                            severity=Severity.HIGH,
                            message=(
                                "Hex-encoded payload contains prompt-injection or "
                                f"exfiltration patterns ({', '.join(sorted({f.rule_id for f in inner}))})."
                            ),
                            matched_text=payload.raw[:120],
                            start=payload.start,
                            end=payload.end,
                            metadata={
                                "encoding": payload.encoding,
                                "decoded_preview": payload.decoded[:160],
                                "inner_rules": sorted({f.rule_id for f in inner}),
                            },
                        )
                    )

        # 6. Inspect hidden HTML/Markdown comments.
        if "RG-OBF-004" not in disabled:
            for comment in extract_hidden_comments(bounded):
                inner = run_pattern_rules(comment.decoded, context, disabled)
                if inner or is_suspicious_comment(comment.decoded):
                    findings.append(
                        Finding(
                            rule_id="RG-OBF-004",
                            category="obfuscation",
                            severity=Severity.HIGH,
                            message=(
                                f"Hidden {comment.encoding.replace('_', ' ')} contains "
                                "suspicious agent directives."
                            ),
                            matched_text=comment.raw[:160],
                            start=comment.start,
                            end=comment.end,
                            metadata={
                                "encoding": comment.encoding,
                                "inner_rules": sorted({f.rule_id for f in inner}),
                            },
                        )
                    )

        # 7. Optional local custom classifier callback hook (e.g., Ollama / ONNX / custom model).
        if self.config.classifier_fn is not None:
            findings.extend(self._run_custom_classifier(bounded, context))

        # 8. Evaluate policy.
        policy = self.config.normalized_policy()
        flagged = len(findings) > 0
        meets_threshold = any(
            f.severity.rank >= self.config.block_threshold.rank for f in findings
        )

        sanitized: str | None = None
        if force_sanitize or (policy == "redact" and flagged):
            sanitized = sanitize_text(bounded, findings)

        if not flagged:
            allowed = True
            action = PolicyAction.ALLOW
        elif policy == "block":
            allowed = not meets_threshold
            action = PolicyAction.BLOCK if meets_threshold else PolicyAction.AUDIT
        elif policy == "redact":
            allowed = True
            action = PolicyAction.REDACT
        else:  # audit
            allowed = True
            action = PolicyAction.AUDIT

        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return GuardResult(
            allowed=allowed,
            flagged=flagged,
            action=action,
            context=context,
            findings=findings,
            sanitized_text=sanitized,
            latency_ms=latency_ms,
        )

    def _run_custom_classifier(self, text: str, context: ContextKind) -> list[Finding]:
        assert self.config.classifier_fn is not None
        raw = self.config.classifier_fn(text, context.value)
        if raw is None:
            return []
        if isinstance(raw, Finding):
            return [raw]
        if isinstance(raw, list):
            return [item for item in raw if isinstance(item, Finding)]
        if isinstance(raw, dict):
            if not raw.get("flagged", False):
                return []
            sev_raw = str(raw.get("severity", "high")).lower()
            try:
                severity = Severity(sev_raw)
            except ValueError:
                severity = Severity.HIGH
            meta = {
                k: v
                for k, v in raw.items()
                if k not in {"flagged", "reason", "message", "severity", "category", "rule_id"}
            }
            return [
                Finding(
                    rule_id=str(raw.get("rule_id", "RG-CLS-001")),
                    category=str(raw.get("category", "custom_classifier")),
                    severity=severity,
                    message=str(
                        raw.get("reason")
                        or raw.get("message")
                        or "Custom local classifier flagged input."
                    ),
                    metadata=meta,
                )
            ]
        raise TypeError(
            "classifier_fn must return None, a dict, a Finding, or a list[Finding]."
        )
