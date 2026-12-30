"""Structured JSONL and OCSF 1.3.0 audit event sinks for RemMap middleware.

Thread-safe, secret-redacted, and directly compatible with remmap siem
collector templates (watch.jsonl / OCSF 1.3.0 class_uid=2001).
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable

from remmap import __version__
from remmap.embed import Decision, redact_secrets
from remmap.formatters import finding_to_ocsf


@dataclass(frozen=True)
class AuditEvent:
    """Structured audit record emitted for every guarded tool invocation."""

    timestamp: str
    tool_name: str
    phase: str
    verdict: str
    mode: str
    reason: str
    policy_rule: str
    latency_ms: float
    finding_count: int
    max_severity: str | None
    findings: list[dict[str, Any]] = field(default_factory=list)
    framework: str = "generic"
    server_name: str | None = None
    redacted_excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_decision(
        cls,
        decision: Decision,
        *,
        tool_name: str,
        phase: str,
        framework: str = "generic",
        server_name: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        return cls(
            timestamp=now,
            tool_name=tool_name,
            phase=phase,
            verdict=decision.verdict,
            mode=decision.mode,
            reason=redact_secrets(decision.reason, max_chars=300),
            policy_rule=decision.policy_rule,
            latency_ms=round(decision.latency_ms, 3),
            finding_count=len(decision.findings),
            max_severity=decision.max_severity.value if decision.max_severity else None,
            findings=[f.to_dict() for f in decision.findings],
            framework=framework,
            server_name=server_name,
            redacted_excerpt=redact_secrets(decision.redacted_excerpt, max_chars=200),
            metadata=dict(metadata or {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "remmap.middleware.audit.v1",
            "timestamp": self.timestamp,
            "tool_name": self.tool_name,
            "server_name": self.server_name,
            "framework": self.framework,
            "phase": self.phase,
            "verdict": self.verdict,
            "mode": self.mode,
            "reason": self.reason,
            "policy_rule": self.policy_rule,
            "latency_ms": self.latency_ms,
            "finding_count": self.finding_count,
            "max_severity": self.max_severity,
            "findings": self.findings,
            "redacted_excerpt": self.redacted_excerpt,
            "metadata": self.metadata,
        }


def decision_to_ocsf_events(
    decision: Decision,
    *,
    tool_name: str,
    phase: str,
    framework: str = "generic",
    server_name: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Convert a middleware Decision into one or more OCSF 1.3.0 Security Finding events."""
    ts = now or datetime.now(timezone.utc)
    if decision.findings:
        events: list[dict[str, Any]] = []
        for f in decision.findings:
            ev = finding_to_ocsf(f, now=ts)
            ev["unmapped"]["middleware"] = {
                "tool_name": tool_name,
                "server_name": server_name,
                "framework": framework,
                "phase": phase,
                "verdict": decision.verdict,
                "mode": decision.mode,
                "policy_rule": decision.policy_rule,
                "latency_ms": round(decision.latency_ms, 3),
            }
            events.append(ev)
        return events

    epoch_ms = int(ts.timestamp() * 1000)
    iso_dt = ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return [
        {
            "class_uid": 2001,
            "class_name": "Security Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "activity_name": "Create",
            "type_uid": 200101,
            "type_name": "Security Finding: Create",
            "severity_id": 1,
            "severity": "Informational",
            "status_id": 1,
            "status": "New",
            "time": epoch_ms,
            "time_dt": iso_dt,
            "metadata": {
                "version": "1.3.0",
                "product": {
                    "name": "RemMap",
                    "vendor_name": "RemMap",
                    "version": __version__,
                    "uid": "remmap",
                },
            },
            "analytic": {
                "name": "remmap.middleware",
                "uid": "remmap.middleware",
                "type_id": 1,
                "type": "Rule",
                "category": "middleware",
            },
            "finding": {
                "title": f"Tool {phase} allowed: {tool_name}",
                "desc": decision.reason or "Allowed by RemMap middleware.",
                "types": ["RemMap/middleware"],
            },
            "resources": [
                {
                    "name": f"{server_name}:{tool_name}" if server_name else tool_name,
                    "type": "agent_tool",
                }
            ],
            "unmapped": {
                "middleware": {
                    "tool_name": tool_name,
                    "server_name": server_name,
                    "framework": framework,
                    "phase": phase,
                    "verdict": decision.verdict,
                    "mode": decision.mode,
                    "policy_rule": decision.policy_rule,
                    "latency_ms": round(decision.latency_ms, 3),
                }
            },
        }
    ]


@runtime_checkable
class AuditSink(Protocol):
    """Protocol implemented by all middleware audit sinks."""

    def emit(self, event: AuditEvent, decision: Decision) -> None:
        ...


class MemoryAuditSink:
    """In-memory sink useful for testing, assertions, and custom inspection."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def emit(self, event: AuditEvent, decision: Decision) -> None:
        with self._lock:
            self.events.append(event)

    def clear(self) -> None:
        with self._lock:
            self.events.clear()


class CallbackAuditSink:
    """Forward each AuditEvent to a user-provided callable."""

    def __init__(self, callback: Callable[[AuditEvent], None]) -> None:
        self._callback = callback

    def emit(self, event: AuditEvent, decision: Decision) -> None:
        self._callback(event)


class JsonlAuditSink:
    """Thread-safe newline-delimited JSON audit log sink (compatible with watch.jsonl)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def emit(self, event: AuditEvent, decision: Decision) -> None:
        line = json.dumps(event.to_dict(), separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class OcsfAuditSink:
    """Thread-safe OCSF 1.3.0 JSONL sink (directly ingestible by Splunk/Elastic/Sentinel/Wazuh/Datadog)."""

    def __init__(self, path: str | Path, *, include_allows: bool = False) -> None:
        self.path = Path(path)
        self.include_allows = include_allows
        self._lock = threading.Lock()

    def emit(self, event: AuditEvent, decision: Decision) -> None:
        if not self.include_allows and not decision.findings and decision.verdict == "allow":
            return
        records = decision_to_ocsf_events(
            decision,
            tool_name=event.tool_name,
            phase=event.phase,
            framework=event.framework,
            server_name=event.server_name,
        )
        lines = [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records]
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                for line in lines:
                    fh.write(line + "\n")
