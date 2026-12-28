"""Baseline snapshot save/load and CI regression detection for remmap-dmarc-report."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from .model import AuditResult, Finding
from .rules import RULES_BY_ID


def build_baseline_payload(result: AuditResult) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "domains": list(result.domains),
        "dmarc_pass_rate": round(result.metrics.dmarc_pass_rate, 2),
        "total_messages": result.metrics.total_messages,
        "misconfigured_ips": sorted(
            s.source_ip for s in result.senders if s.classification == "misconfigured"
        ),
        "spoofing_ips": sorted(
            s.source_ip for s in result.senders if s.classification == "unknown_spoofing"
        ),
        "finding_fingerprints": sorted({f.fingerprint() for f in result.findings}),
    }


def write_baseline(path: Path, result: AuditResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_baseline_payload(result), indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "dmarc_pass_rate" not in data:
        raise ValueError(f"Invalid baseline file: {path}")
    return data


def apply_baseline(
    result: AuditResult,
    baseline: dict[str, Any],
    *,
    max_pass_rate_drop: float = 2.0,
) -> AuditResult:
    """Suppress known baselined findings and emit DMARC016 on pass-rate or new-sender regressions."""
    known_fps = set(baseline.get("finding_fingerprints", []))
    known_misconf = set(baseline.get("misconfigured_ips", []))
    known_spoof = set(baseline.get("spoofing_ips", []))
    base_rate = float(baseline.get("dmarc_pass_rate", 100.0))

    filtered_findings = [f for f in result.findings if f.fingerprint() not in known_fps]
    meta = RULES_BY_ID["DMARC016"]
    dom = result.domains[0] if result.domains else ""

    if result.metrics.total_messages > 0:
        drop = base_rate - result.metrics.dmarc_pass_rate
        if drop > max_pass_rate_drop:
            filtered_findings.append(
                Finding(
                    rule_id="DMARC016",
                    severity=meta.severity,
                    title=meta.title,
                    message=(
                        f"DMARC pass rate regressed from baseline {base_rate:.2f}% to "
                        f"{result.metrics.dmarc_pass_rate:.2f}% (drop of {drop:.2f} percentage points)."
                    ),
                    target=dom or "<baseline>",
                    remediation=meta.remediation,
                    domain=dom,
                    rfc_ref=meta.rfc_ref,
                    cwe=meta.cwe,
                )
            )

    new_misconf = sorted(
        {s.source_ip for s in result.senders if s.classification == "misconfigured"} - known_misconf
    )
    if new_misconf:
        filtered_findings.append(
            Finding(
                rule_id="DMARC016",
                severity="warning",
                title=meta.title,
                message=f"New misconfigured sender IP(s) not in baseline: {', '.join(new_misconf)}.",
                target=dom or "<baseline>",
                remediation=meta.remediation,
                domain=dom,
                source_ip=new_misconf[0],
                rfc_ref=meta.rfc_ref,
                cwe=meta.cwe,
            )
        )

    new_spoof = sorted(
        {s.source_ip for s in result.senders if s.classification == "unknown_spoofing"} - known_spoof
    )
    if new_spoof:
        filtered_findings.append(
            Finding(
                rule_id="DMARC016",
                severity=meta.severity,
                title=meta.title,
                message=f"New unknown/spoofing sender IP(s) not in baseline: {', '.join(new_spoof)}.",
                target=dom or "<baseline>",
                remediation=meta.remediation,
                domain=dom,
                source_ip=new_spoof[0],
                rfc_ref=meta.rfc_ref,
                cwe=meta.cwe,
            )
        )

    return replace(result, findings=tuple(filtered_findings))
