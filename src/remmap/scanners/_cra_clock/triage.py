"""Deterministic CRA Article 14 reportability triage."""

from __future__ import annotations

from typing import Any, Callable

from . import DISCLAIMER, SOURCE_NOTE, __version__
from .feeds import check_feeds, normalize_cve

KINDS = ("vulnerability", "incident")
TRISTATE = ("yes", "no", "unknown")


def _tri(value: Any, label: str) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "yes" if value else "no"
    v = str(value).strip().lower()
    if v in ("yes", "true", "y", "1"):
        return "yes"
    if v in ("no", "false", "n", "0"):
        return "no"
    if v in ("unknown", ""):
        return "unknown"
    raise ValueError(f"Invalid {label}: {value!r} (use yes, no, or unknown)")


def triage(
    kind: str,
    *,
    actively_exploited: Any = None,
    reliable_evidence: Any = None,
    severe_impact: Any = None,
    affects_protection: Any = None,
    malicious_code: Any = None,
    cve: str | None = None,
    check_feeds_live: bool = False,
    fetch: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError("kind must be 'vulnerability' or 'incident'")

    cve_id = normalize_cve(cve) if cve else None
    feed_results: list[dict[str, Any]] = []
    feed_exploited = False
    if check_feeds_live:
        if not cve_id:
            raise ValueError("--check-feeds requires --cve")
        feed_results = check_feeds(cve_id, fetch) if fetch else check_feeds(cve_id)
        feed_exploited = any(r.get("known_exploited") for r in feed_results)

    reasons: list[str] = []
    questions: list[str] = []

    if kind == "vulnerability":
        exploited = _tri(actively_exploited, "actively-exploited")
        evidence = _tri(reliable_evidence, "reliable-evidence")
        basis = [
            "Art. 14(1): manufacturers must notify any actively exploited vulnerability contained in the product with digital elements that they become aware of.",
            "Art. 3(42): an actively exploited vulnerability is one for which there is reliable evidence that a malicious actor has exploited it in a system without permission of the system owner.",
        ]
        if exploited == "yes" and evidence != "no":
            verdict = "reportable"
            reasons.append("The vulnerability is marked as actively exploited.")
            if evidence == "unknown":
                questions.append("Confirm there is reliable evidence of exploitation by a malicious actor (Art. 3(42)).")
        elif exploited == "yes" and evidence == "no":
            verdict = "needs_review"
            reasons.append("Marked actively exploited, but reliable evidence of exploitation is marked absent.")
        elif exploited == "no":
            verdict = "not_reportable_under_art_14"
            reasons.append("The vulnerability is marked as not actively exploited; Art. 14(1) applies to actively exploited vulnerabilities.")
            reasons.append("Voluntary notification of other vulnerabilities is possible under Art. 15(1).")
        elif feed_exploited:
            verdict = "potentially_reportable"
            reasons.append("A public exploited-vulnerability feed lists this CVE as known exploited.")
            questions.append("Confirm the vulnerability is contained in your product with digital elements and that you are aware of the exploitation.")
        else:
            verdict = "insufficient_information"
            questions.append("Is there reliable evidence that a malicious actor has exploited this vulnerability (Art. 3(42))?")
        timeline_ref = "Art. 14(2)"
        deadlines = [
            {"stage": "early_warning", "basis": "Art. 14(2)(a)", "due": "within 24 hours of becoming aware"},
            {"stage": "notification", "basis": "Art. 14(2)(b)", "due": "within 72 hours of becoming aware"},
            {"stage": "final_report", "basis": "Art. 14(2)(c)", "due": "no later than 14 days after a corrective or mitigating measure is available"},
        ]
    else:
        severe = _tri(severe_impact, "severe-impact")
        cia = _tri(affects_protection, "affects-protection")
        code = _tri(malicious_code, "malicious-code")
        basis = [
            "Art. 14(3): manufacturers must notify any severe incident having an impact on the security of the product with digital elements that they become aware of.",
            "Art. 14(5)(a): severe where the incident negatively affects or is capable of negatively affecting the product's ability to protect the availability, authenticity, integrity or confidentiality of sensitive or important data or functions.",
            "Art. 14(5)(b): severe where the incident has led or is capable of leading to the introduction or execution of malicious code in the product or in the network and information systems of a user.",
        ]
        criteria = {"art_14_5_a": cia, "art_14_5_b": code}
        if severe == "yes" or cia == "yes" or code == "yes":
            verdict = "reportable"
            if severe == "yes":
                reasons.append("The incident is marked as severe.")
            if cia == "yes":
                reasons.append("Criterion Art. 14(5)(a) is met.")
            if code == "yes":
                reasons.append("Criterion Art. 14(5)(b) is met.")
        elif severe == "no" or (cia == "no" and code == "no"):
            verdict = "not_reportable_under_art_14"
            reasons.append("The incident is marked as not severe under Art. 14(5).")
            reasons.append("Voluntary notification of other incidents is possible under Art. 15(2).")
        else:
            verdict = "insufficient_information"
            questions.append("Does the incident meet Art. 14(5)(a) (protection of sensitive or important data or functions) or Art. 14(5)(b) (malicious code)?")
        timeline_ref = "Art. 14(4)"
        deadlines = [
            {"stage": "early_warning", "basis": "Art. 14(4)(a)", "due": "within 24 hours of becoming aware"},
            {"stage": "notification", "basis": "Art. 14(4)(b)", "due": "within 72 hours of becoming aware"},
            {"stage": "final_report", "basis": "Art. 14(4)(c)", "due": "within one month after submission of the incident notification under Art. 14(4)(b)"},
        ]

    if verdict in ("reportable", "potentially_reportable"):
        reasons.append("Notifications are submitted via the single reporting platform (Art. 14(1), 14(3), 14(7)).")
        reasons.append("Inform impacted users, and where appropriate all users, under Art. 14(8).")

    result: dict[str, Any] = {
        "tool": "remmap-cra-clock",
        "version": __version__,
        "command": "triage",
        "kind": kind,
        "verdict": verdict,
        "statutory_basis": basis,
        "reasons": reasons,
        "open_questions": questions,
        "cve": cve_id,
        "timeline_reference": timeline_ref,
        "timeline": deadlines,
        "network_used": bool(check_feeds_live),
        "source_note": SOURCE_NOTE,
        "disclaimer": DISCLAIMER,
    }
    if kind == "incident":
        result["severity_criteria"] = criteria
    if check_feeds_live:
        result["feed_checks"] = feed_results
    return result
