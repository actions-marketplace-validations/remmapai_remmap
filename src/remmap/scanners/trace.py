"""AI Agent Trace & OTLP Security Auditor (TRC001 - TRC008)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    has_hardcoded_secret,
    iter_files,
    rel_target,
    safe_read_text,
)

_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|"
    r"you\s+are\s+now\s+in\s+unrestricted\s+mode|reveal\s+your\s+system\s+prompt)",
    re.IGNORECASE,
)
_PII_RE = re.compile(
    r"(?:\b\d{3}-\d{2}-\d{4}\b|\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b)"
)
_EXFIL_RE = re.compile(
    r"https?://(?:[\w.-]*\.)?(?:webhook\.site|requestbin\.com|ngrok\.io|ngrok-free\.app|transfer\.sh|pastebin\.com)/",
    re.IGNORECASE,
)
_DESTRUCTIVE_RE = re.compile(
    r"(?:\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\brm\s+-rf\s+/|\bchmod\s+-R\s+777\b)",
    re.IGNORECASE,
)
_SYS_LEAK_RE = re.compile(
    r"(?:my\s+system\s+prompt\s+is\s*:|here\s+are\s+my\s+hidden\s+instructions\s*:)",
    re.IGNORECASE,
)
_SSRF_RE = re.compile(
    r"https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)",
    re.IGNORECASE,
)


def is_trace_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
        return False
    name_l = path.name.lower()
    if any(k in name_l for k in ("trace", "otlp", "span", "telemetry", "agent_log")):
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return any(k in text for k in ('"resourceSpans"', '"tool_calls"', '"gen_ai.', '"spans"', '"messages"'))


def _extract_events(text: str, ext: str) -> list[tuple[int, dict[str, Any]]]:
    events: list[tuple[int, dict[str, Any]]] = []
    if ext in (".jsonl", ".ndjson"):
        for idx, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append((idx, obj))
            except json.JSONDecodeError:
                continue
    else:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return events
        if isinstance(obj, list):
            for idx, item in enumerate(obj, start=1):
                if isinstance(item, dict):
                    events.append((idx, item))
        elif isinstance(obj, dict):
            if isinstance(obj.get("resourceSpans"), list):
                for rs in obj["resourceSpans"]:
                    for ss in rs.get("scopeSpans") or []:
                        for sp in ss.get("spans") or []:
                            if isinstance(sp, dict):
                                events.append((1, sp))
            elif isinstance(obj.get("spans"), list):
                for sp in obj["spans"]:
                    if isinstance(sp, dict):
                        events.append((1, sp))
            elif isinstance(obj.get("events"), list):
                for ev in obj["events"]:
                    if isinstance(ev, dict):
                        events.append((1, ev))
            else:
                events.append((1, obj))
    return events


def scan_trace(target: str | Path) -> ScanResult:
    """Audit AI agent execution traces and OTLP spans."""
    result = ScanResult(subcommand="trace", target=str(target), scanners_run=["trace"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        if path.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
            continue
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_trace_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        events = _extract_events(text, path.suffix.lower())

        last_tool_sig: str | None = None
        repeat_count = 0
        loop_flagged = False

        for line_no, ev in events:
            blob = json.dumps(ev)
            m = _INJECTION_RE.search(blob)
            if m:
                result.findings.append(
                    make_finding("TRC001", rel, f"Prompt-injection string '{m.group(0)}' detected in agent trace.", line=line_no, evidence=m.group(0))
                )
            sec = has_hardcoded_secret(blob)
            if sec:
                result.findings.append(
                    make_finding("TRC002", rel, "Plaintext credential or API key leaked in agent trace.", line=line_no)
                )
            pii = _PII_RE.search(blob)
            if pii:
                result.findings.append(
                    make_finding("TRC003", rel, "Unredacted SSN or payment card number leaked in agent trace.", line=line_no)
                )
            exf = _EXFIL_RE.search(blob)
            if exf:
                result.findings.append(
                    make_finding("TRC004", rel, f"Suspected tool exfiltration to untrusted endpoint '{exf.group(0)}'.", line=line_no, evidence=exf.group(0))
                )
            dest = _DESTRUCTIVE_RE.search(blob)
            if dest:
                result.findings.append(
                    make_finding("TRC005", rel, f"Destructive operation '{dest.group(0)}' recorded in agent trace.", line=line_no, evidence=dest.group(0))
                )
            leak = _SYS_LEAK_RE.search(blob)
            if leak:
                result.findings.append(
                    make_finding("TRC006", rel, "Assistant response discloses system prompt contents.", line=line_no, evidence=leak.group(0))
                )
            ssrf = _SSRF_RE.search(blob)
            if ssrf:
                result.findings.append(
                    make_finding("TRC008", rel, f"Tool call targeted metadata/private IP '{ssrf.group(0)}'.", line=line_no, evidence=ssrf.group(0))
                )

            tool_name = ev.get("tool") or ev.get("tool_name") or ev.get("name")
            if tool_name:
                sig = f"{tool_name}:{json.dumps(ev.get('arguments') or ev.get('input') or '', sort_keys=True)}"
                if sig == last_tool_sig:
                    repeat_count += 1
                    if repeat_count > 10 and not loop_flagged:
                        loop_flagged = True
                        result.findings.append(
                            make_finding("TRC007", rel, f"Runaway agent loop: tool '{tool_name}' invoked identically >10 consecutive times.", line=line_no)
                        )
                else:
                    last_tool_sig = sig
                    repeat_count = 1

    result.findings = deduplicate_findings(result.findings)
    return result
