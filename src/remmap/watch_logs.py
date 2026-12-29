"""Opt-in existing OS log readers and secret scrubbing for 'remmap watch'.

Reads existing host logs (Windows Sysmon/Event Log, Linux auditd/journald/syslog/
Sysmon for Linux, macOS unified log, plus custom paths) filtered strictly to
AI/LLM/agent activity, with graceful unprivileged fallback. Never installs a
kernel collector or requests elevation.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Strict AI/LLM/agent activity filter keywords
AI_LOG_KEYWORDS = (
    "ollama",
    "llama-server",
    "llama.cpp",
    "vllm",
    "litellm",
    "claude",
    "codex",
    "openclaw",
    "mcp.json",
    "mcp server",
    "skill.md",
    "claude.md",
    "agents.md",
    ".cursorrules",
)
_APPLE_SYSTEM_RE = re.compile(
    r"(?:^|/)(?:System/|usr/libexec/|usr/sbin/)|com\.apple\.|loginwindow|kernel_task",
    re.IGNORECASE,
)
_AI_FILTER_RE = re.compile("|".join(re.escape(k) for k in AI_LOG_KEYWORDS), re.IGNORECASE)

# Secret scrubbing patterns (applied before ANY event is written locally)
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|authorization)['\"]?\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})"), r"\1[REDACTED]"),
)


def scrub_secrets(text: str) -> str:
    """Redact API keys, tokens, auth headers, JWTs, and private keys from text."""
    cur = text
    for pat, repl in _SECRET_PATTERNS:
        cur = pat.sub(repl, cur)
    return cur


_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?:^|[_.-])(?:api[_-]?key|apikey|secret|password|passwd|pwd|token|authorization|private[_-]?key)$"
)
_REDACTED_OR_REFERENCE_RE = re.compile(r"^(?:\[REDACTED(?:[_:][A-Za-z0-9_-]+)?\]|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*)$")


def scrub_obj(obj: Any) -> Any:
    """Recursively scrub secrets from strings inside JSON-serializable structures."""
    if isinstance(obj, str):
        return scrub_secrets(obj)
    if isinstance(obj, list):
        return [scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k) if isinstance(k, str) else ""
            if (
                isinstance(v, str)
                and v
                and _SENSITIVE_FIELD_RE.search(normalized)
                and not _REDACTED_OR_REFERENCE_RE.match(v)
            ):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = scrub_obj(v)
        return cleaned
    return obj


@dataclass
class LogHit:
    source: str
    message: str
    timestamp: str | None = None
    process: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "message": self.message,
            "timestamp": self.timestamp,
            "process": self.process,
        }


@dataclass
class LogReadSummary:
    hits: list[LogHit] = field(default_factory=list)
    sources_read: list[str] = field(default_factory=list)
    fallbacks: list[str] = field(default_factory=list)


def _read_tail_file(
    path: Path,
    source_name: str,
    max_lines: int = 200,
    *,
    start_offset: int = 0,
) -> tuple[list[LogHit], str | None, int]:
    try:
        size = path.stat().st_size
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            if start_offset > 0:
                if start_offset > size:
                    start_offset = 0
                fh.seek(start_offset)
            raw = fh.read()
            new_offset = fh.tell()
    except PermissionError:
        return [], f"{source_name}: permission denied ({path}); fell back to unprivileged sources", start_offset
    except FileNotFoundError:
        return [], f"{source_name}: not present ({path})", start_offset
    except OSError as exc:
        return [], f"{source_name}: unreadable ({exc})", start_offset

    hits: list[LogHit] = []
    lines = raw.splitlines()
    if start_offset <= 0:
        lines = lines[-max_lines:]
    for line in lines:
        if _AI_FILTER_RE.search(line):
            hits.append(LogHit(source=source_name, message=line[:500]))
    return hits, None, new_offset


def _read_macos_unified_log(window_seconds: int = 300) -> tuple[list[LogHit], str | None]:
    log_bin = "/usr/bin/log"
    if not os.path.exists(log_bin):
        return [], "macos:unified_log: /usr/bin/log not found"
    minutes = max(1, (window_seconds + 59) // 60)
    predicate = (
        'eventMessage CONTAINS[c] "ollama" OR eventMessage CONTAINS[c] "vllm" OR '
        'eventMessage CONTAINS[c] "llama-server" OR eventMessage CONTAINS[c] "claude" OR '
        'eventMessage CONTAINS[c] "mcp.json" OR eventMessage CONTAINS[c] "mcp server"'
    )
    try:
        proc = subprocess.run(
            [log_bin, "show", "--last", f"{minutes}m", "--style", "ndjson", "--predicate", predicate],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"macos:unified_log: fallback ({exc})"

    if proc.returncode != 0:
        return [], f"macos:unified_log: unprivileged fallback (exit {proc.returncode})"

    hits: list[LogHit] = []
    for line in proc.stdout.splitlines()[:100]:
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = str(ev.get("eventMessage") or "")
        process = str(ev.get("processImagePath") or ev.get("process") or "")
        if process and _APPLE_SYSTEM_RE.search(process):
            continue
        if msg and _AI_FILTER_RE.search(msg):
            hits.append(
                LogHit(
                    source="macos:unified_log",
                    message=msg[:500],
                    timestamp=ev.get("timestamp"),
                    process=process or None,
                )
            )
    return hits, None


def _read_linux_journald(window_seconds: int = 300) -> tuple[list[LogHit], str | None]:
    jctl = shutil.which("journalctl")
    if not jctl:
        return [], "linux:journald: journalctl not found"
    try:
        proc = subprocess.run(
            [jctl, "--since", f"-{max(60, window_seconds)}s", "-o", "json", "--no-pager", "-n", "200"],
            capture_output=True,
            text=True,
            timeout=4.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"linux:journald: fallback ({exc})"
    if proc.returncode != 0:
        return [], f"linux:journald: unprivileged fallback (exit {proc.returncode})"

    hits: list[LogHit] = []
    for line in proc.stdout.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = str(ev.get("MESSAGE") or "")
        if msg and _AI_FILTER_RE.search(msg):
            hits.append(
                LogHit(
                    source="linux:journald",
                    message=msg[:500],
                    process=ev.get("_COMM"),
                )
            )
    return hits, None


def _read_windows_eventlog(channel: str, source_name: str) -> tuple[list[LogHit], str | None]:
    wevt = shutil.which("wevtutil")
    if not wevt:
        return [], f"{source_name}: wevtutil not found"
    try:
        proc = subprocess.run(
            [wevt, "qe", channel, "/c:50", "/rd:true", "/f:text"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"{source_name}: fallback ({exc})"
    if proc.returncode != 0:
        return [], f"{source_name}: unprivileged fallback (exit {proc.returncode})"

    hits: list[LogHit] = []
    for line in proc.stdout.splitlines():
        if _AI_FILTER_RE.search(line):
            hits.append(LogHit(source=source_name, message=line.strip()[:500]))
    return hits, None


def read_os_logs(
    *,
    enabled: bool,
    windows_sources: list[str],
    linux_sources: list[str],
    macos_sources: list[str],
    custom_paths: list[str],
    window_seconds: int = 300,
    strip_secrets: bool = True,
    file_offsets: dict[str, int] | None = None,
) -> tuple[LogReadSummary, dict[str, int]]:
    """Read opt-in OS and custom log sources filtered to AI activity, with graceful fallback."""
    summary = LogReadSummary()
    offsets = dict(file_offsets or {})
    if not enabled:
        return summary, offsets

    sys_name = platform.system()

    if sys_name == "Darwin":
        if "unified_log" in macos_sources:
            hits, fb = _read_macos_unified_log(window_seconds)
            if fb:
                summary.fallbacks.append(fb)
            else:
                summary.sources_read.append("macos:unified_log")
                summary.hits.extend(hits)
    elif sys_name == "Linux":
        if "journald" in linux_sources:
            hits, fb = _read_linux_journald(window_seconds)
            if fb:
                summary.fallbacks.append(fb)
            else:
                summary.sources_read.append("linux:journald")
                summary.hits.extend(hits)
        if "auditd" in linux_sources:
            key = "linux:auditd"
            hits, fb, offsets[key] = _read_tail_file(
                Path("/var/log/audit/audit.log"), key, start_offset=int(offsets.get(key, 0))
            )
            if fb:
                summary.fallbacks.append(fb)
            else:
                summary.sources_read.append(key)
                summary.hits.extend(hits)
        if "syslog" in linux_sources:
            found_syslog = False
            for candidate in (Path("/var/log/syslog"), Path("/var/log/messages")):
                if candidate.exists():
                    found_syslog = True
                    key = "linux:syslog"
                    hits, fb, offsets[key] = _read_tail_file(
                        candidate, key, start_offset=int(offsets.get(key, 0))
                    )
                    if fb:
                        summary.fallbacks.append(fb)
                    else:
                        summary.sources_read.append(key)
                        summary.hits.extend(hits)
                    break
            if not found_syslog:
                summary.fallbacks.append(
                    "linux:syslog: no readable /var/log/syslog or /var/log/messages; journald may be the only host log"
                )
        if "sysmon-linux" in linux_sources:
            found_sysmon = False
            for candidate in (Path("/var/log/sysmon/sysmon.log"), Path("/var/log/sysmon.log")):
                if candidate.exists():
                    found_sysmon = True
                    key = "linux:sysmon-linux"
                    hits, fb, offsets[key] = _read_tail_file(
                        candidate, key, start_offset=int(offsets.get(key, 0))
                    )
                    if fb:
                        summary.fallbacks.append(fb)
                    else:
                        summary.sources_read.append(key)
                        summary.hits.extend(hits)
                    break
            if not found_sysmon:
                summary.fallbacks.append("linux:sysmon-linux: Sysmon for Linux log not present")
    elif sys_name == "Windows":
        if "sysmon" in windows_sources:
            hits, fb = _read_windows_eventlog("Microsoft-Windows-Sysmon/Operational", "windows:sysmon")
            if fb:
                summary.fallbacks.append(fb)
            else:
                summary.sources_read.append("windows:sysmon")
                summary.hits.extend(hits)
        if "eventlog" in windows_sources:
            hits, fb = _read_windows_eventlog("Application", "windows:eventlog")
            if fb:
                summary.fallbacks.append(fb)
            else:
                summary.sources_read.append("windows:eventlog")
                summary.hits.extend(hits)

    for raw_p in custom_paths:
        p = Path(raw_p).expanduser()
        key = f"custom:{p}"
        hits, fb, offsets[key] = _read_tail_file(p, f"custom:{p.name}", start_offset=int(offsets.get(key, 0)))
        if fb:
            summary.fallbacks.append(fb)
        else:
            summary.sources_read.append(f"custom:{p.name}")
            summary.hits.extend(hits)

    if strip_secrets:
        for h in summary.hits:
            h.message = scrub_secrets(h.message)

    return summary, offsets
