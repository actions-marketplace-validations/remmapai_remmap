"""OpenTelemetry GenAI / Agent Telemetry & PII-in-Traces Linter (TL000, TL001-TL006, TL101-TL108)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import RULES, make_finding
from remmap.scanners._telemetry_lint import config_audit as _tl_cfg
from remmap.scanners._telemetry_lint import logs_audit as _tl_logs
from remmap.scanners._telemetry_lint import scrub as _tl_scrub
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target, safe_read_text

_OTEL_CONFIG_HINTS = ("OTEL_", "CLAUDE_CODE_ENABLE_TELEMETRY", "otel_exporter", "otlp", "gen_ai.")
_OTEL_CONFIG_EXTS = {".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".plist"}
_OTEL_NON_CONFIG_EXTS = {".md", ".mdx", ".rst", ".txt", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".rb"}


def is_telemetry_file(path: Path, text: str | None = None) -> bool:
    name = path.name.lower()
    ext = path.suffix.lower()
    if ext in _OTEL_NON_CONFIG_EXTS or ".test." in name or ".spec." in name:
        return False
    if name == ".env" or name.startswith(".env.") or name.endswith(".env") or (
        ("otel" in name or "telemetry" in name) and ext in _OTEL_CONFIG_EXTS
    ):
        if text is None or any(h in text for h in _OTEL_CONFIG_HINTS):
            return True
    if path.suffix.lower() in (".jsonl", ".ndjson") and text:
        if any(k in text for k in ('"gen_ai.', '"otel.', '"tool_name"', '"event.name"')):
            return True
    return False


def _convert_tl_findings(raw_findings: list[Any], root: Path) -> list[Finding]:
    out: list[Finding] = []
    for f in raw_findings:
        rid = getattr(f, "rule_id", "")
        if rid not in RULES:
            continue
        raw_sev = str(getattr(f, "severity", "medium")).lower()
        sev = (
            Severity.CRITICAL if raw_sev == "critical"
            else Severity.HIGH if raw_sev in ("high", "error")
            else Severity.MEDIUM if raw_sev in ("medium", "warning")
            else Severity.LOW if raw_sev == "low"
            else Severity.INFO
        )
        fp = Path(getattr(f, "path", str(root)))
        tgt = rel_target(fp, root) if fp.exists() else str(fp)
        out.append(
            make_finding(
                rid,
                target=tgt,
                line=int(getattr(f, "line", 1) or 1),
                message=getattr(f, "message", ""),
                severity=sev,
                evidence=str(getattr(f, "sample", "") or getattr(f, "message", ""))[:200],
            )
        )
    return out


def scan_telemetry(target: str | Path, *, schema: str = "auto") -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="telemetry-lint", target=str(target))
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    cfg_files: list[str] = []
    log_files: list[str] = []
    candidates = [root] if root.is_file() else list(iter_files(root))
    for p in candidates:
        txt = safe_read_text(p)
        if txt is None:
            continue
        if p.suffix.lower() in (".jsonl", ".ndjson"):
            if root.is_file() or is_telemetry_file(p, txt):
                log_files.append(str(p))
        elif root.is_file() or is_telemetry_file(p, txt):
            cfg_files.append(str(p))

    findings: list[Finding] = []
    if cfg_files:
        cf, scanned_cfg = _tl_cfg.audit_config_paths(cfg_files)
        result.files_scanned += len(scanned_cfg)
        findings.extend(_convert_tl_findings(cf, root))
    if log_files:
        lf, _recs, scanned_logs = _tl_logs.audit_log_paths(log_files, schema=schema)
        result.files_scanned += len(scanned_logs)
        findings.extend(_convert_tl_findings(lf, root))

    result.findings = deduplicate_findings(findings)
    return result


def scrub_telemetry_text(text: str, *, path: str = "<input>") -> tuple[str, int]:
    """Redact secrets and PII from JSONL agent telemetry logs."""
    scrubbed, stats = _tl_scrub.scrub_text(text, source=path)
    redacted_count = (
        int(stats.get("secrets_redacted", 0) or 0)
        + int(stats.get("pii_redacted", 0) or 0)
        + int(stats.get("injections_neutralized", 0) or 0)
    )
    return scrubbed, redacted_count
