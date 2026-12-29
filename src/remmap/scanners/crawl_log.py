"""AI Crawler Access Log Attribution, Spoof Detection & robots.txt Compliance (ACL001 - ACL021)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from remmap.models import Finding, ScanResult, Severity
from remmap.rules import RULES, make_finding
from remmap.scanners._ai_crawl_log import crosscheck as _acl_cross
from remmap.scanners._ai_crawl_log import export_waf as _acl_waf
from remmap.scanners._ai_crawl_log import parsers as _acl_parsers
from remmap.scanners._ai_crawl_log import ranges as _acl_ranges
from remmap.scanners._ai_crawl_log import registry as _acl_registry
from remmap.scanners._ai_crawl_log import rules as _acl_rules
from remmap.scanners.common import deduplicate_findings, iter_files, rel_target, safe_read_text

_LOG_EXTS = {".log", ".ndjson", ".tsv", ".jsonl"}


# Source trees and documentation folders hold application data (JSONL snapshots, fixtures),
# not web-server access logs. The log-format parser skips them unless the file name says it is an access log.
_SOURCE_OR_DOC_DIRS = frozenset({
    "src", "source", "sources", "lib", "docs", "doc", "documentation", "markdown",
})
_ACCESS_LOG_NAME_HINTS = ("access", "nginx", "cloudfront", "cloudflare", "logpush", "crawl", "cdn")


def _in_source_or_doc_dir(path: Path) -> bool:
    return any(part.lower() in _SOURCE_OR_DOC_DIRS for part in Path(path).parts[:-1])


def is_crawl_log_file(path: Path, text: str | None = None) -> bool:
    if path.suffix.lower() not in _LOG_EXTS:
        return False
    if _in_source_or_doc_dir(path) and not any(k in path.name.lower() for k in _ACCESS_LOG_NAME_HINTS):
        return False
    name = path.name.lower()
    if any(k in name for k in ("access", "nginx", "cloudfront", "cloudflare", "logpush", "crawl", "cdn")):
        return True
    if text:
        sample = text.splitlines()[:10]
        fmt = _acl_parsers.detect_format_from_sample(sample)
        return fmt in ("nginx", "apache", "cloudfront", "cloudflare", "caddy", "alb")
    return False


def scan_crawl_log(
    target: str | Path,
    *,
    robots_path: str | Path | None = None,
    llms_path: str | Path | None = None,
    sitemap_path: str | Path | None = None,
    ip_mode: str = "hash",
    storm_rpm: int = 60,
) -> ScanResult:
    root = Path(target)
    result = ScanResult(subcommand="crawl-log", target=str(target))
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    files = [root] if root.is_file() else [p for p in iter_files(root) if is_crawl_log_file(p, safe_read_text(p))]
    if not files:
        return result

    robots = _acl_cross.load_robots_file(Path(robots_path)) if robots_path else None
    llms_pol = _acl_cross.load_llms_file(Path(llms_path)) if llms_path else None
    sitemap = _acl_cross.load_sitemap_file(Path(sitemap_path)) if sitemap_path else None
    verifier = _acl_registry.IPRangeVerifier.from_dict(_acl_ranges.load_bundled_ranges())

    entries = []
    files_meta: list[dict[str, Any]] = []
    privacy = _acl_parsers.IPPrivacy(mode=ip_mode)
    for fpath in files:
        stats: dict[str, Any] = {}
        try:
            for entry in _acl_parsers.iter_file(fpath, input_format="auto", privacy=privacy, stats_out=stats):
                entries.append(entry)
            result.files_scanned += 1
            files_meta.append({"file": rel_target(fpath, root), **stats, "rel": rel_target(fpath, root)})
        except Exception as exc:
            result.errors.append(f"{rel_target(fpath, root)}: {exc}")

    if not entries:
        return result

    report = _acl_rules.analyze_entries(
        entries,
        files_meta=files_meta,
        ip_mode=ip_mode,
        robots=robots,
        sitemap=sitemap,
        llms_txt=llms_pol,
        ip_verifier=verifier,
        storm_rpm=storm_rpm,
    )

    findings: list[Finding] = []
    for f in report.findings:
        rid = getattr(f, "rule_id", "")
        if rid not in RULES:
            continue
        raw_sev = str(getattr(f, "severity", "medium")).lower()
        sev = Severity.HIGH if raw_sev in ("error", "high") else (Severity.MEDIUM if raw_sev in ("warning", "medium") else Severity.INFO)
        finding_target = str(target)
        finding_line = 1
        if rid == "ACL017":
            # Report the log file itself rather than the scan root.
            msg = str(getattr(f, "message", "") or "")
            for meta in files_meta:
                mp = str(meta.get("path", ""))
                if mp and msg.startswith(mp + " "):
                    finding_target = str(meta.get("rel") or mp)
                    break
            else:
                inner = str(getattr(f, "target", "") or "")
                if inner:
                    finding_target = inner
        findings.append(
            make_finding(
                rid,
                target=finding_target,
                line=finding_line,
                message=getattr(f, "message", "") or getattr(f, "title", ""),
                severity=sev,
                evidence=str(getattr(f, "evidence", ""))[:200],
            )
        )
    result.findings = deduplicate_findings(findings)
    return result


def export_crawl_waf(
    kind: str,
    *,
    ips: list[str] | None = None,
    user_agents: list[str] | None = None,
    honeypot_paths: list[str] | None = None,
) -> str:
    return _acl_waf.render_waf_export(
        kind,
        ips=ips or [],
        user_agents=user_agents or [],
        honeypot_paths=honeypot_paths,
    )
