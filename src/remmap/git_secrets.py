"""Git-History Secret Scanner with Mandatory [REDACTED] Output Protection (SEC001 - SEC002)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import deduplicate_findings, is_placeholder_secret

_HIGH_CONF_SECRETS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC001", "AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("SEC001", "GitHub Personal Access Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("SEC001", "OpenAI / Anthropic / xAI API Key", re.compile(r"\b(sk-(?:proj-|ant-api03-)?[A-Za-z0-9_-]{24,}|xai-[A-Za-z0-9_-]{24,})\b")),
    ("SEC001", "Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("SEC001", "Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b")),
    ("SEC001", "Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")),
    ("SEC002", "Database Connection URI with Credentials", re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/]+:[^\s@/]{4,}@[^\s/]+)")),
)


def redact_line(line: str, secret_val: str) -> str:
    """Replace matched secret text with [REDACTED] so raw secrets never appear in output."""
    redacted = line.replace(secret_val, "[REDACTED]")
    return redacted[:220]


def scan_git_history(target: str | Path, depth: int = 50) -> ScanResult:
    """Scan recent git commit diffs for leaked secrets without ever printing raw secret values."""
    root = Path(target).resolve()
    result = ScanResult(subcommand="scan", target=str(target), scanners_run=["secrets"])
    clamped = max(1, min(int(depth), 500))

    if not (root / ".git").exists():
        chk = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if chk.returncode != 0:
            result.errors.append(f"Not a git repository: {target}")
            return result

    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "log",
            f"-n{clamped}",
            "--format=REMMAP_COMMIT:%h|%cs",
            "-p",
            "--no-color",
            "--unified=0",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0:
        result.errors.append(f"git log failed: {proc.stderr.strip()[:200]}")
        return result

    current_sha = "HEAD"
    current_date = ""
    current_file = "<git-history>"
    commits_seen: set[str] = set()

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("REMMAP_COMMIT:"):
            parts = raw_line[len("REMMAP_COMMIT:"):].split("|", 1)
            current_sha = parts[0]
            current_date = parts[1] if len(parts) > 1 else ""
            commits_seen.add(current_sha)
            continue
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        added = raw_line[1:]
        for rule_id, label, pat in _HIGH_CONF_SECRETS:
            m = pat.search(added)
            if not m:
                continue
            secret_val = m.group(1)
            if is_placeholder_secret(secret_val):
                continue
            safe_ev = f"commit {current_sha} ({current_date}) {label}: {redact_line(added.strip(), secret_val)}"
            result.findings.append(
                make_finding(
                    rule_id,
                    target=current_file,
                    line=1,
                    evidence=safe_ev,
                    message=f"{label} leaked in git commit {current_sha} ({current_date}) in {current_file}. Secret value redacted.",
                    metadata={"commit": current_sha, "date": current_date, "secret_type": label},
                )
            )
            break

    result.files_scanned = len(commits_seen)
    result.findings = deduplicate_findings(result.findings)
    return result
