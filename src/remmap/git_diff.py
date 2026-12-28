"""Git diff / staged changed-file helpers for fast PR and pre-commit scanning."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from remmap.models import ScanResult

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/@~^:{}-]+$")


def validate_git_ref(ref: str) -> str:
    """Validate a git ref string to prevent option injection."""
    cleaned = ref.strip()
    if not cleaned:
        raise ValueError("Git ref must not be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Invalid git ref (must not start with '-'): {cleaned!r}")
    if ".." in cleaned and not re.match(r"^[A-Za-z0-9._/@~^:{}-]+\.\.\.?[A-Za-z0-9._/@~^:{}-]+$", cleaned):
        raise ValueError(f"Invalid git ref range: {cleaned!r}")
    if not _SAFE_REF_RE.match(cleaned):
        raise ValueError(f"Unsupported characters in git ref: {cleaned!r}")
    return cleaned


def _run_git(cwd: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def get_git_root(target: str | Path) -> Path:
    """Return the git repository root containing target, or raise ValueError."""
    p = Path(target).resolve()
    cwd = p.parent if p.is_file() else p
    if not cwd.exists():
        raise ValueError(f"Target path does not exist: {target}")
    proc = _run_git(cwd, ["rev-parse", "--show-toplevel"])
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ValueError(f"Not inside a git repository: {target}")
    return Path(proc.stdout.strip()).resolve()


def _split_nul(raw: str) -> list[str]:
    return [item.replace("\\", "/") for item in raw.split(chr(0)) if item]


def get_changed_files(
    target: str | Path,
    *,
    base_ref: str | None = None,
    staged: bool = False,
) -> tuple[Path, set[str]]:
    """Return (git_root, changed_posix_paths_relative_to_git_root)."""
    git_root = get_git_root(target)
    changed: set[str] = set()

    if staged:
        proc = _run_git(git_root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
        if proc.returncode != 0:
            raise ValueError(f"git diff --cached failed: {proc.stderr.strip()}")
        changed.update(_split_nul(proc.stdout))
        return git_root, changed

    if base_ref and base_ref != "HEAD":
        safe_ref = validate_git_ref(base_ref)
        proc = _run_git(git_root, ["diff", "--name-only", "--diff-filter=ACMR", "-z", safe_ref])
        if proc.returncode != 0:
            raise ValueError(f"git diff against {safe_ref!r} failed: {proc.stderr.strip()}")
        changed.update(_split_nul(proc.stdout))
        untracked = _run_git(git_root, ["ls-files", "--others", "--exclude-standard", "-z"])
        if untracked.returncode == 0:
            changed.update(_split_nul(untracked.stdout))
        return git_root, changed

    head_check = _run_git(git_root, ["rev-parse", "--verify", "HEAD"])
    if head_check.returncode == 0:
        proc = _run_git(git_root, ["diff", "--name-only", "--diff-filter=ACMR", "-z", "HEAD"])
        if proc.returncode == 0:
            changed.update(_split_nul(proc.stdout))
    else:
        proc = _run_git(git_root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
        if proc.returncode == 0:
            changed.update(_split_nul(proc.stdout))

    untracked = _run_git(git_root, ["ls-files", "--others", "--exclude-standard", "-z"])
    if untracked.returncode == 0:
        changed.update(_split_nul(untracked.stdout))
    return git_root, changed


def _resolve_finding_relpath(finding_target: str, scan_target: Path, git_root: Path) -> str | None:
    raw = finding_target.replace("\\", "/").strip()
    if not raw or raw.startswith(("http://", "https://")):
        return None
    cand = Path(raw)
    candidates: list[Path] = []
    if cand.is_absolute():
        candidates.append(cand.resolve())
    else:
        base = scan_target.parent if scan_target.is_file() else scan_target
        candidates.append((base / cand).resolve())
        candidates.append((git_root / cand).resolve())
        candidates.append((Path.cwd() / cand).resolve())

    for resolved in candidates:
        try:
            rel = resolved.relative_to(git_root)
            return rel.as_posix()
        except ValueError:
            continue
    return raw.lstrip("./")


def filter_result_to_changed_files(
    result: ScanResult,
    target: str | Path,
    git_root: Path,
    changed_files: set[str],
) -> int:
    """Keep only findings whose file is in changed_files. Returns count filtered out."""
    scan_target = Path(target).resolve()
    kept = []
    filtered = 0
    for f in result.findings:
        rel = _resolve_finding_relpath(f.target, scan_target, git_root)
        if rel is not None and rel in changed_files:
            kept.append(f)
        else:
            filtered += 1
    result.findings = kept
    return filtered
