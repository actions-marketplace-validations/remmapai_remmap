"""Read-only, repo-confined allow-listed tools for RemMap BYOM expand mode.

No shell, no network, no writes, and strict symlink-resolved containment inside
repo_root. Every returned payload is bounded in lines and characters.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from remmap.scanners import scan_auto

ALLOWED_EXPAND_TOOLS = frozenset(
    {
        "read_file_range",
        "search_repo",
        "find_references",
        "run_rule",
    }
)

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
    }
)

_SCANNER_MODULES: dict[str, tuple[str, str]] = {
    "auto": ("remmap.scanners.auto", "scan_auto"),
    "scan": ("remmap.scanners.auto", "scan_auto"),
    "mcp": ("remmap.scanners.mcp", "scan_mcp"),
    "skill": ("remmap.scanners.skill", "scan_skill"),
    "model": ("remmap.scanners.model", "scan_model"),
    "trace": ("remmap.scanners.trace", "scan_trace"),
    "api": ("remmap.scanners.api", "scan_api"),
    "infra": ("remmap.scanners.infra", "scan_infra"),
    "a2a": ("remmap.scanners.a2a", "scan_a2a"),
    "gateway": ("remmap.scanners.gateway", "scan_gateway"),
    "guardrails": ("remmap.scanners.guardrails", "scan_guardrails"),
    "sbom": ("remmap.scanners.sbom", "scan_sbom"),
    "network": ("remmap.scanners.network", "scan_network"),
    "dmarc": ("remmap.scanners.dmarc", "scan_dmarc"),
    "snowflake": ("remmap.scanners.snowflake", "scan_snowflake"),
    "iam": ("remmap.scanners.iam", "scan_iam"),
    "k8s": ("remmap.scanners.k8s_iac", "scan_k8s_iac"),
    "ci": ("remmap.scanners.ci", "scan_ci"),
    "container": ("remmap.scanners.container", "scan_container"),
    "license": ("remmap.scanners.license", "scan_license"),
    "firewall": ("remmap.scanners.firewall", "scan_firewall"),
    "dns": ("remmap.scanners.dns", "scan_dns"),
    "tls": ("remmap.scanners.tls", "scan_tls"),
    "llms": ("remmap.scanners.llms", "scan_llms"),
    "deps": ("remmap.scanners.deps", "scan_deps"),
}


def _resolve_scanner(name: str):
    import importlib
    entry = _SCANNER_MODULES.get(name.lower())
    if not entry:
        return None
    mod = importlib.import_module(entry[0])
    return getattr(mod, entry[1], None)


class PathConfinementError(ValueError):
    """Raised when a requested path escapes the scanned repository root."""


def resolve_confined_path(repo_root: Path, raw_path: str) -> Path:
    """Resolve raw_path strictly inside repo_root (following symlinks).

    Rejects empty paths, NUL bytes, absolute paths outside repo_root, '..'
    escapes, and symlinks pointing outside repo_root.
    """
    root_real = repo_root.resolve()
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw:
        raise PathConfinementError("Invalid or empty path.")
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root_real / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise PathConfinementError(
            f"Path {raw_path!r} resolves outside the scanned repository root."
        ) from exc
    return resolved


def _is_probably_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True


def _iter_repo_files(repo_root: Path, max_files: int = 1500) -> list[Path]:
    root_real = repo_root.resolve()
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                try:
                    resolved = p.resolve()
                    resolved.relative_to(root_real)
                except (OSError, ValueError):
                    continue
            out.append(p)
            if len(out) >= max_files:
                return out
    return out


class ExpandToolbox:
    """Bounded, read-only, allow-listed tool executor for BYOM expand mode."""

    def __init__(
        self,
        repo_root: str | Path,
        *,
        max_files: int = 8,
        max_chars: int = 24000,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.max_files = max(1, int(max_files))
        self.max_chars = max(2000, int(max_chars))
        self.files_read: set[str] = set()
        self.chars_returned: int = 0
        self.calls_executed: list[dict[str, Any]] = []
        self.disallowed_requests: list[str] = []

    def _consume_chars(self, text: str) -> str:
        remaining = max(0, self.max_chars - self.chars_returned)
        if remaining <= 0:
            return "[RemMap expand budget exhausted: max_chars reached]"
        if len(text) > remaining:
            text = text[:remaining] + "\n... [truncated: expand char budget reached]"
        self.chars_returned += len(text)
        return text

    def verify_evidence(self, file_path: str, line: int) -> tuple[bool, str]:
        """Re-check that a model-cited file:line exists inside repo_root."""
        try:
            resolved = resolve_confined_path(self.repo_root, file_path)
        except PathConfinementError:
            return False, ""
        if not resolved.is_file() or _is_probably_binary(resolved):
            return False, ""
        try:
            lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return False, ""
        if not isinstance(line, int) or line < 1 or line > len(lines):
            return False, ""
        rel = str(resolved.relative_to(self.repo_root))
        return True, f"{rel}:{line}: {lines[line - 1].strip()[:200]}"

    def execute(self, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute an allow-listed tool call; reject anything outside ALLOWED_EXPAND_TOOLS."""
        name = str(tool_name or "").strip()
        args = arguments if isinstance(arguments, dict) else {}

        if name not in ALLOWED_EXPAND_TOOLS:
            self.disallowed_requests.append(name or "<empty>")
            return {
                "ok": False,
                "error": f"Tool {name!r} is not in the read-only allow-list: {sorted(ALLOWED_EXPAND_TOOLS)}.",
            }

        if self.chars_returned >= self.max_chars:
            return {"ok": False, "error": "Expand character budget exhausted."}

        try:
            if name == "read_file_range":
                res = self._read_file_range(
                    path=str(args.get("path", "")),
                    start_line=int(args.get("start_line", 1)),
                    end_line=int(args.get("end_line", 80)),
                )
            elif name == "search_repo":
                res = self._search_repo(
                    query=str(args.get("query", "")),
                    glob_pattern=args.get("glob_pattern"),
                    max_matches=int(args.get("max_matches", 20)),
                )
            elif name == "find_references":
                res = self._find_references(
                    symbol=str(args.get("symbol", "")),
                    max_matches=int(args.get("max_matches", 20)),
                )
            else:  # run_rule
                res = self._run_rule(
                    rule_or_scanner=str(args.get("rule_or_scanner", "auto")),
                    path=str(args.get("path", ".")),
                )
        except PathConfinementError as exc:
            res = {"ok": False, "error": str(exc)}
        except (ValueError, TypeError, OSError) as exc:
            res = {"ok": False, "error": f"Tool error: {exc}"}

        self.calls_executed.append({"tool": name, "ok": bool(res.get("ok"))})
        return res

    def _read_file_range(self, *, path: str, start_line: int, end_line: int) -> dict[str, Any]:
        resolved = resolve_confined_path(self.repo_root, path)
        if not resolved.is_file():
            return {"ok": False, "error": f"File not found: {path}"}
        if _is_probably_binary(resolved):
            return {"ok": False, "error": f"Binary file skipped: {path}"}
        rel = str(resolved.relative_to(self.repo_root))
        if rel not in self.files_read and len(self.files_read) >= self.max_files:
            return {"ok": False, "error": f"Expand file limit ({self.max_files}) reached."}
        self.files_read.add(rel)

        start = max(1, start_line)
        end = min(start + 119, max(start, end_line))
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        end = min(end, total)
        numbered = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)]
        content = self._consume_chars("\n".join(numbered))
        return {
            "ok": True,
            "path": rel,
            "start_line": start,
            "end_line": end,
            "total_lines": total,
            "content": content,
        }

    def _search_repo(
        self,
        *,
        query: str,
        glob_pattern: Any = None,
        max_matches: int = 20,
    ) -> dict[str, Any]:
        q = query.strip()
        if not q or len(q) > 200:
            return {"ok": False, "error": "Query must be 1..200 characters."}
        cap = max(1, min(30, max_matches))
        pat_str = str(glob_pattern).strip() if isinstance(glob_pattern, str) and glob_pattern.strip() else None
        matches: list[str] = []
        q_low = q.lower()
        for fpath in _iter_repo_files(self.repo_root):
            rel = str(fpath.relative_to(self.repo_root))
            if pat_str and not fnmatch.fnmatch(rel, pat_str) and not fnmatch.fnmatch(fpath.name, pat_str):
                continue
            if _is_probably_binary(fpath):
                continue
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                if q_low in line.lower():
                    matches.append(f"{rel}:{idx}: {line.strip()[:180]}")
                    if len(matches) >= cap:
                        break
            if len(matches) >= cap:
                break
        content = self._consume_chars("\n".join(matches) if matches else "(no matches)")
        return {"ok": True, "query": q, "match_count": len(matches), "content": content}

    def _find_references(self, *, symbol: str, max_matches: int = 20) -> dict[str, Any]:
        sym = symbol.strip()
        if not sym or len(sym) > 120 or not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*$", sym):
            return {"ok": False, "error": "Symbol must be a valid identifier (1..120 chars)."}
        cap = max(1, min(30, max_matches))
        sym_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(sym)}(?![A-Za-z0-9_])")
        matches: list[str] = []
        for fpath in _iter_repo_files(self.repo_root):
            if _is_probably_binary(fpath):
                continue
            rel = str(fpath.relative_to(self.repo_root))
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, line in enumerate(text.splitlines(), 1):
                if sym_re.search(line):
                    matches.append(f"{rel}:{idx}: {line.strip()[:180]}")
                    if len(matches) >= cap:
                        break
            if len(matches) >= cap:
                break
        content = self._consume_chars("\n".join(matches) if matches else "(no references found)")
        return {"ok": True, "symbol": sym, "match_count": len(matches), "content": content}

    def _run_rule(self, *, rule_or_scanner: str, path: str) -> dict[str, Any]:
        resolved = resolve_confined_path(self.repo_root, path or ".")
        if not resolved.exists():
            return {"ok": False, "error": f"Path not found: {path}"}
        key = rule_or_scanner.strip()
        scanner_fn = _resolve_scanner(key)
        rule_filter: str | None = None
        if scanner_fn is None:
            scanner_fn = scan_auto
            rule_filter = key.upper()
        scan_res = scanner_fn(str(resolved))
        findings = scan_res.findings
        if rule_filter:
            findings = [f for f in findings if f.rule_id.upper() == rule_filter]
        rows = [
            f"[{f.severity.value}] {f.rule_id} {f.target}:{f.line} — {f.message[:160]}"
            for f in findings[:25]
        ]
        content = self._consume_chars("\n".join(rows) if rows else "(no findings)")
        return {
            "ok": True,
            "rule_or_scanner": key,
            "finding_count": len(findings),
            "content": content,
        }
