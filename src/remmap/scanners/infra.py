"""Infrastructure, CI/CD, Kubernetes, Dockerfile & Network Config Auditor (INF001 - INF010)."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import Finding, ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    first_real_secret,
    has_hardcoded_secret,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_INFRA_EXTS = {".yml", ".yaml", ".tf", ".tfvars", ".conf", ".cfg", ".nginx"}
_UNTRUSTED_GHA_CTX = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message|review\.body|head_ref)\s*\}\}"
)
_SHA40_RE = re.compile(r"@[0-9a-f]{40}\b")


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _in_env_mapping(text: str, offset: int) -> bool:
    """True if offset sits inside an 'env:' mapping (block or inline flow mapping)."""
    line_start = text.rfind("\n", 0, offset) + 1
    line_end = text.find("\n", offset)
    line = text[line_start: line_end if line_end >= 0 else len(text)]
    if re.match(r"^\s*(?:-\s+)?env:\s*\{", line):
        return True
    if re.match(r"^\s*(?:-\s+)?(?:run|if|with)\s*:", line):
        return False
    col = _indent_of(line)
    pos = line_start
    while pos > 0:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        pos = prev_start
        if not prev.strip() or prev.lstrip().startswith("#"):
            continue
        pind = _indent_of(prev)
        if pind < col or (pind == col and prev.lstrip().startswith("- ")):
            m = re.match(r"^\s*(?:-\s+)?env:\s*(?:#.*)?$", prev)
            if m:
                return True
            if pind < col:
                col = pind
                if re.match(r"^\s*(?:-\s+)?(?:run|steps|jobs|with)\s*:", prev):
                    return False
            else:
                col = pind
    return False


# Source, test, and document extensions are never Dockerfiles, e.g. dockerfile.test.ts.
_NON_DOCKERFILE_SUFFIXES = frozenset({
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".py", ".rb", ".go", ".rs",
    ".java", ".kt", ".cs", ".php", ".sh", ".md", ".json", ".yml", ".yaml", ".toml", ".txt",
    ".snap", ".lock",
})


def _is_dockerfile(path: Path) -> bool:
    name_l = path.name.lower()
    if name_l.endswith(".dockerignore") or name_l == "dockerignore":
        return False
    if path.suffix.lower() in _NON_DOCKERFILE_SUFFIXES:
        return False
    if name_l in ("dockerfile", "containerfile"):
        return True
    if name_l.endswith(".dockerfile") or name_l.endswith(".containerfile"):
        return True
    # dockerfile.<variant> such as Dockerfile.prod; a second extension means a different file type.
    for prefix in ("dockerfile.", "containerfile."):
        if name_l.startswith(prefix):
            variant = name_l[len(prefix):]
            return bool(variant) and "." not in variant
    return False


_SECRET_SEARCH_CMD_RE = re.compile(
    r"\b(?:grep|egrep|fgrep|rg|ag|ack|sed|awk)\b|--exclude|--include|\bre\.compile\b|\bpattern\b",
    re.IGNORECASE,
)


def _secret_match_is_search_pattern(text: str, m: re.Match[str]) -> bool:
    """A CI secret-check step that greps for '-----BEGIN PRIVATE KEY-----' holds a search pattern, not a key."""
    line_start = text.rfind("\n", 0, m.start()) + 1
    line_end = text.find("\n", m.end())
    line = text[line_start: line_end if line_end >= 0 else len(text)]
    if _SECRET_SEARCH_CMD_RE.search(line):
        return True
    # A quoted marker used as a needle, e.g. if '-----BEGIN PRIVATE KEY-----' in content:
    if m.group(0).startswith("-----BEGIN"):
        before = text[max(line_start, m.start() - 1): m.start()]
        after = text[m.end(): m.end() + 1]
        if before in ("'", '"') and after == before and re.search(r"\bin\b|==|!=|\.find\(|\.includes\(|\.contains\(", line):
            return True
    # Regex syntax right after the marker, e.g. "PRIVATE KEY-----" or sk-[A-Za-z0-9].
    tail = text[m.end(): m.end() + 2]
    return bool(re.match(r"[\[\\]", tail)) or bool(re.search(r"\[[A-Za-z0-9\\]", m.group(0)))


def is_infra_file(path: Path, text: str | None = None) -> bool:
    if _is_dockerfile(path):
        return True
    parts_l = [p.lower() for p in path.parts]
    if ".github" in parts_l and "workflows" in parts_l and path.suffix.lower() in (".yml", ".yaml"):
        return True
    if path.suffix.lower() not in _INFRA_EXTS:
        return False
    if path.suffix.lower() in (".tf", ".tfvars", ".conf", ".cfg", ".nginx"):
        return True
    if text is None:
        text = safe_read_text(path)
    if not text:
        return False
    return bool(re.search(r"(?:^apiVersion\s*:|^kind\s*:|ssl_protocols|security_group|ingress\s*\{)", text, re.MULTILINE))


def _in_run_script(text: str, offset: int) -> bool:
    """True when offset is inside a step's run: script (inline or block scalar)."""
    line_start = text.rfind("\n", 0, offset) + 1
    line_end = text.find("\n", offset)
    line = text[line_start: line_end if line_end >= 0 else len(text)]
    if re.match(r"^\s*(?:-\s+)?run\s*:", line):
        return True
    col = _indent_of(line)
    pos = line_start
    while pos > 0:
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        pos = prev_start
        if not prev.strip():
            continue
        pind = _indent_of(prev)
        stripped = prev.lstrip()
        if pind < col:
            if re.match(r"^(?:-\s+)?run\s*:\s*[|>][-+]?\d*\s*(?:#.*)?$", stripped):
                return True
            if re.match(r"^(?:-\s+)?[A-Za-z_-]+\s*:", stripped) and not stripped.startswith("#"):
                # A sibling or parent key that is not run: ends the search at this level.
                if pind < col:
                    col = pind
                    if re.match(r"^(?:-\s+)?(?:steps|jobs|env|with|if|name)\s*:", stripped) or pind == 0:
                        return False
            else:
                col = pind
    return False


def _scan_gha_workflow(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(r"uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[^\s#]+)", text):
        ref = m.group(1)
        if not ref.startswith(("actions/", "github/")) and not _SHA40_RE.search(ref):
            ln = line_number_for_offset(text, m.start())
            findings.append(
                make_finding("INF001", rel, f"Third-party GitHub Action '{ref}' is not pinned to a 40-char commit SHA.", line=ln, evidence=line_snippet(text, ln))
            )
    for m in _UNTRUSTED_GHA_CTX.finditer(text):
        if _in_env_mapping(text, m.start()):
            # Passed through an env: variable (the recommended mitigation), not
            # interpolated inline into a shell script.
            continue
        if not _in_run_script(text, m.start()):
            # Only interpolation into a run: shell script can inject commands.
            # run-name, if, name, and other display/condition fields are not shells.
            continue
        ln = line_number_for_offset(text, m.start())
        findings.append(
            make_finding("INF002", rel, f"Untrusted GitHub event expression '{m.group(0)}' interpolated in workflow.", line=ln, evidence=line_snippet(text, ln))
        )
    for m in re.finditer(r"permissions\s*:\s*write-all\b", text):
        ln = line_number_for_offset(text, m.start())
        findings.append(
            make_finding("INF003", rel, "Workflow grants overly broad 'permissions: write-all'.", line=ln, evidence=line_snippet(text, ln))
        )
    return findings


def _in_hostpath_volume(text: str, offset: int) -> bool:
    """True when a path: key belongs to a hostPath volume mapping."""
    line_start = text.rfind("\n", 0, offset) + 1
    line_end = text.find("\n", offset)
    line = text[line_start: line_end if line_end >= 0 else len(text)]
    if re.search(r"\bhostPath\s*:\s*\{", line):
        return True
    col = _indent_of(line)
    pos = line_start
    steps = 0
    while pos > 0 and steps < 40:
        steps += 1
        prev_end = pos - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end]
        pos = prev_start
        if not prev.strip() or prev.lstrip().startswith("#"):
            continue
        pind = _indent_of(prev)
        stripped = prev.lstrip()
        if stripped.startswith("- "):
            pind_key = pind + 2
        else:
            pind_key = pind
        if pind_key < col or (stripped.startswith("- ") and pind < col):
            if re.match(r"^(?:-\s+)?hostPath\s*:", stripped):
                return True
            col = min(col, pind_key)
            if re.match(r"^(?:-\s+)?(?:volumes|containers|spec)\s*:", stripped):
                return False
    return False


def _scan_k8s(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(r"\b(?:privileged\s*:\s*true|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true)", text):
        ln = line_number_for_offset(text, m.start())
        findings.append(
            make_finding("INF004", rel, f"Insecure Kubernetes container securityContext: {m.group(0)}.", line=ln, evidence=line_snippet(text, ln))
        )
    for m in re.finditer(r"\b(?:hostNetwork\s*:\s*true|hostPID\s*:\s*true|path\s*:\s*(?:/var/run/docker\.sock|/etc\b|/\s*$))", text, re.MULTILINE):
        if m.group(0).startswith("path") and not _in_hostpath_volume(text, m.start()):
            # Probe paths (httpGet.path: /) and other path keys are not host mounts.
            continue
        ln = line_number_for_offset(text, m.start())
        findings.append(
            make_finding("INF005", rel, f"Kubernetes pod enables dangerous host access: {m.group(0)}.", line=ln, evidence=line_snippet(text, ln))
        )
    return findings


def _final_stage_nonroot_image(text: str) -> bool:
    """Distroless :nonroot base images run as uid 65532 unless a later USER overrides it."""
    froms = list(re.finditer(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(.*)$", text, re.MULTILINE | re.IGNORECASE))
    if not froms:
        return False
    last = froms[-1]
    image = last.group(1).lower()
    if not re.search(r"[:@]nonroot$", image.split("@")[0] + ("" if "@" not in image else "")) and not image.endswith(":nonroot"):
        # tag form image:nonroot, optionally followed by @sha256
        base = image.split("@", 1)[0]
        if not base.endswith(":nonroot"):
            return False
    tail = text[last.end():]
    users = re.findall(r"^USER\s+(\S+)", tail, re.MULTILINE | re.IGNORECASE)
    if users and users[-1].lower() in ("root", "0", "0:0", "root:root"):
        return False
    return True


def _scan_dockerfile(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(r"^FROM\s+([^\s]+:latest)\b", text, re.MULTILINE | re.IGNORECASE):
        ln = line_number_for_offset(text, m.start())
        findings.append(
            make_finding("INF008", rel, f"Dockerfile uses mutable :latest base image '{m.group(1)}'.", line=ln, evidence=line_snippet(text, ln))
        )
    if not re.search(r"^USER\s+(?!root\b|0\b)\S+", text, re.MULTILINE | re.IGNORECASE) and not _final_stage_nonroot_image(text):
        findings.append(
            make_finding("INF008", rel, "Dockerfile does not switch to a non-root USER.", line=1)
        )
    return findings


def _firewall_rule_is_deny(text: str, offset: int) -> bool:
    """A deny rule that names 0.0.0.0/0 blocks traffic; it does not expose the port."""
    start = text.rfind("resource ", 0, offset)
    if start < 0:
        start = max(0, offset - 600)
    end = text.find("\nresource ", offset)
    if end < 0:
        end = min(len(text), offset + 800)
    block = text[start:end]
    has_deny = bool(re.search(r"(?m)^\s*deny\s*\{|\baction\s*=\s*\"deny\"|\baccess\s*=\s*\"deny\"|\bpolicy\s*=\s*\"deny\"", block, re.IGNORECASE))
    has_allow = bool(re.search(r"(?m)^\s*allow\s*\{|\baction\s*=\s*\"allow\"|\baccess\s*=\s*\"allow\"", block, re.IGNORECASE))
    return has_deny and not has_allow


def scan_infra(target: str | Path) -> ScanResult:
    """Audit CI/CD workflows, Kubernetes manifests, Terraform, Dockerfiles, TLS, and network configs."""
    result = ScanResult(subcommand="infra", target=str(target), scanners_run=["infra"])
    root = Path(target)
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        text = safe_read_text(path)
        if not text:
            continue
        if root.is_dir() and not is_infra_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)
        name_l = path.name.lower()
        parts_l = [p.lower() for p in path.parts]

        if ".github" in parts_l and "workflows" in parts_l:
            result.findings.extend(_scan_gha_workflow(text, rel))

        if re.search(r"^apiVersion\s*:", text, re.MULTILINE) and re.search(r"^kind\s*:", text, re.MULTILINE):
            result.findings.extend(_scan_k8s(text, rel))

        if _is_dockerfile(path):
            result.findings.extend(_scan_dockerfile(text, rel))

        for m in re.finditer(
            r"(?:cidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0/0[^\]]*\]|source_ranges\s*=\s*\[[^\]]*0\.0\.0\.0/0[^\]]*\])",
            text,
            re.IGNORECASE,
        ):
            window = text[max(0, m.start() - 250) : m.end() + 200]
            if _firewall_rule_is_deny(text, m.start()):
                continue
            if re.search(r"\b(?:22|3389|5432|3306|6379|27017|from_port\s*=\s*0)\b", window):
                ln = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding("INF006", rel, "Firewall/security group exposes sensitive port to 0.0.0.0/0.", line=ln, evidence=line_snippet(text, ln))
                )

        for m in re.finditer(r"(?<![\w.])(?:SSLv3|TLSv1\.0|TLSv1\.1(?![\d.])|TLSv1(?![\w.])|TLS_1_0|TLS_1_1)(?![\w])", text):
            ln = line_number_for_offset(text, m.start())
            result.findings.append(
                make_finding("INF007", rel, f"Deprecated TLS/SSL protocol '{m.group(0)}' enabled.", line=ln, evidence=line_snippet(text, ln))
            )

        sec = first_real_secret(text, skip=lambda m: _secret_match_is_search_pattern(text, m))
        if sec:
            ln = line_number_for_offset(text, sec.start())
            result.findings.append(
                make_finding("INF009", rel, "Hardcoded cloud or infrastructure secret detected.", line=ln)
            )

        for m in re.finditer(
            r"(?:transport\s+input\s+[^\n]*telnet|snmp-server\s+community\s+(?:public|private)\b|enable\s+password\s+0?\s+\S+|no\s+service\s+password-encryption)",
            text,
            re.IGNORECASE,
        ):
            ln = line_number_for_offset(text, m.start())
            result.findings.append(
                make_finding("INF010", rel, f"Insecure network device configuration: {m.group(0)}.", line=ln, evidence=line_snippet(text, ln))
            )

    result.findings = deduplicate_findings(result.findings)
    return result
