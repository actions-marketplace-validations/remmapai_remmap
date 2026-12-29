"""Safe, deterministic auto-fixer ('remmap fix').

Dry-run by default. Requires explicit '--apply' to write changes, creates atomic
'.remmap.bak' backups before modifying any file, and only performs genuinely safe,
reversible deterministic fixes. Intentionally does NOT auto-move hardcoded secrets
or rewrite arbitrary JSON schema types.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.scanners.common import iter_files
from remmap.scanners.optimize.prompt_eff import is_prompt_instruction_file
from remmap.tokens import estimate_tokens

_OLLAMA_BIND_RE = re.compile(
    r"(OLLAMA_HOST\s*[:=]\s*['\"]?)(0\.0\.0\.0)(?::(\d+))?(['\"]?)"
)
_HTTP_NON_LOCAL_RE = re.compile(r"^http://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::|/|$))", re.IGNORECASE)
_FILLER_PREFIX_RE = re.compile(
    r"^(?:This tool (?:allows you to|lets you|is used to|enables you to)\s+|Use this tool to\s+)",
    re.IGNORECASE,
)
_CODE_FENCE = chr(96) * 3


@dataclass
class FixChange:
    """A single proposed or applied deterministic file change."""

    fix_id: str
    path: str
    description: str
    diff: str
    estimated_tokens_saved: int = 0
    applied: bool = False
    backup_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fix_id": self.fix_id,
            "path": self.path,
            "description": self.description,
            "estimated_tokens_saved": self.estimated_tokens_saved,
            "token_estimate_method": "heuristic",
            "applied": self.applied,
            "backup_path": self.backup_path,
            "diff": self.diff,
        }


@dataclass
class FixReport:
    """Summary of a 'remmap fix' run."""

    target: str
    apply: bool
    files_inspected: int = 0
    changes: list[FixChange] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def total_estimated_tokens_saved(self) -> int:
        return sum(c.estimated_tokens_saved for c in self.changes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": "apply" if self.apply else "dry-run",
            "files_inspected": self.files_inspected,
            "changes_count": len(self.changes),
            "estimated_tokens_saved": self.total_estimated_tokens_saved,
            "token_estimate_method": "heuristic",
            "changes": [c.to_dict() for c in self.changes],
            "errors": list(self.errors),
        }


def _atomic_write_with_backup(path: Path, new_text: str) -> str:
    backup = path.with_name(path.name + ".remmap.bak")
    if not backup.exists():
        backup.write_bytes(path.read_bytes())
    fd, tmp_name = tempfile.mkstemp(prefix=".remmap-fix-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(new_text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return str(backup)


def _fix_ollama_bind(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    if "OLLAMA_HOST" not in text:
        return text, []
    fixes: list[tuple[str, str]] = []

    def _repl(m: re.Match[str]) -> str:
        port = m.group(3) or "11434"
        return f"{m.group(1)}127.0.0.1:{port}{m.group(4)}"

    new_text, count = _OLLAMA_BIND_RE.subn(_repl, text)
    if count > 0 and new_text != text:
        fixes.append(("FIX-OLLAMA-BIND", f"Bind OLLAMA_HOST to 127.0.0.1 ({count} occurrence(s))"))
    return new_text, fixes


def _json_indent(text: str) -> int:
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if stripped and stripped != line:
            return len(line) - len(stripped)
    return 2


def _dump_json_preserving(original: str, data: Any) -> str:
    dumped = json.dumps(data, indent=_json_indent(original), ensure_ascii=False)
    if original.endswith("\n"):
        dumped += "\n"
    return dumped


def _replace_json_string_value(text: str, old: str, new: str) -> str:
    encoded_old = json.dumps(old, ensure_ascii=False)
    encoded_new = json.dumps(new, ensure_ascii=False)
    if encoded_old in text:
        return text.replace(encoded_old, encoded_new, 1)
    return text


def _fix_mcp_and_a2a_json(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    if path.suffix.lower() != ".json":
        return text, []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text, []
    if not isinstance(data, dict):
        return text, []

    fixes: list[tuple[str, str]] = []
    changed = False
    cur = text

    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        if isinstance(servers, dict):
            upgraded = 0
            for srv in servers.values():
                if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                    if _HTTP_NON_LOCAL_RE.match(srv["url"]):
                        new_url = "https://" + srv["url"][7:]
                        cur = _replace_json_string_value(cur, srv["url"], new_url)
                        srv["url"] = new_url
                        upgraded += 1
            if upgraded:
                changed = True
                fixes.append(("FIX-MCP-HTTPS", f"Upgrade {upgraded} remote MCP server URL(s) from http:// to https://"))

    if ("skills" in data or "capabilities" in data) and isinstance(data.get("url"), str):
        if _HTTP_NON_LOCAL_RE.match(data["url"]):
            new_url = "https://" + data["url"][7:]
            cur = _replace_json_string_value(cur, data["url"], new_url)
            data["url"] = new_url
            changed = True
            fixes.append(("FIX-A2A-HTTPS", "Upgrade remote A2A Agent Card url from http:// to https://"))

    tools = data.get("tools")
    if isinstance(tools, list):
        strict_added = 0
        trimmed = 0
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            schema = tool.get("inputSchema") or tool.get("parameters")
            if isinstance(schema, dict) and schema.get("type") == "object" and isinstance(schema.get("properties"), dict):
                if schema.get("additionalProperties") is True:
                    schema["additionalProperties"] = False
                    strict_added += 1
            desc = tool.get("description")
            if isinstance(desc, str) and len(desc) > 300:
                cleaned = re.sub(r"[ \t]+", " ", desc.strip())
                cleaned = re.sub(r"\n{2,}", " ", cleaned)
                cleaned = _FILLER_PREFIX_RE.sub("", cleaned)
                if cleaned and cleaned[0].islower():
                    cleaned = cleaned[0].upper() + cleaned[1:]
                if cleaned != desc and len(cleaned) < len(desc):
                    cur = _replace_json_string_value(cur, desc, cleaned)
                    tool["description"] = cleaned
                    trimmed += 1
        if strict_added:
            changed = True
            fixes.append(("FIX-MCP-SCHEMA-STRICT", f"Add additionalProperties: false to {strict_added} tool inputSchema(s)"))
            # Keep original layout when the boolean can be flipped in place.
            flipped, n = re.subn(
                r'("additionalProperties"\s*:\s*)true\b',
                r"\1false",
                cur,
                count=strict_added,
            )
            if n:
                cur = flipped
            else:
                cur = _dump_json_preserving(text, data)
        if trimmed:
            changed = True
            fixes.append(("FIX-MCP-DESC-TRIM", f"Normalize whitespace/filler in {trimmed} verbose tool description(s)"))

    if not changed:
        return text, []
    try:
        parsed = json.loads(cur)
    except json.JSONDecodeError:
        cur = _dump_json_preserving(text, data)
        parsed = data
    if parsed != data:
        cur = _dump_json_preserving(text, data)
    return cur, fixes


def _fix_prompt_instructions(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    if not is_prompt_instruction_file(path):
        return text, []
    fixes: list[tuple[str, str]] = []
    cur = text

    paragraphs = re.split(r"(\n\s*\n)", cur)
    seen: set[str] = set()
    kept: list[str] = []
    removed = 0
    i = 0
    while i < len(paragraphs):
        chunk = paragraphs[i]
        sep = paragraphs[i + 1] if i + 1 < len(paragraphs) else ""
        norm = re.sub(r"\s+", " ", chunk.strip())
        if len(norm) >= 60 and not chunk.lstrip().startswith(_CODE_FENCE):
            if norm in seen:
                removed += 1
                i += 2
                continue
            seen.add(norm)
        kept.append(chunk)
        if sep:
            kept.append(sep)
        i += 2
    if removed > 0:
        cur = "".join(kept)
        fixes.append(("FIX-PROMPT-DEDUP", f"Remove {removed} exact duplicate instruction paragraph(s)"))

    norm_lines = "\n".join(line.rstrip() for line in cur.splitlines())
    if cur.endswith("\n"):
        norm_lines += "\n"
    norm_lines = re.sub(r"\n{4,}", "\n\n\n", norm_lines)
    if norm_lines != cur:
        cur = norm_lines
        fixes.append(("FIX-PROMPT-WHITESPACE", "Normalize trailing whitespace and excessive blank lines"))

    return cur, fixes



_MCP_SECRET_VAL_RE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[A-Za-z0-9._-]{20,})$"
)
_MCP_SECRET_KEY_RE = re.compile(r"(?:API_KEY|SECRET|TOKEN|PASSWORD|AUTH|CREDENTIAL)", re.IGNORECASE)


def _fix_mcp_secret_templating(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    """Replace literal hardcoded secrets in MCP config env blocks with ${VAR_NAME} placeholders."""
    name_low = path.name.lower()
    if path.suffix.lower() != ".json" or not any(
        tok in name_low for tok in ("mcp", "claude_desktop_config", "cline_mcp_settings")
    ):
        return text, []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text, []
    if not isinstance(data, dict):
        return text, []
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return text, []

    replaced = 0
    for _srv_name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        env = srv.get("env")
        if not isinstance(env, dict):
            continue
        for k, v in list(env.items()):
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            val = v.strip()
            if not val or val.startswith("${") or val.startswith("$"):
                continue
            if _MCP_SECRET_VAL_RE.match(val) or (_MCP_SECRET_KEY_RE.search(k) and len(val) >= 20 and " " not in val and not val.startswith("http")):
                env[k] = "${" + k + "}"
                replaced += 1
    if not replaced:
        return text, []
    new_text = _dump_json_preserving(text, data)
    return new_text, [("FIX-MCP-SECRET-TEMPLATE", f"Template {replaced} hardcoded MCP env secret(s) as ${{VAR_NAME}}")]


def _fix_dockerfile(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    """Harden Dockerfiles running explicitly as USER root to USER nobody."""
    if path.name.lower() != "dockerfile" and not path.name.lower().startswith("dockerfile."):
        return text, []
    if re.search(r"^\s*USER\s+(?:root|0)\s*$", text, re.MULTILINE | re.IGNORECASE):
        lines = text.splitlines(keepends=True)
        last_user_idx = -1
        for i, line in enumerate(lines):
            if re.match(r"^\s*USER\s+\S+", line, re.IGNORECASE):
                last_user_idx = i
        if last_user_idx >= 0 and re.match(r"^\s*USER\s+(?:root|0)\s*$", lines[last_user_idx], re.IGNORECASE):
            ending = "\r\n" if lines[last_user_idx].endswith("\r\n") else ("\n" if lines[last_user_idx].endswith("\n") else "")
            lines[last_user_idx] = f"USER nobody{ending}"
            return "".join(lines), [("FIX-DOCKER-USER", "Replace final 'USER root' with non-root 'USER nobody'")]
    return text, []


def _fix_yaml_configs(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    if path.suffix.lower() not in (".yml", ".yaml"):
        return text, []
    fixes: list[tuple[str, str]] = []
    cur = text
    parts_lower = [p.lower() for p in path.parts]

    if ".github" in parts_lower and "workflows" in parts_lower:
        if "jobs:" in cur and not re.search(r"^permissions\s*:", cur, re.MULTILINE):
            cur = re.sub(
                r"^(jobs\s*:)",
                "permissions:\n  contents: read\n\n\\1",
                cur,
                count=1,
                flags=re.MULTILINE,
            )
            fixes.append(("FIX-GHA-PERMISSIONS", "Add least-privilege 'permissions: contents: read' to GitHub Actions workflow"))

    if re.search(r"^(\s*)log_prompts\s*:\s*true\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)log_prompts\s*:\s*true\b", r"\1log_prompts: false", cur, flags=re.MULTILINE)
        fixes.append(("FIX-GATEWAY-LOG-PROMPTS", "Disable raw prompt logging (log_prompts: false)"))

    if "apiVersion:" in cur and "kind:" in cur and re.search(r"^(\s*)privileged\s*:\s*true\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)privileged\s*:\s*true\b", r"\1privileged: false", cur, flags=re.MULTILINE)
        fixes.append(("FIX-K8S-PRIVILEGED", "Set Kubernetes container securityContext privileged: false"))

    if "apiVersion:" in cur and "kind:" in cur and re.search(r"^(\s*)allowPrivilegeEscalation\s*:\s*true\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)allowPrivilegeEscalation\s*:\s*true\b", r"\1allowPrivilegeEscalation: false", cur, flags=re.MULTILINE)
        fixes.append(("FIX-K8S-PRIV-ESC", "Set Kubernetes securityContext allowPrivilegeEscalation: false"))

    if "apiVersion:" in cur and "kind:" in cur and re.search(r"^(\s*)runAsNonRoot\s*:\s*false\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)runAsNonRoot\s*:\s*false\b", r"\1runAsNonRoot: true", cur, flags=re.MULTILINE)
        fixes.append(("FIX-K8S-NONROOT", "Set Kubernetes securityContext runAsNonRoot: true"))

    if "apiVersion:" in cur and "kind:" in cur and re.search(r"^(\s*)readOnlyRootFilesystem\s*:\s*false\b", cur, re.MULTILINE):
        cur = re.sub(r"^(\s*)readOnlyRootFilesystem\s*:\s*false\b", r"\1readOnlyRootFilesystem: true", cur, flags=re.MULTILINE)
        fixes.append(("FIX-K8S-RO-ROOTFS", "Set Kubernetes securityContext readOnlyRootFilesystem: true"))

    return cur, fixes




def _fix_terraform_iac(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically harden high-confidence Terraform S3 public ACL and open admin-port SG rules."""
    if path.suffix.lower() != ".tf":
        return text, []
    fixes: list[tuple[str, str]] = []
    out = text

    # 1. S3 public ACL -> private
    s3_pat = re.compile(r'(?m)^(\s*acl\s*=\s*)"(public-read(?:-write)?)"')
    if s3_pat.search(out):
        out = s3_pat.sub(r'\1"private"', out)
        fixes.append(("FIX-TF-S3-ACL", "Set Terraform S3 bucket ACL from public to 'private'."))

    # 2. AWS Security Group 0.0.0.0/0 on sensitive admin/DB ports
    if re.search(r"(?i)(?:from_port|to_port)\s*=\s*(?:22|3389|5432|3306|6379|27017)\b", out):
        sg_pat = re.compile(r'(cidr_blocks\s*=\s*\[\s*)"0\.0\.0\.0/0"(\s*\])')
        if sg_pat.search(out):
            out = sg_pat.sub(r'\1"10.0.0.0/8"\2 # TODO: restrict to corporate CIDR', out)
            fixes.append(("FIX-TF-SG-OPEN", "Restricted Terraform security group 0.0.0.0/0 on sensitive admin/DB port to RFC1918 placeholder."))

    return out, fixes


def _fix_helm_values(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically harden insecure Helm values.yaml securityContext booleans."""
    lname = path.name.lower()
    if lname not in ("values.yaml", "values.yml") and not lname.endswith("-values.yaml"):
        return text, []
    fixes: list[tuple[str, str]] = []
    out = text
    replacements = (
        (r"(?m)^(\s*runAsNonRoot\s*:\s*)false\b", r"\g<1>true", "runAsNonRoot: true"),
        (r"(?m)^(\s*allowPrivilegeEscalation\s*:\s*)true\b", r"\g<1>false", "allowPrivilegeEscalation: false"),
        (r"(?m)^(\s*readOnlyRootFilesystem\s*:\s*)false\b", r"\g<1>true", "readOnlyRootFilesystem: true"),
    )
    changed = []
    for pat, repl, desc in replacements:
        if re.search(pat, out):
            out = re.sub(pat, repl, out)
            changed.append(desc)
    if changed:
        fixes.append(("FIX-HELM-SECCTX", f"Hardened Helm values securityContext ({', '.join(changed)})."))
    return out, fixes


def _fix_optimize_mcp_schema(path: Path, text: str) -> tuple[str, list[tuple[str, str]]]:
    """Deterministically minify verbose MCP/agent tool JSON schemas to reclaim context tokens."""
    if path.suffix.lower() != ".json":
        return text, []
    if '"tools"' not in text and '"inputSchema"' not in text and '"parameters"' not in text:
        return text, []
    try:
        from remmap.finops import minify_mcp_schema_json
        compacted, stats = minify_mcp_schema_json(text)
    except Exception:
        return text, []
    if stats.get("tools_compacted", 0) > 0 and stats.get("saved_tokens", 0) > 0 and compacted != text:
        return compacted, [
            (
                "FIX-MCP-MINIFY",
                f"Minified {stats['tools_compacted']} tool schema(s), reclaiming ~{stats['saved_tokens']} tokens ({stats['savings_pct']}%).",
            )
        ]
    return text, []


_PREVIEW_SENSITIVE_RE = re.compile(
    r"secret|token|passw|pwd|auth|credential|cookie|api.?key|private.?key|access.?key|"
    r"bearer|session|signature|(?:^|[_\-.])key(?:$|[_\-.])",
    re.IGNORECASE,
)
_PREVIEW_REFERENCE_RE = re.compile(
    r"\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}|\$[A-Za-z_][A-Za-z0-9_]*"
)


def _safe_preview_reference(value: str) -> bool:
    return value == "" or _PREVIEW_REFERENCE_RE.fullmatch(value) is not None


def _redact_preview_url(value: str) -> str:
    def repl(m: re.Match[str]) -> str:
        url = m.group(0)
        scheme, rest = url.split("://", 1)
        boundary = re.search(r"[/?#]", rest)
        end = boundary.start() if boundary else len(rest)
        authority, tail = rest[:end], rest[end:]
        if "@" in authority:
            _, host = authority.rsplit("@", 1)
            authority = "[REDACTED]@" + host
        q = re.search(r"[?#]", tail)
        if q:
            tail = tail[:q.start() + 1] + "[REDACTED]"
        return scheme + "://" + authority + tail

    return re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+", repl, value)


def _redact_mcp_preview(path: Path, original: str, cur: str) -> tuple[str, str] | None:
    """Return redacted copies for display only; None means this is not an MCP/A2A config."""
    name = path.name.lower()
    named = (
        "mcp" in name
        or "claude_desktop_config" in name
        or "cline_mcp_settings" in name
    )
    relevant = named
    secrets: set[str] = set()
    documents = []

    # Use a marker class so ordinary parsed values cannot be confused with objects.
    class Pairs(list):
        pass

    def sensitive_key(key: str) -> bool:
        return bool(_PREVIEW_SENSITIVE_RE.search(key)) or key.lower() in {
            "env", "envvars", "env_vars", "environment", "headers", "http_headers",
            "args", "arguments",
        }

    for text in (original, cur):
        try:
            data = json.loads(text, object_pairs_hook=Pairs)
        except (ValueError, RecursionError):
            data = None
        documents.append(data)
        if isinstance(data, Pairs):
            keys = {k for k, _ in data}
            if keys.intersection({"mcpServers", "servers"}) or (
                "url" in keys and keys.intersection({"skills", "capabilities"})
            ):
                relevant = True

    if not relevant:
        return None
    if any(data is None for data in documents):
        # Do not display content that could not be inspected safely.
        return ("[Preview omitted]\n", "[Preview omitted; file changed]\n")

    def collect(node: Any, hidden: bool = False) -> None:
        if isinstance(node, Pairs):
            for key, value in node:
                collect(value, hidden or (sensitive_key(key) and key.lower() not in {"args", "arguments"}))
        elif isinstance(node, list):
            for value in node:
                collect(value, hidden)
        elif isinstance(node, str) and hidden and not _safe_preview_reference(node):
            secrets.add(node)
            if " " in node:
                scheme, rest = node.split(" ", 1)
                if scheme.lower() in {"bearer", "basic", "token"} and rest.strip():
                    secrets.add(rest.strip())

    for data in documents:
        collect(data)

    from remmap.scanners._trace_audit.scrubber import SECRET_PATTERNS

    def clean(value: str, hidden: bool) -> str:
        if _safe_preview_reference(value):
            return value
        if hidden:
            return "[REDACTED]"
        out = value
        long_secrets = [s for s in secrets if len(s) >= 4]
        if out and long_secrets:
            pattern = "|".join(re.escape(s) for s in sorted(long_secrets, key=len, reverse=True))
            out = re.sub(pattern, "[REDACTED]", out)
        out = _redact_preview_url(out)
        for _, pat in SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        out = re.sub(
            r"(?i)\b(Bearer|Basic)\s+\S+",
            r"\1 [REDACTED]",
            out,
        )
        out = re.sub(
            r"(?i)((?:secret|token|password|passwd|api[_-]?key|credential|authorization)"
            r"[A-Za-z0-9_.-]*\s*[=:]\s*)\S+",
            r"\1[REDACTED]",
            out,
        )
        return out

    decoder = json.JSONDecoder()

    def render(text: str) -> str:
        replacements: list[tuple[int, int, str]] = []

        def ws(i: int) -> int:
            while i < len(text) and text[i] in " \t\r\n":
                i += 1
            return i

        def walk(i: int, hidden: bool = False, args: bool = False) -> int:
            i = ws(i)
            ch = text[i]
            if ch == "{":
                i = ws(i + 1)
                if text[i] == "}":
                    return i + 1
                while True:
                    key, end = decoder.raw_decode(text, ws(i))
                    cleaned_key = clean(key, False)
                    if cleaned_key != key:
                        replacements.append((ws(i), end, json.dumps(cleaned_key, ensure_ascii=False)))
                    i = ws(end)
                    if text[i] != ":":
                        raise ValueError("invalid object")
                    low = key.lower()
                    is_args = low in {"args", "arguments"}
                    i = ws(walk(i + 1, hidden or (sensitive_key(key) and not is_args), is_args))
                    if text[i] == "}":
                        return i + 1
                    if text[i] != ",":
                        raise ValueError("invalid object separator")
                    i += 1
            if ch == "[":
                i = ws(i + 1)
                if text[i] == "]":
                    return i + 1
                hide_next = False
                while True:
                    i = ws(i)
                    value, end = decoder.raw_decode(text, i)
                    end_walk = walk(i, hidden or hide_next, False)
                    hide_next = bool(
                        args and isinstance(value, str) and value.startswith("-")
                        and "=" not in value and _PREVIEW_SENSITIVE_RE.search(value)
                    )
                    i = ws(end_walk)
                    if text[i] == "]":
                        return i + 1
                    if text[i] != ",":
                        raise ValueError("invalid array separator")
                    i += 1
            value, end = decoder.raw_decode(text, i)
            if isinstance(value, str):
                cleaned = clean(value, hidden)
                if cleaned != value:
                    replacements.append((i, end, json.dumps(cleaned, ensure_ascii=False)))
            elif hidden and isinstance(value, (int, float)) and not isinstance(value, bool):
                replacements.append((i, end, '"[REDACTED]"'))
            return end

        walk(0)
        parts = []
        last = 0
        for start, end, replacement in sorted(replacements):
            if start < last:
                raise ValueError("overlapping redaction")
            parts.extend((text[last:start], replacement))
            last = end
        parts.append(text[last:])
        return "".join(parts)

    try:
        return render(original), render(cur)
    except (ValueError, IndexError, TypeError, RecursionError):
        return ("[Preview omitted]\n", "[Preview omitted; file changed]\n")


_PREVIEW_KV_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*(?:secret|token|passw|pwd|credential|cookie|api.?key|private.?key|"
    r"access.?key|auth(?!or)|session|signature)[A-Za-z0-9_.\-]*|[A-Za-z0-9_.\-]*[_.\-]key)"
    r"(?P<sep>[\"']?[ \t]*(?:=|:(?!//))[ \t]*)"
    r"(?P<val>\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;#}\]]+)",
    re.IGNORECASE,
)
_PREVIEW_FLAG_RE = re.compile(
    r"(?P<key>(?<![\w-])--?[A-Za-z0-9-]*(?:secret|token|passw|pwd|credential|cookie|api-?key|private-?key|"
    r"access-?key|auth(?!or))[A-Za-z0-9-]*|(?<![\w-])--?[A-Za-z0-9-]*-key)(?P<sep>[ \t]+)(?P<val>(?!-)[^\s,;#}\]\"']+)",
    re.IGNORECASE,
)
_PREVIEW_DOCKER_ENV_RE = re.compile(
    r"(?im)^(?P<key>[ \t]*(?:ENV|ARG)[ \t]+[A-Za-z0-9_.\-]*(?:secret|token|passw|pwd|credential|cookie|"
    r"api.?key|private.?key|access.?key|auth(?!or)|session|signature)[A-Za-z0-9_.\-]*|[ \t]*(?:ENV|ARG)[ \t]+[A-Za-z0-9_.\-]*[_.\-]key)(?P<sep>[ \t]+)(?P<val>[^=\s].*)$"
)
_PREVIEW_COUNT_KEY_RE = re.compile(r"max|min|limit|ttl|timeout|count|size|length|expir|budget|window|rate", re.IGNORECASE)
_PREVIEW_BEARER_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED\])(?=[A-Za-z0-9._~+/\-]*[0-9._~+/])[A-Za-z0-9._~+/\-]{8,}=*"
)
_PREVIEW_USERINFO_RE = re.compile(r"(\b[A-Za-z][A-Za-z0-9+.-]*://)[^/\s@\"'<>]+@")
_PREVIEW_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PREVIEW_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _preview_value_is_safe(key: str, raw: str) -> bool:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    value = value.strip()
    if not value or value.startswith("[REDACTED"):
        return True
    if value.startswith("$") or value.startswith("{{") or (value.startswith("%") and value.endswith("%")):
        return True
    if re.fullmatch(r"(?i)true|false|null|none|nil|~|yes|no|on|off|bearer|basic|token", value):
        return True
    if re.fullmatch(r"(?:var|local|data|module|each|path|terraform)\.[\w.\-\[\]\"]+", value):
        return True
    if re.fullmatch(r"<[^<>]*>|\*+|\.\.\.|(?i:x{3,})", value):
        return True
    if value.isdigit() and len(value) <= 9 and _PREVIEW_COUNT_KEY_RE.search(key):
        return True
    return False


def _redact_preview_text(text: str) -> str:
    """Display-only redaction for unified-diff previews of non-MCP files.

    Works line by line and keeps line structure so the diff still lines up.
    """
    from remmap.scanners._trace_audit.scrubber import SECRET_PATTERNS

    def kv(m: re.Match[str]) -> str:
        val = m.group("val")
        if _preview_value_is_safe(m.group("key"), val):
            return m.group(0)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[0] + "[REDACTED]" + val[0]
        else:
            val = "[REDACTED]"
        return m.group("key") + m.group("sep") + val

    out: list[str] = []
    in_pem = False
    block_indent: int | None = None
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        indent = len(body) - len(body.lstrip(" \t"))
        if in_pem:
            if _PREVIEW_PEM_END_RE.search(body):
                in_pem = False
            else:
                body = body[:indent] + "[REDACTED]" if body.strip() else body
            out.append(body + ending)
            continue
        if block_indent is not None:
            if not body.strip() or indent > block_indent:
                out.append((body[:indent] + "[REDACTED]" if body.strip() else body) + ending)
                continue
            block_indent = None
        if _PREVIEW_PEM_BEGIN_RE.search(body) and not _PREVIEW_PEM_END_RE.search(body):
            in_pem = True
        for _, pat in SECRET_PATTERNS:
            body = pat.sub("[REDACTED]", body)
        body = _PREVIEW_USERINFO_RE.sub(r"\1[REDACTED]@", body)
        body = _PREVIEW_BEARER_RE.sub(r"\1 [REDACTED]", body)
        body = _PREVIEW_DOCKER_ENV_RE.sub(kv, body)
        body = _PREVIEW_FLAG_RE.sub(kv, body)
        body = _PREVIEW_KV_RE.sub(kv, body)
        block = re.search(
            r"(?i)(?:secret|token|passw|pwd|credential|cookie|api.?key|private.?key|access.?key|auth(?!or))"
            r"[A-Za-z0-9_.\-]*[\"']?[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*(?:#.*)?$",
            body,
        )
        if block:
            block_indent = indent
        out.append(body + ending)
    return "".join(out)


def run_fix(target: str | Path = ".", *, apply: bool = False, optimize_mcp: bool = False) -> FixReport:
    """Preview (default) or apply safe deterministic fixes under target."""
    root = Path(target)
    report = FixReport(target=str(target), apply=apply)
    if not root.exists():
        report.errors.append(f"Target does not exist: {target}")
        return report

    files = iter_files(root)
    for path in files:
        if path.name.endswith(".remmap.bak"):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            original = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        report.files_inspected += 1
        cur = original
        applied_fixes: list[tuple[str, str]] = []

        fix_fns = [_fix_ollama_bind, _fix_mcp_and_a2a_json, _fix_mcp_secret_templating, _fix_prompt_instructions, _fix_yaml_configs, _fix_dockerfile, _fix_terraform_iac, _fix_helm_values]
        if optimize_mcp:
            fix_fns.append(_fix_optimize_mcp_schema)
        for fn in fix_fns:
            cur, fixes = fn(path, cur)
            applied_fixes.extend(fixes)

        if cur == original or not applied_fixes:
            continue

        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        preview_original, preview_cur = original, cur
        redacted_preview = _redact_mcp_preview(path, original, cur)
        if redacted_preview is not None:
            preview_original, preview_cur = redacted_preview
        else:
            preview_original = _redact_preview_text(original)
            preview_cur = _redact_preview_text(cur)
        diff = "".join(
            difflib.unified_diff(
                preview_original.splitlines(keepends=True),
                preview_cur.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        tok_delta = max(0, estimate_tokens(original) - estimate_tokens(cur))
        fix_ids = ",".join(fid for fid, _ in applied_fixes)
        if "FIX-MCP-SECRET-TEMPLATE" in fix_ids and redacted_preview is None:
            diff = re.sub(r"(-\s*\"[A-Za-z0-9_]+\"\s*:\s*\")([^\"]{6,})(\")", r"\1[REDACTED]\3", diff)
        desc = "; ".join(d for _, d in applied_fixes)

        backup_path: str | None = None
        did_apply = False
        if apply:
            try:
                backup_path = _atomic_write_with_backup(path, cur)
                did_apply = True
            except OSError as exc:
                report.errors.append(f"Failed to write {rel}: {exc}")
                continue

        report.changes.append(
            FixChange(
                fix_id=fix_ids,
                path=rel,
                description=desc,
                diff=diff,
                estimated_tokens_saved=tok_delta,
                applied=did_apply,
                backup_path=backup_path,
            )
        )

    return report


def format_fix_text(report: FixReport) -> str:
    mode = "APPLY" if report.apply else "DRY-RUN (no files modified; pass --apply to write)"
    lines = [
        f"RemMap Fix — {mode}",
        "=" * 56,
        f"Target: {report.target} | Files inspected: {report.files_inspected} | Changes: {len(report.changes)}",
    ]
    if report.total_estimated_tokens_saved > 0:
        lines.append(
            f"Estimated Tokens Reclaimed (heuristic): ~{report.total_estimated_tokens_saved}"
        )
    if not report.changes:
        lines.append("No safe deterministic fixes needed.")
    else:
        for ch in report.changes:
            lines.append("")
            lines.append(f"[{ch.fix_id}] {ch.path} — {ch.description}")
            if ch.backup_path:
                lines.append(f"  Backup: {ch.backup_path}")
            lines.append(ch.diff.rstrip())
    if report.errors:
        lines.append("")
        lines.append("Errors:")
        for e in report.errors:
            lines.append(f"  - {e}")
    return "\n".join(lines) + "\n"
