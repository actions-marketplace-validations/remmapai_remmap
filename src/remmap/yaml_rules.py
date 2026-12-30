"""Declarative custom YAML policy rules for RemMap.

Rules are data only: no code is executed. Matching is bounded (file size, line
length, match counts) and regular expressions are screened for catastrophic
backtracking before they are compiled. YAML is parsed with the bundled
standard-library YAML parser, so no extra dependency is required.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap.models import Finding, RuleMetadata, ScanResult, Severity
from remmap.scanners._api_audit.yaml_parser import YAMLParseError, parse_yaml
from remmap.scanners.common import iter_files

YAML_SUFFIXES = (".yaml", ".yml")
RULE_SUFFIXES = (".yaml", ".yml", ".toml")
MAX_RULE_FILE_BYTES = 2 * 1024 * 1024
MAX_RULES_PER_FILE = 500
MAX_PATTERN_LENGTH = 512
MAX_LITERAL_LENGTH = 1024
MAX_LIST_ITEMS = 100
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_LENGTH = 20_000
MAX_MATCHES_PER_RULE_PER_FILE = 100
MAX_PATH_LENGTH = 256

_RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{1,63}$")
_SEVERITIES = {s.value for s in Severity}

TOP_LEVEL_KEYS = {"version", "rules"}
RULE_KEYS = {
    "id",
    "title",
    "severity",
    "category",
    "message",
    "remediation",
    "file_globs",
    "exclude_globs",
    "regex",
    "not_regex",
    "json_path",
    "yaml_key",
    "contains_all",
    "contains_any",
    "ignore_case",
    "cwe",
    "owasp",
}
POSITIVE_MATCHERS = ("regex", "json_path", "yaml_key", "contains_all", "contains_any")
STRUCTURED_KEYS = {"path", "equals", "not_equals", "regex", "exists", "contains"}


class RuleValidationError(ValueError):
    """Raised when custom rule files fail validation."""

    def __init__(self, diagnostics: list[str]) -> None:
        self.diagnostics = list(diagnostics)
        super().__init__("; ".join(self.diagnostics))


@dataclass
class StructuredMatcher:
    path: str
    equals: Any = None
    has_equals: bool = False
    not_equals: Any = None
    has_not_equals: bool = False
    regex: re.Pattern[str] | None = None
    exists: bool | None = None
    contains: str | None = None


@dataclass
class YamlRule:
    metadata: RuleMetadata
    source: str
    message: str
    file_globs: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()
    regex: re.Pattern[str] | None = None
    not_regex: re.Pattern[str] | None = None
    json_path: StructuredMatcher | None = None
    yaml_key: StructuredMatcher | None = None
    contains_all: tuple[str, ...] = ()
    contains_any: tuple[str, ...] = ()
    ignore_case: bool = False


@dataclass
class ValidationReport:
    files: list[str] = field(default_factory=list)
    rules: list[YamlRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    toml_rules: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors


def _redos_reason(pattern: str) -> str | None:
    """Heuristic screen for regexes prone to catastrophic backtracking."""
    if len(pattern) > MAX_PATTERN_LENGTH:
        return f"pattern exceeds {MAX_PATTERN_LENGTH} characters"
    # Nested quantifiers such as (a+)+ or (a*)* or (a+){2,}
    depth = 0
    group_has_quant: list[bool] = []
    group_has_alt: list[bool] = []
    i = 0
    in_class = False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
            group_has_quant.append(False)
            group_has_alt.append(False)
        elif ch == ")":
            quantified_inside = group_has_quant.pop() if group_has_quant else False
            alt_inside = group_has_alt.pop() if group_has_alt else False
            depth = max(0, depth - 1)
            nxt = pattern[i + 1] if i + 1 < len(pattern) else ""
            outer_quant = nxt in ("*", "+") or (nxt == "{" and not re.match(r"\{\d+\}", pattern[i + 1 :]))
            if outer_quant and (quantified_inside or alt_inside):
                return "nested or ambiguous quantifiers (possible catastrophic backtracking)"
            if group_has_quant and (quantified_inside or outer_quant):
                group_has_quant[-1] = True
        elif ch == "|":
            if group_has_alt:
                group_has_alt[-1] = True
        elif ch in ("*", "+") or (ch == "{" and re.match(r"\{\d*,?\d*\}", pattern[i:])):
            if group_has_quant:
                group_has_quant[-1] = True
        i += 1
    if re.search(r"\\[1-9]", pattern):
        return "backreferences are not allowed in custom rule patterns"
    return None


def _compile(pattern: str, ignore_case: bool, where: str, errors: list[str]) -> re.Pattern[str] | None:
    reason = _redos_reason(pattern)
    if reason:
        errors.append(f"{where}: unsafe regex {pattern!r}: {reason}")
        return None
    try:
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as exc:
        errors.append(f"{where}: invalid regex {pattern!r}: {exc}")
        return None


def _str_list(val: Any, where: str, key: str, errors: list[str], *, limit: int = MAX_LITERAL_LENGTH) -> tuple[str, ...]:
    if val is None:
        return ()
    items = [val] if isinstance(val, str) else val
    if not isinstance(items, list):
        errors.append(f"{where}: '{key}' must be a string or a list of strings")
        return ()
    if len(items) > MAX_LIST_ITEMS:
        errors.append(f"{where}: '{key}' has more than {MAX_LIST_ITEMS} items")
        return ()
    out: list[str] = []
    for item in items:
        if not isinstance(item, (str, int, float)) or isinstance(item, bool):
            errors.append(f"{where}: '{key}' items must be strings")
            continue
        s = str(item)
        if not s.strip():
            errors.append(f"{where}: '{key}' contains an empty item")
            continue
        if len(s) > limit:
            errors.append(f"{where}: '{key}' item exceeds {limit} characters")
            continue
        out.append(s)
    return tuple(out)


def _structured(val: Any, where: str, key: str, ignore_case: bool, errors: list[str]) -> StructuredMatcher | None:
    if isinstance(val, str):
        spec: dict[str, Any] = {"path": val}
    elif isinstance(val, dict):
        spec = val
    else:
        errors.append(f"{where}: '{key}' must be a dotted path string or a mapping")
        return None
    unknown = sorted(set(map(str, spec.keys())) - STRUCTURED_KEYS)
    if unknown:
        errors.append(f"{where}: '{key}' has unknown field(s): {', '.join(unknown)}")
    path = spec.get("path")
    if not isinstance(path, str) or not path.strip():
        errors.append(f"{where}: '{key}' requires a non-empty 'path'")
        return None
    path = path.strip()
    if len(path) > MAX_PATH_LENGTH:
        errors.append(f"{where}: '{key}' path exceeds {MAX_PATH_LENGTH} characters")
        return None
    if not re.match(r"^\$?\.?[A-Za-z0-9_\-\[\]\.'\"*]+$", path):
        errors.append(f"{where}: '{key}' path {path!r} contains unsupported characters")
        return None
    m = StructuredMatcher(path=path)
    if "equals" in spec:
        m.equals = spec["equals"]
        m.has_equals = True
    if "not_equals" in spec:
        m.not_equals = spec["not_equals"]
        m.has_not_equals = True
    if "exists" in spec:
        if not isinstance(spec["exists"], bool):
            errors.append(f"{where}: '{key}.exists' must be true or false")
        else:
            m.exists = spec["exists"]
    if "contains" in spec:
        if not isinstance(spec["contains"], (str, int, float)) or isinstance(spec["contains"], bool):
            errors.append(f"{where}: '{key}.contains' must be a string")
        else:
            m.contains = str(spec["contains"])
    if "regex" in spec:
        if not isinstance(spec["regex"], str) or not spec["regex"]:
            errors.append(f"{where}: '{key}.regex' must be a non-empty string")
        else:
            m.regex = _compile(spec["regex"], ignore_case, f"{where}: {key}.regex", errors)
    return m


def _parse_rule(entry: Any, idx: int, source: str, errors: list[str]) -> YamlRule | None:
    where = f"{source}: rule #{idx}"
    if not isinstance(entry, dict):
        errors.append(f"{where} must be a mapping")
        return None
    before = len(errors)
    rid_raw = entry.get("id")
    rid = str(rid_raw).strip().upper() if isinstance(rid_raw, (str, int)) and not isinstance(rid_raw, bool) else ""
    if not rid:
        errors.append(f"{where} is missing 'id'")
    elif not _RULE_ID_RE.match(rid):
        errors.append(f"{where} has invalid id {rid_raw!r} (use letters, digits, '-' or '_', e.g. ORG-001)")
    if rid:
        where = f"{source}: rule {rid}"
    unknown = sorted(str(k) for k in entry.keys() if str(k) not in RULE_KEYS)
    if unknown:
        errors.append(f"{where}: unknown field(s): {', '.join(unknown)}")

    title = entry.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append(f"{where} is missing 'title'")
        title = ""
    sev_raw = entry.get("severity", "medium")
    sev = str(sev_raw).strip().lower() if isinstance(sev_raw, str) else ""
    if sev not in _SEVERITIES:
        errors.append(f"{where} has invalid severity {sev_raw!r} (expected one of: critical, high, medium, low, info)")
        sev = "medium"
    for key in ("category", "message", "remediation"):
        if key in entry and not isinstance(entry[key], str):
            errors.append(f"{where}: '{key}' must be a string")
    ignore_case = entry.get("ignore_case", False)
    if not isinstance(ignore_case, bool):
        errors.append(f"{where}: 'ignore_case' must be true or false")
        ignore_case = False

    if not any(k in entry for k in POSITIVE_MATCHERS):
        errors.append(f"{where} needs at least one matcher: {', '.join(POSITIVE_MATCHERS)}")
    if "not_regex" in entry and "regex" not in entry:
        errors.append(f"{where}: 'not_regex' requires 'regex'")

    regex = None
    if "regex" in entry:
        if not isinstance(entry["regex"], str) or not entry["regex"]:
            errors.append(f"{where}: 'regex' must be a non-empty string")
        else:
            regex = _compile(entry["regex"], ignore_case, f"{where}: regex", errors)
    not_regex = None
    if "not_regex" in entry:
        if not isinstance(entry["not_regex"], str) or not entry["not_regex"]:
            errors.append(f"{where}: 'not_regex' must be a non-empty string")
        else:
            not_regex = _compile(entry["not_regex"], ignore_case, f"{where}: not_regex", errors)

    json_path = _structured(entry["json_path"], where, "json_path", ignore_case, errors) if "json_path" in entry else None
    yaml_key = _structured(entry["yaml_key"], where, "yaml_key", ignore_case, errors) if "yaml_key" in entry else None
    contains_all = _str_list(entry.get("contains_all"), where, "contains_all", errors)
    contains_any = _str_list(entry.get("contains_any"), where, "contains_any", errors)
    if "contains_all" in entry and not contains_all:
        errors.append(f"{where}: 'contains_all' must not be empty")
    if "contains_any" in entry and not contains_any:
        errors.append(f"{where}: 'contains_any' must not be empty")
    file_globs = _str_list(entry.get("file_globs"), where, "file_globs", errors, limit=MAX_PATH_LENGTH)
    exclude_globs = _str_list(entry.get("exclude_globs"), where, "exclude_globs", errors, limit=MAX_PATH_LENGTH)
    cwe = _str_list(entry.get("cwe"), where, "cwe", errors, limit=64)
    owasp = _str_list(entry.get("owasp"), where, "owasp", errors, limit=64)

    if len(errors) != before or not rid:
        return None

    category = str(entry.get("category") or "custom").strip() or "custom"
    message = str(entry.get("message") or title).strip()
    remediation = str(entry.get("remediation") or "Review and remediate according to organization policy.").strip()
    meta = RuleMetadata(
        rule_id=rid,
        scanner=category,
        title=title.strip(),
        description=message,
        severity=Severity(sev),
        remediation=remediation,
        cwe=cwe,
        owasp_agentic=owasp,
    )
    return YamlRule(
        metadata=meta,
        source=source,
        message=message,
        file_globs=file_globs,
        exclude_globs=exclude_globs,
        regex=regex,
        not_regex=not_regex,
        json_path=json_path,
        yaml_key=yaml_key,
        contains_all=contains_all,
        contains_any=contains_any,
        ignore_case=ignore_case,
    )


def parse_rules_document(text: str, source: str) -> tuple[list[YamlRule], list[str]]:
    """Parse and strictly validate one YAML rule document."""
    errors: list[str] = []
    try:
        data = parse_yaml(text)
    except YAMLParseError as exc:
        return [], [f"{source}: {exc}"]
    except RecursionError:
        return [], [f"{source}: YAML nesting is too deep"]
    if data is None:
        return [], [f"{source}: file is empty"]
    if isinstance(data, list):
        raw_rules = data
    elif isinstance(data, dict):
        unknown = sorted(str(k) for k in data.keys() if str(k) not in TOP_LEVEL_KEYS)
        if unknown:
            errors.append(f"{source}: unknown top-level field(s): {', '.join(unknown)}")
        if "version" in data and not isinstance(data["version"], (int, str)):
            errors.append(f"{source}: 'version' must be a number or string")
        raw_rules = data.get("rules")
        if raw_rules is None:
            errors.append(f"{source}: missing top-level 'rules' list")
            return [], errors
        if not isinstance(raw_rules, list):
            errors.append(f"{source}: 'rules' must be a list")
            return [], errors
    else:
        return [], [f"{source}: expected a mapping with 'rules' or a list of rules"]
    if not raw_rules:
        errors.append(f"{source}: 'rules' list is empty")
    if len(raw_rules) > MAX_RULES_PER_FILE:
        errors.append(f"{source}: more than {MAX_RULES_PER_FILE} rules")
        return [], errors
    rules: list[YamlRule] = []
    for idx, entry in enumerate(raw_rules, start=1):
        rule = _parse_rule(entry, idx, source, errors)
        if rule is not None:
            rules.append(rule)
    return rules, errors


def _document_rule_ids(text: str) -> list[str]:
    """Return rule IDs declared in a YAML document, including invalid rules."""
    try:
        data = parse_yaml(text)
    except (YAMLParseError, RecursionError, ValueError):
        return []
    raw = data if isinstance(data, list) else (data.get("rules") if isinstance(data, dict) else None)
    if not isinstance(raw, list):
        return []
    ids: list[str] = []
    for entry in raw:
        if isinstance(entry, dict) and isinstance(entry.get("id"), (str, int)) and not isinstance(entry.get("id"), bool):
            rid = str(entry["id"]).strip().upper()
            if rid:
                ids.append(rid)
    return ids


def discover_rule_files(path: str | Path) -> list[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    if p.is_dir():
        found = [c for c in sorted(p.rglob("*")) if c.is_file() and c.suffix.lower() in RULE_SUFFIXES]
        return found
    raise FileNotFoundError(f"Custom rules path not found: {path}")


def validate_rule_paths(paths: list[str | Path]) -> ValidationReport:
    """Validate rule files or directories; collects every diagnostic."""
    report = ValidationReport()
    seen: dict[str, str] = {}
    files: list[Path] = []
    for path in paths:
        try:
            found = discover_rule_files(path)
        except FileNotFoundError as exc:
            report.errors.append(str(exc))
            continue
        if not found:
            report.errors.append(f"{path}: no .yaml, .yml, or .toml rule files found")
        files.extend(found)
    for f in files:
        label = str(f)
        report.files.append(label)
        try:
            if f.stat().st_size > MAX_RULE_FILE_BYTES:
                report.errors.append(f"{label}: rule file exceeds {MAX_RULE_FILE_BYTES} bytes")
                continue
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            report.errors.append(f"{label}: cannot read file: {exc}")
            continue
        suffix = f.suffix.lower()
        if suffix == ".toml":
            from remmap.custom_rules import load_custom_rules

            try:
                loaded = load_custom_rules(f)
            except Exception as exc:  # TOML errors surface as ValueError/TOMLDecodeError
                report.errors.append(f"{label}: {exc}")
                continue
            report.toml_rules += len(loaded)
            for cr in loaded:
                rid = cr.metadata.rule_id
                if rid in seen:
                    report.errors.append(f"{label}: duplicate rule id {rid!r} (first defined in {seen[rid]})")
                else:
                    seen[rid] = label
            continue
        if suffix not in YAML_SUFFIXES:
            report.errors.append(f"{label}: unsupported rule file type (expected .yaml, .yml, or .toml)")
            continue
        rules, errors = parse_rules_document(text, label)
        report.errors.extend(errors)
        valid_ids = {rule.metadata.rule_id for rule in rules}
        for rid in _document_rule_ids(text):
            if rid in seen:
                report.errors.append(f"{label}: duplicate rule id {rid!r} (first defined in {seen[rid]})")
            else:
                seen[rid] = label
        for rule in rules:
            if rule.metadata.rule_id in valid_ids:
                report.rules.append(rule)
    return report


def load_yaml_rules(path: str | Path) -> list[YamlRule]:
    report = validate_rule_paths([path])
    if report.errors:
        raise RuleValidationError(report.errors)
    return report.rules


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

_MISSING = object()


def _glob_match(rel: str, globs: tuple[str, ...]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    for g in globs:
        pat = g.replace("\\", "/")
        if pat.startswith("./"):
            pat = pat[2:]
        if fnmatch.fnmatchcase(rel, pat) or fnmatch.fnmatchcase(name, pat):
            return True
        if pat.startswith("**/") and (fnmatch.fnmatchcase(rel, pat[3:]) or fnmatch.fnmatchcase(name, pat[3:])):
            return True
        if pat.endswith("/**") and (rel == pat[:-3] or rel.startswith(pat[:-3] + "/")):
            return True
    return False


def rule_applies(rule: YamlRule, rel: str) -> bool:
    if rule.file_globs and not _glob_match(rel, rule.file_globs):
        return False
    if rule.exclude_globs and _glob_match(rel, rule.exclude_globs):
        return False
    return True


def _split_path(path: str) -> list[str]:
    p = path.strip()
    if p.startswith("$"):
        p = p[1:]
    p = p.lstrip(".")
    tokens: list[str] = []
    for m in re.finditer(r"\[(\d+|\*|\"[^\"]*\"|'[^']*')\]|([^.\[\]]+)", p):
        if m.group(2) is not None:
            tokens.append(m.group(2))
        else:
            tok = m.group(1)
            if tok[:1] in ("'", '"'):
                tok = tok[1:-1]
            tokens.append(tok)
    return tokens[:32]


def _lookup(doc: Any, tokens: list[str]) -> list[Any]:
    current = [doc]
    for tok in tokens:
        nxt: list[Any] = []
        for node in current:
            if tok == "*":
                if isinstance(node, dict):
                    nxt.extend(node.values())
                elif isinstance(node, list):
                    nxt.extend(node)
            elif isinstance(node, dict) and tok in node:
                nxt.append(node[tok])
            elif isinstance(node, list) and tok.isdigit() and int(tok) < len(node):
                nxt.append(node[int(tok)])
        current = nxt
        if not current:
            break
    return current


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _value_equal(actual: Any, expected: Any) -> bool:
    if isinstance(expected, bool) or isinstance(actual, bool):
        return actual is expected or _as_text(actual).lower() == _as_text(expected).lower()
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return actual == expected
    return _as_text(actual) == _as_text(expected)


def _structured_hits(doc: Any, m: StructuredMatcher, ignore_case: bool) -> list[str]:
    values = _lookup(doc, _split_path(m.path))
    if m.exists is False:
        return [f"{m.path} is absent"] if not values else []
    hits: list[str] = []
    for v in values:
        text = _as_text(v)
        if m.has_equals and not _value_equal(v, m.equals):
            continue
        if m.has_not_equals and _value_equal(v, m.not_equals):
            continue
        if m.contains is not None:
            hay, needle = (text.lower(), m.contains.lower()) if ignore_case else (text, m.contains)
            if needle not in hay:
                continue
        if m.regex is not None and not m.regex.search(text[:MAX_LINE_LENGTH]):
            continue
        hits.append(f"{m.path} = {text[:120]}")
        if len(hits) >= MAX_MATCHES_PER_RULE_PER_FILE:
            break
    return hits


def _parse_structured_doc(text: str, rel: str, kind: str) -> Any:
    suffix = Path(rel).suffix.lower()
    try:
        if kind == "json":
            if suffix in YAML_SUFFIXES:
                return parse_yaml(text)
            return json.loads(text)
        if suffix == ".json":
            return json.loads(text)
        return parse_yaml(text)
    except (ValueError, YAMLParseError, RecursionError):
        return _MISSING


def _line_of(text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def _finding(rule: YamlRule, rel: str, line: int, evidence: str) -> Finding:
    meta = rule.metadata
    return Finding(
        rule_id=meta.rule_id,
        scanner=meta.scanner,
        title=meta.title,
        message=rule.message,
        severity=meta.severity,
        target=rel,
        line=max(1, line),
        evidence=evidence[:200],
        remediation=meta.remediation,
        cwe=meta.cwe,
        owasp_agentic=meta.owasp_agentic,
        help_uri=meta.help_uri,
        metadata={"custom_rule": True, "rule_source": Path(rule.source).name},
    )


def evaluate_rule_on_text(rule: YamlRule, text: str, rel: str) -> list[Finding]:
    """Evaluate one rule against one file's text."""
    if not rule_applies(rule, rel):
        return []
    hay = text.lower() if rule.ignore_case else text
    if rule.contains_all:
        for needle in rule.contains_all:
            n = needle.lower() if rule.ignore_case else needle
            if n not in hay:
                return []
    if rule.contains_any:
        if not any((n.lower() if rule.ignore_case else n) in hay for n in rule.contains_any):
            return []

    structured_evidence: list[tuple[int, str]] = []
    for kind, matcher in (("json", rule.json_path), ("yaml", rule.yaml_key)):
        if matcher is None:
            continue
        doc = _parse_structured_doc(text, rel, kind)
        if doc is _MISSING:
            return []
        hits = _structured_hits(doc, matcher, rule.ignore_case)
        if not hits:
            return []
        last = _split_path(matcher.path)[-1] if _split_path(matcher.path) else ""
        structured_evidence.append((_line_of(text, last.strip("*")), hits[0]))

    if rule.regex is not None:
        findings: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > MAX_LINE_LENGTH:
                line = line[:MAX_LINE_LENGTH]
            m = rule.regex.search(line)
            if not m:
                continue
            if rule.not_regex is not None and rule.not_regex.search(line):
                continue
            findings.append(_finding(rule, rel, lineno, m.group(0)))
            if len(findings) >= MAX_MATCHES_PER_RULE_PER_FILE:
                break
        return findings

    if structured_evidence:
        line, evidence = structured_evidence[0]
        return [_finding(rule, rel, line, evidence)]

    # File-level contains matchers only.
    if rule.contains_all or rule.contains_any:
        needles = list(rule.contains_all) + list(rule.contains_any)
        line = 1
        evidence = ""
        for n in needles:
            probe = n
            idx = hay.find(probe.lower() if rule.ignore_case else probe)
            if idx >= 0:
                line = text.count("\n", 0, idx) + 1
                evidence = n
                break
        return [_finding(rule, rel, line, evidence)]
    return []


def _relative(fpath: Path, base: Path) -> str:
    try:
        return fpath.resolve().relative_to(base).as_posix()
    except (ValueError, OSError):
        return fpath.name


def run_yaml_rules_on_path(target: str | Path, rules: list[YamlRule], result: ScanResult) -> int:
    if not rules:
        return 0
    root = Path(target)
    if not root.exists():
        return 0
    base = root.parent.resolve() if root.is_file() else root.resolve()
    files = [root] if root.is_file() else iter_files(root)
    rule_sources = {str(Path(r.source).resolve()) for r in rules}
    added = 0
    for fpath in files:
        try:
            if str(fpath.resolve()) in rule_sources:
                continue
            if fpath.stat().st_size > MAX_SCAN_FILE_BYTES:
                continue
            raw = fpath.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        rel = _relative(fpath, base)
        for rule in rules:
            hits = evaluate_rule_on_text(rule, text, rel)
            if hits:
                result.findings.extend(hits)
                added += len(hits)
    if added and "custom" not in result.scanners_run:
        result.scanners_run.append("custom")
    return added


def run_yaml_rules_on_text(text: str, filename: str, rules: list[YamlRule], result: ScanResult) -> int:
    if not rules:
        return 0
    added = 0
    for rule in rules:
        hits = evaluate_rule_on_text(rule, text, filename)
        if hits:
            result.findings.extend(hits)
            added += len(hits)
    if added and "custom" not in result.scanners_run:
        result.scanners_run.append("custom")
    return added
