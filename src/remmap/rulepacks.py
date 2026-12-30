"""Modular custom rulepacks (remmap-pack.yaml), scaffolding, and fixture test harness.

Pure Python standard library + RemMap's bundled YAML parser; zero extra dependencies.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap import __version__ as REMMAP_VERSION
from remmap.scanners._api_audit.yaml_parser import YAMLParseError, parse_yaml
from remmap.yaml_rules import (
    RuleValidationError,
    YamlRule,
    discover_rule_files,
    evaluate_rule_on_text,
    load_yaml_rules,
    validate_rule_paths,
)

PACK_MANIFEST_NAMES = ("remmap-pack.yaml", "remmap-pack.yml")
_PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_VERSION_RE = re.compile(r"^[0-9]+(.[0-9]+){1,3}([+-][0-9A-Za-z.-]+)?$")
_DISALLOWED_PACK_SUFFIXES = frozenset(
    {
        ".py",
        ".pyc",
        ".pyo",
        ".sh",
        ".bash",
        ".zsh",
        ".ksh",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bat",
        ".cmd",
        ".ps1",
        ".rb",
        ".pl",
        ".php",
    }
)
_INLINE_MARKER_RE = re.compile(
    r"(?:#|//)\s*(ruleid|ok)\s*:\s*([A-Z][A-Z0-9_-]{1,63}(?:\s*,\s*[A-Z][A-Z0-9_-]{1,63})*)",
    re.IGNORECASE,
)


class RulepackValidationError(ValueError):
    """Raised when a remmap-pack.yaml manifest or its rules are invalid."""

    def __init__(self, diagnostics: list[str]) -> None:
        self.diagnostics = list(diagnostics)
        super().__init__("; ".join(self.diagnostics))


@dataclass(frozen=True)
class RulepackManifest:
    """Parsed metadata from remmap-pack.yaml."""

    name: str
    version: str
    description: str = ""
    min_remmap_version: str = ""
    rules: tuple[str, ...] = ("rules/*.yaml", "rules/*.yml")
    tests: tuple[str, ...] = ("tests/*",)
    tags: tuple[str, ...] = ()
    license: str = ""
    root_dir: Path = field(default_factory=Path)
    manifest_path: Path = field(default_factory=Path)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "min_remmap_version": self.min_remmap_version,
            "rules": list(self.rules),
            "tests": list(self.tests),
            "tags": list(self.tags),
            "license": self.license,
            "root_dir": str(self.root_dir),
            "manifest_path": str(self.manifest_path),
        }


@dataclass
class Rulepack:
    """A validated modular rulepack with loaded declarative YAML rules."""

    manifest: RulepackManifest
    rules: list[YamlRule] = field(default_factory=list)
    rule_files: list[Path] = field(default_factory=list)
    source_kind: str = "local"  # local | cached | bundled
    source_ref: str = ""

    @property
    def name(self) -> str:
        return self.manifest.name

    @property
    def version(self) -> str:
        return self.manifest.version


@dataclass
class RuleTestCaseResult:
    """Outcome for a single rulepack test fixture or declarative test case."""

    name: str
    kind: str  # "inline" | "yaml_case"
    source: str
    passed: bool
    failures: list[str] = field(default_factory=list)
    assertions: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "source": self.source,
            "passed": self.passed,
            "assertions": self.assertions,
            "failures": list(self.failures),
        }


@dataclass
class RuleTestReport:
    """Aggregated report for remmap rules test."""

    target: str
    pack_name: str
    rule_count: int
    results: list[RuleTestCaseResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    @property
    def total_assertions(self) -> int:
        return sum(r.assertions for r in self.results)

    @property
    def ok(self) -> bool:
        return not self.errors and self.failed_count == 0 and len(self.results) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "target": self.target,
            "pack_name": self.pack_name,
            "rule_count": self.rule_count,
            "passed": self.passed_count,
            "failed": self.failed_count,
            "assertions": self.total_assertions,
            "errors": list(self.errors),
            "results": [r.to_dict() for r in self.results],
        }


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    core = ver.split("-", 1)[0].split("+", 1)[0]
    parts: list[int] = []
    for piece in core.split("."):
        if piece.isdigit():
            parts.append(int(piece))
        else:
            break
    return tuple(parts)


def _version_at_least(current: str, minimum: str) -> bool:
    cur = _parse_version_tuple(current)
    req = _parse_version_tuple(minimum)
    max_len = max(len(cur), len(req))
    cur_pad = cur + (0,) * (max_len - len(cur))
    req_pad = req + (0,) * (max_len - len(req))
    return cur_pad >= req_pad


def find_pack_manifest(path: str | Path) -> Path | None:
    """Locate remmap-pack.yaml/.yml from a directory or manifest file path."""
    p = Path(path)
    if p.is_file():
        if p.name in PACK_MANIFEST_NAMES:
            return p.resolve()
        return None
    if p.is_dir():
        for name in PACK_MANIFEST_NAMES:
            cand = p / name
            if cand.is_file():
                return cand.resolve()
    return None


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def _validate_glob_pattern(pat: str, field_name: str, where: str, errors: list[str]) -> str | None:
    s = pat.strip()
    if not s:
        errors.append(f"{where}: {field_name} contains an empty pattern")
        return None
    if s.startswith("/") or s.startswith("\\") or re.match(r"^[A-Za-z]:", s):
        errors.append(f"{where}: {field_name} pattern {s!r} must be relative")
        return None
    parts = s.replace("\\", "/").split("/")
    if ".." in parts:
        errors.append(f"{where}: {field_name} pattern {s!r} cannot contain '..'")
        return None
    return s


def _expand_pack_globs(root: Path, patterns: tuple[str, ...]) -> list[Path]:
    root_res = root.resolve()
    found: dict[str, Path] = {}
    for pat in patterns:
        for cand in sorted(root_res.glob(pat)):
            if not cand.is_file():
                continue
            if cand.is_symlink() and not _is_within_root(cand, root_res):
                raise RulepackValidationError([f"{cand}: symlink escapes rulepack root {root_res}"])
            if not _is_within_root(cand, root_res):
                raise RulepackValidationError([f"{cand}: path escapes rulepack root {root_res}"])
            found[str(cand.resolve())] = cand.resolve()
    return [found[k] for k in sorted(found)]


def parse_pack_manifest(manifest_path: str | Path) -> RulepackManifest:
    """Parse and validate a remmap-pack.yaml manifest."""
    mp = Path(manifest_path).resolve()
    where = str(mp)
    try:
        text = mp.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulepackValidationError([f"{where}: cannot read manifest: {exc}"]) from exc
    try:
        doc = parse_yaml(text)
    except YAMLParseError as exc:
        raise RulepackValidationError([f"{where}: YAML parse error: {exc}"]) from exc
    if not isinstance(doc, dict):
        raise RulepackValidationError([f"{where}: manifest must be a YAML mapping"])

    errors: list[str] = []
    allowed_keys = {
        "name",
        "version",
        "description",
        "min_remmap_version",
        "rules",
        "tests",
        "tags",
        "license",
    }
    unknown = sorted(set(doc.keys()) - allowed_keys)
    if unknown:
        errors.append(f"{where}: unknown manifest key(s): {', '.join(unknown)}")

    raw_name = str(doc.get("name", "") or "").strip()
    if not raw_name or not _PACK_NAME_RE.match(raw_name):
        errors.append(
            f"{where}: 'name' is required and must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
        )

    raw_version = str(doc.get("version", "") or "").strip()
    if not raw_version or not _VERSION_RE.match(raw_version):
        errors.append(f"{where}: 'version' is required and must be a valid version (e.g. 1.0.0)")

    min_ver = str(doc.get("min_remmap_version", "") or "").strip()
    if min_ver:
        if not _VERSION_RE.match(min_ver):
            errors.append(f"{where}: invalid min_remmap_version {min_ver!r}")
        elif not _version_at_least(REMMAP_VERSION, min_ver):
            errors.append(
                f"{where}: pack requires remmap >= {min_ver} (current: {REMMAP_VERSION})"
            )

    def _parse_str_list(key: str, default: tuple[str, ...], *, check_glob: bool = False) -> tuple[str, ...]:
        if key not in doc or doc[key] is None:
            return default
        val = doc[key]
        if not isinstance(val, list):
            errors.append(f"{where}: '{key}' must be a list of strings")
            return default
        out: list[str] = []
        for item in val:
            if not isinstance(item, str):
                errors.append(f"{where}: '{key}' entries must be strings")
                continue
            if check_glob:
                clean = _validate_glob_pattern(item, key, where, errors)
                if clean is not None:
                    out.append(clean)
            else:
                s = item.strip()
                if s:
                    out.append(s)
        return tuple(out) if out else default

    rules_globs = _parse_str_list("rules", ("rules/*.yaml", "rules/*.yml"), check_glob=True)
    tests_globs = _parse_str_list("tests", ("tests/*",), check_glob=True)
    tags = _parse_str_list("tags", ())

    if errors:
        raise RulepackValidationError(errors)

    return RulepackManifest(
        name=raw_name,
        version=raw_version,
        description=str(doc.get("description", "") or "").strip(),
        min_remmap_version=min_ver,
        rules=rules_globs,
        tests=tests_globs,
        tags=tags,
        license=str(doc.get("license", "") or "").strip(),
        root_dir=mp.parent,
        manifest_path=mp,
    )


def load_rulepack(path: str | Path, *, source_kind: str = "local", source_ref: str = "") -> Rulepack:
    """Load and validate a modular rulepack from a directory or remmap-pack.yaml path."""
    mp = find_pack_manifest(path)
    if mp is None:
        raise RulepackValidationError([f"{path}: remmap-pack.yaml not found"])
    manifest = parse_pack_manifest(mp)
    rule_files = _expand_pack_globs(manifest.root_dir, manifest.rules)
    rule_files = [f for f in rule_files if f.resolve() != mp.resolve()]
    if not rule_files:
        raise RulepackValidationError(
            [f"{mp}: no rule files matched patterns {list(manifest.rules)}"]
        )

    for rf in rule_files:
        if rf.suffix.lower() in _DISALLOWED_PACK_SUFFIXES:
            raise RulepackValidationError(
                [f"{rf}: executable or script files are not allowed in declarative rulepacks"]
            )
        if rf.suffix.lower() not in (".yaml", ".yml"):
            raise RulepackValidationError(
                [f"{rf}: rulepack rule files must be .yaml or .yml"]
            )

    report = validate_rule_paths([str(f) for f in rule_files])
    if not report.ok:
        raise RulepackValidationError(report.errors)

    loaded_rules: list[YamlRule] = []
    seen_ids: dict[str, str] = {}
    for rf in rule_files:
        try:
            file_rules = load_yaml_rules(rf)
        except RuleValidationError as exc:
            raise RulepackValidationError(exc.diagnostics) from exc
        for rule in file_rules:
            rid = rule.metadata.rule_id
            if rid in seen_ids:
                raise RulepackValidationError(
                    [f"{rf}: duplicate rule id {rid!r} (first defined in {seen_ids[rid]})"]
                )
            seen_ids[rid] = str(rf)
            loaded_rules.append(rule)

    return Rulepack(
        manifest=manifest,
        rules=loaded_rules,
        rule_files=rule_files,
        source_kind=source_kind,
        source_ref=source_ref or str(manifest.root_dir),
    )


def init_rulepack(
    dest: str | Path,
    *,
    name: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Scaffold a ready-to-use modular custom rulepack directory."""
    target = Path(dest).resolve()
    pack_name = (name or target.name or "custom-pack").lower()
    pack_name = re.sub(r"[^a-z0-9._-]+", "-", pack_name).strip("-._") or "custom-pack"
    if not pack_name[0].isalnum():
        pack_name = f"pack-{pack_name}"

    if target.exists() and any(target.iterdir()) and not force:
        raise FileExistsError(
            f"Destination directory is not empty: {target} (use --force to overwrite)"
        )

    rules_dir = target / "rules"
    tests_dir = target / "tests"
    rules_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)

    manifest_text = (
        f"name: {pack_name}\n"
        f"version: 0.1.0\n"
        f"description: Custom RemMap security policy pack for {pack_name}\n"
        f"min_remmap_version: {REMMAP_VERSION}\n"
        f"license: MIT\n"
        f"tags:\n"
        f"  - custom\n"
        f"  - policy\n"
        f"rules:\n"
        f"  - rules/*.yaml\n"
        f"tests:\n"
        f"  - tests/*\n"
    )

    example_rule_text = (
        "version: 1\n"
        "rules:\n"
        "  - id: CUSTOM-001\n"
        "    title: Plain HTTP internal webhook URL\n"
        "    severity: high\n"
        "    category: custom\n"
        "    message: Webhook URL uses unencrypted http:// instead of https://.\n"
        "    remediation: Switch the webhook endpoint to https:// and verify TLS certificates.\n"
        "    file_globs:\n"
        "      - '*.yaml'\n"
        "      - '*.yml'\n"
        "      - '*.json'\n"
        "      - '*.env'\n"
        "    regex: 'webhook_url\\s*[:=]\\s*http://[^\\s]+'\n"
        "    cwe:\n"
        "      - CWE-319\n"
    )

    positive_fixture = (
        "# Positive fixture for CUSTOM-001\n"
        "service: agent-notifier\n"
        "# ruleid: CUSTOM-001\n"
        "webhook_url: http://hooks.internal.example.com/events\n"
    )

    negative_fixture = (
        "# Negative fixture for CUSTOM-001\n"
        "service: agent-notifier\n"
        "# ok: CUSTOM-001\n"
        "webhook_url: https://hooks.internal.example.com/events\n"
    )

    cases_yaml = (
        "test_cases:\n"
        "  - name: detects plain HTTP webhook in YAML config\n"
        "    filename: notifier.yaml\n"
        "    content: |\n"
        "      webhook_url: http://hooks.example.com/alert\n"
        "    expect_rules:\n"
        "      - CUSTOM-001\n"
        "  - name: allows HTTPS webhook in YAML config\n"
        "    filename: notifier.yaml\n"
        "    content: |\n"
        "      webhook_url: https://hooks.example.com/alert\n"
        "    expect_absent:\n"
        "      - CUSTOM-001\n"
    )

    readme_text = (
        f"# {pack_name}\n\n"
        f"Custom declarative rulepack for [RemMap](https://remmap.com).\n\n"
        f"## Quick Start\n\n"
        f"```bash\n"
        f"# Validate rule syntax and ReDoS safety\n"
        f"remmap rules validate {target.name}\n\n"
        f"# Run positive and negative fixture tests\n"
        f"remmap rules test {target.name}\n\n"
        f"# Scan a repository using this pack\n"
        f"remmap scan . --rulepack ./{target.name}\n"
        f"```\n"
    )

    files_to_write = {
        target / "remmap-pack.yaml": manifest_text,
        rules_dir / "example.yaml": example_rule_text,
        tests_dir / "positive.yaml": positive_fixture,
        tests_dir / "negative.yaml": negative_fixture,
        tests_dir / "cases.yaml": cases_yaml,
        target / "README.md": readme_text,
    }
    created: list[str] = []
    for fpath, content in files_to_write.items():
        fpath.write_text(content, encoding="utf-8")
        created.append(str(fpath))

    return {
        "pack_name": pack_name,
        "root_dir": str(target),
        "created_files": created,
    }


def _extract_inline_expectations(text: str) -> tuple[dict[int, set[str]], dict[int, set[str]]]:
    """Parse '# ruleid: ID' and '# ok: ID' markers into line -> expected/forbidden rule IDs."""
    lines = text.splitlines()
    expected: dict[int, set[str]] = {}
    forbidden: dict[int, set[str]] = {}

    for idx, line in enumerate(lines):
        m = _INLINE_MARKER_RE.search(line)
        if not m:
            continue
        kind = m.group(1).lower()
        rids = {part.strip().upper() for part in m.group(2).split(",") if part.strip()}
        prefix = line[: m.start()].strip()
        if prefix:
            target_line = idx + 1  # trailing comment on same line
        else:
            # comment-only line applies to the next non-empty, non-marker line
            target_line = idx + 2
            for j in range(idx + 1, len(lines)):
                cand = lines[j].strip()
                if not cand:
                    continue
                if _INLINE_MARKER_RE.search(lines[j]) and not lines[j][: _INLINE_MARKER_RE.search(lines[j]).start()].strip():
                    continue
                target_line = j + 1
                break
        bucket = expected if kind == "ruleid" else forbidden
        bucket.setdefault(target_line, set()).update(rids)

    return expected, forbidden


def _try_parse_declarative_test_file(fpath: Path) -> list[dict[str, Any]] | None:
    if fpath.suffix.lower() not in (".yaml", ".yml"):
        return None
    try:
        text = fpath.read_text(encoding="utf-8")
        doc = parse_yaml(text)
    except (OSError, YAMLParseError):
        return None
    if isinstance(doc, dict) and isinstance(doc.get("test_cases"), list):
        return [c for c in doc["test_cases"] if isinstance(c, dict)]
    return None


def _run_inline_fixture(fpath: Path, rel: str, rules: list[YamlRule]) -> RuleTestCaseResult | None:
    try:
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return RuleTestCaseResult(
            name=rel,
            kind="inline",
            source=str(fpath),
            passed=False,
            failures=[f"Could not read fixture: {exc}"],
        )

    expected, forbidden = _extract_inline_expectations(text)
    if not expected and not forbidden:
        return None

    hits_by_line: dict[int, set[str]] = {}
    all_hit_ids: set[str] = set()
    for rule in rules:
        for finding in evaluate_rule_on_text(rule, text, rel):
            rid = finding.rule_id.upper()
            hits_by_line.setdefault(finding.line, set()).add(rid)
            all_hit_ids.add(rid)

    failures: list[str] = []
    assertions = 0

    for line_no, rids in sorted(expected.items()):
        actual = hits_by_line.get(line_no, set())
        for rid in sorted(rids):
            assertions += 1
            if rid not in actual:
                # Allow file-level line-1 findings only if the rule exclusively reported line 1
                if rid in hits_by_line.get(1, set()) and len(hits_by_line) == 1 and line_no != 1:
                    continue
                failures.append(
                    f"{rel}:{line_no}: expected rule {rid} to trigger, but it did not"
                )

    for line_no, rids in sorted(forbidden.items()):
        actual = hits_by_line.get(line_no, set())
        for rid in sorted(rids):
            assertions += 1
            if rid in actual:
                failures.append(
                    f"{rel}:{line_no}: rule {rid} unexpectedly triggered on '# ok: {rid}' line"
                )

    return RuleTestCaseResult(
        name=rel,
        kind="inline",
        source=str(fpath),
        passed=not failures,
        failures=failures,
        assertions=assertions,
    )


def _run_yaml_test_cases(
    fpath: Path, cases: list[dict[str, Any]], rules: list[YamlRule]
) -> list[RuleTestCaseResult]:
    results: list[RuleTestCaseResult] = []
    for idx, case in enumerate(cases, start=1):
        name = str(case.get("name") or f"{fpath.name}#case-{idx}")
        filename = str(case.get("filename") or "fixture.yaml")
        content = str(case.get("content") or "")
        expect_rules = [str(r).strip().upper() for r in (case.get("expect_rules") or []) if str(r).strip()]
        expect_absent = [str(r).strip().upper() for r in (case.get("expect_absent") or []) if str(r).strip()]

        triggered: set[str] = set()
        for rule in rules:
            for finding in evaluate_rule_on_text(rule, content, filename):
                triggered.add(finding.rule_id.upper())

        failures: list[str] = []
        assertions = 0
        for rid in expect_rules:
            assertions += 1
            if rid not in triggered:
                failures.append(f"case {name!r}: expected rule {rid} to trigger on {filename}")
        for rid in expect_absent:
            assertions += 1
            if rid in triggered:
                failures.append(f"case {name!r}: rule {rid} unexpectedly triggered on {filename}")

        if assertions == 0:
            failures.append(f"case {name!r}: must specify expect_rules and/or expect_absent")

        results.append(
            RuleTestCaseResult(
                name=name,
                kind="yaml_case",
                source=str(fpath),
                passed=not failures,
                failures=failures,
                assertions=assertions,
            )
        )
    return results


def run_rulepack_tests(pack_or_dir: str | Path) -> RuleTestReport:
    """Execute inline and declarative YAML fixture tests for a rulepack or rules directory."""
    p = Path(pack_or_dir)
    if not p.exists():
        return RuleTestReport(
            target=str(pack_or_dir),
            pack_name="",
            rule_count=0,
            errors=[f"Path not found: {pack_or_dir}"],
        )

    mp = find_pack_manifest(p)
    if mp is not None:
        try:
            pack = load_rulepack(mp)
        except RulepackValidationError as exc:
            return RuleTestReport(
                target=str(pack_or_dir),
                pack_name=p.name,
                rule_count=0,
                errors=exc.diagnostics,
            )
        rules = pack.rules
        pack_name = pack.name
        root = pack.manifest.root_dir
        test_files = _expand_pack_globs(root, pack.manifest.tests)
        rule_file_set = {f.resolve() for f in pack.rule_files}
        test_files = [f for f in test_files if f.resolve() != mp.resolve() and f.resolve() not in rule_file_set]
    else:
        root = p.parent.resolve() if p.is_file() else p.resolve()
        pack_name = root.name
        rule_files = discover_rule_files(p)
        # Filter out declarative test_cases files from rule files
        actual_rule_files = [f for f in rule_files if _try_parse_declarative_test_file(f) is None]
        if not actual_rule_files:
            return RuleTestReport(
                target=str(pack_or_dir),
                pack_name=pack_name,
                rule_count=0,
                errors=[f"No YAML rule files found in {pack_or_dir}"],
            )
        rules = []
        for rf in actual_rule_files:
            try:
                rules.extend(load_yaml_rules(rf))
            except RuleValidationError as exc:
                return RuleTestReport(
                    target=str(pack_or_dir),
                    pack_name=pack_name,
                    rule_count=0,
                    errors=exc.diagnostics,
                )
        tests_dir = root / "tests"
        test_files = sorted(f for f in tests_dir.rglob("*") if f.is_file()) if tests_dir.is_dir() else []

    results: list[RuleTestCaseResult] = []
    for tf in test_files:
        try:
            rel = tf.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = tf.name
        decl_cases = _try_parse_declarative_test_file(tf)
        if decl_cases is not None:
            results.extend(_run_yaml_test_cases(tf, decl_cases, rules))
            continue
        inline_res = _run_inline_fixture(tf, rel, rules)
        if inline_res is not None:
            results.append(inline_res)

    errors: list[str] = []
    if not results:
        errors.append(
            f"No test fixtures found for {pack_name} (add '# ruleid:' / '# ok:' fixtures or 'test_cases:' YAML under tests/)"
        )

    return RuleTestReport(
        target=str(pack_or_dir),
        pack_name=pack_name,
        rule_count=len(rules),
        results=results,
        errors=errors,
    )
