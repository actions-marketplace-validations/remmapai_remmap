"""Resolve JavaScript workspace membership against ancestor lockfiles."""

from __future__ import annotations

import fnmatch
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

_MAX_LOCK_BYTES = 32 * 1024 * 1024


def _read(path: Path) -> str | None:
    try:
        if not path.is_file() or path.is_symlink():
            return None
        st = path.stat()
        if st.st_size > _MAX_LOCK_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        if s[0] == '"':
            try:
                value = json.loads(s)
                return value if isinstance(value, str) else s[1:-1]
            except ValueError:
                return s[1:-1]
        return s[1:-1].replace("''", "'")
    return s


def _pnpm_patterns(text: str) -> list[str]:
    out: list[str] = []
    active = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and not line.startswith("-"):
            m = re.match(r"^['\"]?packages['\"]?\s*:\s*(.*)$", line)
            active = bool(m)
            if m and m.group(1).startswith("["):
                inline = m.group(1).strip()
                end = inline.rfind("]")
                if end > 0:
                    out.extend(_unquote(x) for x in inline[1:end].split(",") if x.strip())
                active = False
            continue
        if active:
            m = re.match(r"^\s*-\s+(.+?)\s*$", line)
            if m:
                value = m.group(1)
                if value[:1] not in ("'", '"'):
                    value = re.split(r"\s+#", value, maxsplit=1)[0]
                out.append(_unquote(value))
    return out


def _expand(pattern: str) -> list[str]:
    out = [pattern]
    for _ in range(5):
        changed = False
        nxt: list[str] = []
        for p in out:
            m = re.search(r"\{([^{}]+)\}", p)
            if m and len(nxt) < 64:
                changed = True
                for alt in m.group(1).split(",")[:16]:
                    nxt.append(p[:m.start()] + alt + p[m.end():])
            else:
                nxt.append(p)
        out = nxt[:64]
        if not changed:
            break
    return out


def _glob(pattern: str, rel: str) -> bool:
    pattern = pattern.replace("\\", "/").strip()
    while pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = pattern.strip("/")
    pp = pattern.split("/")
    rp = rel.split("/")

    # Match whole path segments; ** matches zero or more segments.
    states = {0}
    for part in pp:
        nxt: set[int] = set()
        if part == "**":
            if states:
                nxt = set(range(min(states), len(rp) + 1))
        else:
            for i in states:
                if i < len(rp) and fnmatch.fnmatchcase(rp[i], part):
                    nxt.add(i + 1)
        states = nxt
        if not states:
            return False
    return len(rp) in states


def _matches(patterns: list[str], rel: str) -> bool:
    included = False
    excluded = False
    for raw in patterns:
        negative = raw.startswith("!")
        pattern = raw[1:] if negative else raw
        if any(_glob(p, rel) for p in _expand(pattern)):
            if negative:
                excluded = True
            else:
                included = True
    return included and not excluded


@lru_cache(maxsize=128)
def _lock_entries(filename: str, mtime: int, size: int) -> tuple[frozenset[str], frozenset[str]]:
    """Return explicit workspace paths and locked dependency names/descriptors."""
    path = Path(filename)
    text = _read(path)
    if text is None:
        return frozenset(), frozenset()
    paths: set[str] = set()
    deps: set[str] = set()
    name = path.name
    if name in ("package-lock.json", "npm-shrinkwrap.json", "bun.lock"):
        try:
            data = json.loads(text)
        except ValueError:
            return frozenset(), frozenset()
        if not isinstance(data, dict):
            return frozenset(), frozenset()
        packages = data.get("packages")
        dependencies = data.get("dependencies")
        if isinstance(packages, dict):
            for k, v in packages.items():
                if "node_modules/" not in k and k:
                    paths.add(k)
                if k.startswith("node_modules/"):
                    deps.add(k[len("node_modules/"):])
        if isinstance(dependencies, dict):
            deps.update(str(k) for k in dependencies)
            workspaces = data.get("workspaces")
        workspaces = data.get("workspaces")
        if isinstance(workspaces, dict):
            paths.update(str(k) for k in workspaces if k)
    elif name == "pnpm-lock.yaml":
        active = False
        child_indent = -1
        for line in text.splitlines():
            if not line.strip():
                continue
            if not line[0].isspace():
                active = line.strip() in ("importers:", "importers: {}")
                child_indent = -1
                if line.startswith("packages:"):
                    pass
                continue
            if active:
                indent = len(line) - len(line.lstrip(" "))
                if child_indent < 0:
                    child_indent = indent
                if indent == child_indent:
                    stripped = line.strip()
                    m = re.match(r"""^('(?:[^']|'')*'|"(?:\\.|[^"\\])*"|.*?)\s*:\s*(?:\{\s*\})?\s*$""", stripped)
                    if m:
                        paths.add(_unquote(m.group(1)))
    elif name == "yarn.lock":
        for line in text.splitlines():
            if not line or line[0].isspace() or line.startswith("#"):
                continue
            head = line.strip()
            if not head.endswith(":"):
                continue
            for desc in head[:-1].split(","):
                desc = _unquote(desc.strip())
                at = desc.find("@", 1)
                if at > 0:
                    deps.add(desc[:at])
    return frozenset(paths), frozenset(deps)


def _entries(path: Path) -> tuple[frozenset[str], frozenset[str]]:
    try:
        st = path.stat()
        return _lock_entries(str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return frozenset(), frozenset()


def _json_object(path: Path) -> dict[str, Any]:
    text = _read(path)
    if not text:
        return {}
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def ancestor_workspace_lock(path: Path, data: dict[str, Any]) -> Path | None:
    """Find an ancestor lockfile that covers this package as a workspace member."""
    package_dir = path.parent
    current = package_dir
    # Nested independent repositories do not inherit an outer repository's lock.
    if (current / ".git").exists():
        return None
    for ancestor in package_dir.parents:
        try:
            rel = package_dir.relative_to(ancestor).as_posix()
        except ValueError:
            break
        candidates = [
            ancestor / n
            for n in ("pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "bun.lock", "bun.lockb")
            if (ancestor / n).is_file() and not (ancestor / n).is_symlink()
        ]
        if candidates:
            root_pkg = _json_object(ancestor / "package.json")
            raw_ws = root_pkg.get("workspaces", [])
            if isinstance(raw_ws, dict):
                raw_ws = raw_ws.get("packages", [])
            pkg_patterns = [x for x in raw_ws if isinstance(x, str)] if isinstance(raw_ws, list) else []
            for lock in candidates:
                patterns = pkg_patterns
                if lock.name == "pnpm-lock.yaml":
                    pnpm = _read(ancestor / "pnpm-workspace.yaml")
                    patterns = _pnpm_patterns(pnpm) if pnpm is not None else pkg_patterns
                excluded = any(
                    p.startswith("!") and any(_glob(e, rel) for e in _expand(p[1:]))
                    for p in patterns
                )
                if excluded:
                    continue
                paths, deps = _entries(lock) if lock.name != "bun.lockb" else (frozenset(), frozenset())
                if rel in paths:
                    return lock
                if not _matches(patterns, rel):
                    continue
                required: list[str] = []
                dependencies = data.get("dependencies")
                if isinstance(dependencies, dict):
                    required = [
                        k for k, v in dependencies.items()
                        if isinstance(v, str) and not v.startswith(("workspace:", "file:", "link:"))
                    ]
                if lock.name == "yarn.lock":
                    if required and not all(d in deps for d in required):
                        continue
                elif lock.name in ("package-lock.json", "npm-shrinkwrap.json"):
                    if required and paths and not all(d in deps for d in required):
                        continue
                elif lock.name == "pnpm-lock.yaml":
                    # New pnpm locks list every importer. Only fall back to workspace
                    # declarations for older lockfiles without an importers section.
                    if paths:
                        continue
                return lock
        if (ancestor / ".git").exists():
            break
        current = ancestor
    return None


@lru_cache(maxsize=32)
def _uv_lock_paths(filename: str, mtime: int, size: int) -> frozenset[str]:
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef,import-not-found]
    text = _read(Path(filename))
    if text is None:
        return frozenset()
    try:
        data = tomllib.loads(text)
    except ValueError:
        return frozenset()
    packages = data.get("package", [])
    if not isinstance(packages, list):
        return frozenset()
    paths: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        source = package.get("source")
        if isinstance(source, dict):
            for kind in ("editable", "virtual"):
                value = source.get(kind)
                if isinstance(value, str):
                    paths.add(value)
    return frozenset(paths)


def ancestor_uv_workspace_lock(path: Path) -> Path | None:
    """Find a root uv lockfile covering an explicitly declared workspace member."""
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        from remmap import _vendor_tomli as tomllib  # type: ignore[no-redef,import-not-found]
    package_dir = path.parent
    if (package_dir / ".git").exists():
        return None
    for ancestor in package_dir.parents:
        lock = ancestor / "uv.lock"
        manifest = _read(ancestor / "pyproject.toml")
        if manifest and lock.is_file() and not lock.is_symlink():
            try:
                data = tomllib.loads(manifest)
                tool = data.get("tool", {})
                uv = tool.get("uv", {}) if isinstance(tool, dict) else {}
                ws = uv.get("workspace", {}) if isinstance(uv, dict) else {}
                if isinstance(ws, dict):
                    members = ws.get("members", [])
                    excluded = ws.get("exclude", [])
                    members = [x for x in members if isinstance(x, str)] if isinstance(members, list) else []
                    excluded = [x for x in excluded if isinstance(x, str)] if isinstance(excluded, list) else []
                    rel = package_dir.relative_to(ancestor).as_posix()
                    if _matches(members, rel) and not _matches(excluded, rel):
                        st = lock.stat()
                        if rel in _uv_lock_paths(str(lock), st.st_mtime_ns, st.st_size):
                            return lock
            except (ValueError, OSError):
                pass
        if (ancestor / ".git").exists():
            break
    return None
