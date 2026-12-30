"""Python scanner plugin SDK for RemMap (entry point group: 'remmap.scanners').

Plugins are strictly explicit opt-in (--enable-plugins or .remmap.toml [rules].plugins)
so third-party packages never execute silently. All plugin calls run inside isolated error
boundaries so a faulty plugin cannot crash the core scan pipeline.
"""

from __future__ import annotations

import importlib.metadata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence, runtime_checkable

from remmap.models import Finding, ScanResult

PLUGIN_ENTRY_POINT_GROUP = "remmap.scanners"


@runtime_checkable
class ScannerPlugin(Protocol):
    """Protocol implemented by third-party RemMap scanner plugins."""

    name: str
    version: str
    description: str

    def scan(
        self,
        target: Path,
        *,
        text: str | None = None,
        filename: str | None = None,
    ) -> list[Finding]:
        ...


class BaseScannerPlugin:
    """Convenience base class for Python scanner plugins."""

    name: str = "unnamed-plugin"
    version: str = "0.1.0"
    description: str = ""

    def scan(
        self,
        target: Path,
        *,
        text: str | None = None,
        filename: str | None = None,
    ) -> list[Finding]:
        raise NotImplementedError("Subclasses must implement scan(target, *, text=None, filename=None)")


@dataclass(frozen=True)
class PluginDescriptor:
    """Metadata for a discovered remmap.scanners entry point."""

    name: str
    value: str
    group: str = PLUGIN_ENTRY_POINT_GROUP
    distribution: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entry_point": self.value,
            "group": self.group,
            "distribution": self.distribution,
        }


def _default_entry_points() -> Sequence[Any]:
    eps = importlib.metadata.entry_points()
    if hasattr(eps, "select"):
        return list(eps.select(group=PLUGIN_ENTRY_POINT_GROUP))
    return list(eps.get(PLUGIN_ENTRY_POINT_GROUP, []))


def discover_plugins(
    *,
    entry_points_fn: Callable[[], Sequence[Any]] | None = None,
) -> list[PluginDescriptor]:
    """Discover installed remmap.scanners entry points without executing plugin code."""
    getter = entry_points_fn or _default_entry_points
    out: list[PluginDescriptor] = []
    for ep in getter():
        dist = getattr(ep, "dist", None)
        dist_name = f"{dist.name}=={dist.version}" if dist is not None else ""
        out.append(
            PluginDescriptor(
                name=str(getattr(ep, "name", "")),
                value=str(getattr(ep, "value", "")),
                group=str(getattr(ep, "group", PLUGIN_ENTRY_POINT_GROUP)),
                distribution=dist_name,
            )
        )
    out.sort(key=lambda d: d.name)
    return out


def _instantiate_plugin(loaded: Any, ep_name: str) -> ScannerPlugin:
    obj = loaded() if isinstance(loaded, type) else loaded
    if callable(obj) and not hasattr(obj, "scan"):
        obj = obj()
    if not hasattr(obj, "scan") or not callable(getattr(obj, "scan")):
        raise TypeError(f"Plugin {ep_name!r} does not implement a callable scan() method")
    if not getattr(obj, "name", None):
        setattr(obj, "name", ep_name)
    return obj  # type: ignore[return-value]


def run_plugins(
    target: str | Path,
    result: ScanResult,
    *,
    enabled_plugins: Sequence[str] | bool | None,
    stdin_text: str | None = None,
    stdin_filename: str | None = None,
    entry_points_fn: Callable[[], Sequence[Any]] | None = None,
) -> list[dict[str, Any]]:
    """Run explicitly opted-in scanner plugins with full error isolation.

    Returns a list of execution reports (name, status, findings_added, error).
    If enabled_plugins is None, False, or empty, no plugins are loaded or executed.
    """
    if not enabled_plugins:
        return []

    allow_all = enabled_plugins is True or (
        isinstance(enabled_plugins, (list, tuple, set)) and "*" in enabled_plugins
    )
    allowed_names = (
        set()
        if allow_all
        else {str(n).strip() for n in enabled_plugins if str(n).strip()}  # type: ignore[union-attr]
    )
    if not allow_all and not allowed_names:
        return []

    getter = entry_points_fn or _default_entry_points
    eps = list(getter())
    ep_map = {str(getattr(ep, "name", "")): ep for ep in eps}

    reports: list[dict[str, Any]] = []
    selected_names = sorted(ep_map.keys()) if allow_all else sorted(allowed_names)
    target_path = Path(target)

    for pname in selected_names:
        ep = ep_map.get(pname)
        if ep is None:
            reports.append(
                {
                    "name": pname,
                    "status": "not_found",
                    "findings_added": 0,
                    "error": f"Plugin {pname!r} is not installed in entry point group {PLUGIN_ENTRY_POINT_GROUP!r}.",
                }
            )
            continue

        try:
            loaded = ep.load()
            plugin = _instantiate_plugin(loaded, pname)
            raw_findings = plugin.scan(
                target_path,
                text=stdin_text,
                filename=stdin_filename,
            )
            if not isinstance(raw_findings, list):
                raise TypeError(f"Plugin {pname!r}.scan() must return list[Finding]")
            added = 0
            for item in raw_findings:
                if not isinstance(item, Finding):
                    raise TypeError(
                        f"Plugin {pname!r}.scan() returned non-Finding item: {type(item).__name__}"
                    )
                result.findings.append(item)
                added += 1
            scanner_tag = f"plugin:{getattr(plugin, 'name', pname)}"
            if scanner_tag not in result.scanners_run:
                result.scanners_run.append(scanner_tag)
            reports.append(
                {
                    "name": pname,
                    "status": "ok",
                    "findings_added": added,
                    "error": "",
                }
            )
        except Exception as exc:  # noqa: BLE001 — strict plugin error isolation
            reports.append(
                {
                    "name": pname,
                    "status": "error",
                    "findings_added": 0,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    return reports
