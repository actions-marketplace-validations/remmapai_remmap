"""CLI handlers for modular rulepacks, dynamic rule sync, and Python scanner plugins."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from remmap.plugins import discover_plugins
from remmap.rulepacks import init_rulepack, run_rulepack_tests
from remmap.rules_sync import (
    DEFAULT_RULES_MANIFEST_URL,
    RuleSyncError,
    list_all_rulepacks,
    pull_rulepack,
    sync_rulepacks,
)


def run_rules_init(args: Any) -> int:
    dest = getattr(args, "dest", None)
    name = getattr(args, "name", None)
    force = bool(getattr(args, "force", False))
    fmt = getattr(args, "format", "text")
    try:
        info = init_rulepack(dest, name=name, force=force)
    except (OSError, ValueError) as exc:
        if fmt == "json":
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            sys.stderr.write(f"Error: {exc}\n")
        return 2

    if fmt == "json":
        sys.stdout.write(json.dumps({"ok": True, **info}, indent=2) + "\n")
    else:
        sys.stdout.write(f"Initialized rulepack '{info['pack_name']}' in {info['root_dir']}\n")
        for f in info["created_files"]:
            sys.stdout.write(f"  + {f}\n")
        sys.stdout.write(f"Next: remmap rules test {dest}\n")
    return 0


def run_rules_test(args: Any) -> int:
    target = getattr(args, "pack_or_dir", ".")
    fmt = getattr(args, "format", "text")
    p = Path(target)
    if not p.exists():
        msg = f"Path not found: {target}"
        if fmt == "json":
            sys.stdout.write(json.dumps({"ok": False, "errors": [msg]}, indent=2) + "\n")
        else:
            sys.stderr.write(f"Error: {msg}\n")
        return 2

    report = run_rulepack_tests(p)
    if fmt == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        status = "PASS" if report.ok else "FAIL"
        sys.stdout.write(
            f"Rulepack tests {status}: {report.pack_name} "
            f"({report.passed_count} passed, {report.failed_count} failed, "
            f"{report.total_assertions} assertion(s), {report.rule_count} rule(s))\n"
        )
        for err in report.errors:
            sys.stdout.write(f"  ERROR: {err}\n")
        for res in report.results:
            tag = "PASS" if res.passed else "FAIL"
            sys.stdout.write(f"  [{tag}] {res.name} ({res.assertions} assertion(s))\n")
            for fail in res.failures:
                sys.stdout.write(f"         - {fail}\n")

    if report.errors and not report.results:
        return 2
    return 0 if report.ok else 1


def run_rules_sync(args: Any) -> int:
    source = getattr(args, "source", None) or DEFAULT_RULES_MANIFEST_URL
    cache_dir = getattr(args, "cache_dir", None)
    offline = bool(getattr(args, "offline", False) or getattr(args, "no_network", False))
    fmt = getattr(args, "format", "text")

    report = sync_rulepacks(source_url=source, cache_dir=cache_dir, offline=offline)
    if fmt == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        mode = "offline" if report.offline else ("fallback" if report.fallback_used else "synced")
        sys.stdout.write(
            f"Rules sync ({mode}): {len(report.synced)} synced, {len(report.cached)} cached in {report.cache_dir}\n"
        )
        for p in report.synced:
            sys.stdout.write(
                f"  + {p['name']}@{p['version']} ({p['rule_count']} rule(s), sha256={p['sha256'][:12]}...)\n"
            )
        for w in report.warnings:
            sys.stdout.write(f"  warning: {w}\n")
        for e in report.errors:
            sys.stderr.write(f"  error: {e}\n")
    return 0 if report.ok else 1


def run_rules_pull(args: Any) -> int:
    target = getattr(args, "pack_or_url", "")
    sha256 = getattr(args, "sha256", None)
    source = getattr(args, "source", None) or DEFAULT_RULES_MANIFEST_URL
    cache_dir = getattr(args, "cache_dir", None)
    offline = bool(getattr(args, "offline", False) or getattr(args, "no_network", False))
    fmt = getattr(args, "format", "text")

    try:
        res = pull_rulepack(
            target,
            sha256=sha256,
            source_url=source,
            cache_dir=cache_dir,
            offline=offline,
        )
    except RuleSyncError as exc:
        if fmt == "json":
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            sys.stderr.write(f"Rules pull error: {exc}\n")
        return 1

    if fmt == "json":
        sys.stdout.write(json.dumps({"ok": True, **res}, indent=2) + "\n")
    else:
        pk = res["pack"]
        sys.stdout.write(
            f"Pulled {pk['name']}@{pk['version']} ({pk['rule_count']} rule(s), "
            f"sha256={pk['sha256'][:12]}...) -> {pk['path']}\n"
        )
    return 0


def run_rules_list_packs(args: Any) -> int:
    cache_dir = getattr(args, "cache_dir", None)
    config_path = getattr(args, "config", None)
    include_plugins = bool(getattr(args, "plugins", False))
    fmt = getattr(args, "format", "text")

    data = list_all_rulepacks(
        cache_dir=cache_dir,
        config_path=config_path,
        include_plugins=include_plugins,
    )
    if fmt == "json":
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
        return 0

    sys.stdout.write(f"Rulepack cache: {data['cache_dir']}\n\n")
    sys.stdout.write(f"Cached / Synced Rulepacks ({len(data['cached'])}):\n")
    if data["cached"]:
        for pk in data["cached"]:
            sys.stdout.write(
                f"  - {pk['name']}@{pk['version']}  [{pk.get('rule_count', 0)} rules]  {pk.get('description', '')}\n"
            )
    else:
        sys.stdout.write("  (none; run 'remmap rules sync' or 'remmap rules pull <pack>')\n")

    sys.stdout.write(f"\nConfigured Local Rulepacks ({len(data['configured'])}):\n")
    if data["configured"]:
        for pk in data["configured"]:
            sys.stdout.write(
                f"  - {pk['name']}@{pk['version'] or '?'}  [{pk['rule_count']} rules]  ({pk['source_kind']}: {pk['status']})\n"
            )
    else:
        sys.stdout.write("  (none in .remmap.toml [rules].packs)\n")

    sys.stdout.write(f"\nBundled Security Packs ({len(data['bundled'])}):\n")
    for pk in data["bundled"]:
        sys.stdout.write(f"  - {pk['name']}  ({pk.get('tool', '')})  {pk.get('description', '')}\n")

    if include_plugins:
        plugins = data.get("plugins", [])
        sys.stdout.write(f"\nDiscovered Scanner Plugins ({len(plugins)}):\n")
        if plugins:
            for pl in plugins:
                sys.stdout.write(f"  - {pl['name']}  -> {pl['entry_point']}  ({pl['distribution'] or 'local'})\n")
        else:
            sys.stdout.write("  (none installed in entry point group 'remmap.scanners')\n")
    return 0


def run_plugins_list(args: Any) -> int:
    fmt = getattr(args, "format", "text")
    plugins = [p.to_dict() for p in discover_plugins()]
    if fmt == "json":
        sys.stdout.write(json.dumps({"group": "remmap.scanners", "plugins": plugins}, indent=2) + "\n")
        return 0
    sys.stdout.write(f"Installed RemMap Scanner Plugins (group: remmap.scanners): {len(plugins)}\n")
    if not plugins:
        sys.stdout.write("  (none installed; plugins require explicit opt-in via --enable-plugins or .remmap.toml)\n")
    for pl in plugins:
        sys.stdout.write(f"  - {pl['name']}  -> {pl['entry_point']}  ({pl['distribution'] or 'local'})\n")
    return 0
