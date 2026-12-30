"""Offline Network, Firewall & BGP Configuration Security Scanner."""

from __future__ import annotations

import re
from pathlib import Path

from remmap.models import ScanResult
from remmap.rules import make_finding
from remmap.scanners.common import (
    deduplicate_findings,
    iter_files,
    line_number_for_offset,
    line_snippet,
    rel_target,
    safe_read_text,
)

_NET_EXTENSIONS = {".cfg", ".conf", ".ios", ".junos", ".eos", ".nft", ".rules", ".pf", ".bgp"}
_NET_HINTS = (
    "router bgp ",
    "snmp-server community",
    "line vty ",
    "ip access-list ",
    "set system services ",
    "set protocols bgp ",
    "iptables ",
    ":INPUT ",
    "table inet ",
    "pass in quick ",
    "ip http server",
    "enable password ",
)

_TELNET_HTTP_RE = re.compile(
    r"(?im)^\s*(?:transport\s+input\s+(?:.*\btelnet\b|all)|ip\s+http\s+server\b|set\s+system\s+services\s+telnet\b|service\s+telnet\b)"
)
_WEAK_SNMP_RE = re.compile(
    r"(?im)^\s*(?:snmp-server\s+community\s+(?:public|private|\S+\s+RW)\b|set\s+snmp\s+community\s+(?:public|private)\b)"
)
_WEAK_PASS_RE = re.compile(
    r"(?im)^\s*(?:enable\s+password\s+(?:0\s+|7\s+)?\S+|username\s+\S+.*\bpassword\s+(?:0|7)\s+\S+|password\s+7\s+[0-9a-fA-F]{4,})"
)
_PERMISSIVE_FW_RE = re.compile(
    r"(?im)(?:permit\s+(?:ip|tcp|udp)\s+any\s+any\b|-A\s+INPUT\s+-j\s+ACCEPT\b|-s\s+0\.0\.0\.0/0\s+.*--dport\s+(?:22|3389|5432|3306|27017|6379)\b.*-j\s+ACCEPT|pass\s+in\s+(?:quick\s+)?(?:proto\s+\w+\s+)?from\s+any\s+to\s+any\b)"
)
_DEFAULT_ACCEPT_RE = re.compile(
    r"(?im)^\s*(?::(?:INPUT|FORWARD)\s+ACCEPT\b|type\s+filter\s+hook\s+input\b[^;]*\bpolicy\s+accept\b|default-action\s+accept\b)"
)
_BGP_BLOCK_RE = re.compile(r"(?im)^\s*(?:router\s+bgp\s+\d+|set\s+protocols\s+bgp\b)")
_BGP_NEIGHBOR_RE = re.compile(r"(?im)^\s*(?:neighbor\s+([0-9a-fA-F:.]+)\s+remote-as\s+\d+|set\s+protocols\s+bgp\s+.*neighbor\s+([0-9a-fA-F:.]+))")


def is_network_file(path: Path, text: str | None = None) -> bool:
    """Return True if path looks like a router, switch, BGP, or firewall configuration."""
    lname = path.name.lower()
    if lname in ("iptables.rules", "rules.v4", "rules.v6", "nftables.conf", "pf.conf", "bgpd.conf", "frr.conf", "bird.conf", "bird6.conf"):
        return True
    if text is None:
        return False
    low = text[:8192].lower()
    if path.suffix.lower() in _NET_EXTENSIONS or "network" in str(path).lower() or "firewall" in str(path).lower() or "bgp" in str(path).lower():
        return any(h.lower() in low for h in _NET_HINTS)
    # Strong structural markers even in .txt / extensionless router dumps
    strong = ("router bgp ", "protocol bgp ", "protocol ospf ", "line vty ", "snmp-server community ", "set protocols bgp ", ":input accept", "table inet ")
    return any(s in low for s in strong)


def scan_network(target: str | Path) -> ScanResult:
    """Audit router, switch, firewall, and BGP configurations offline."""
    root = Path(target)
    result = ScanResult(subcommand="network", target=str(target), scanners_run=["network"])
    if not root.exists():
        result.errors.append(f"Target does not exist: {target}")
        return result

    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None or not is_network_file(path, text):
            continue
        result.files_scanned += 1
        rel = rel_target(path, root)

        for rule_id, regex in (
            ("NET001", _TELNET_HTTP_RE),
            ("NET002", _WEAK_SNMP_RE),
            ("NET003", _WEAK_PASS_RE),
            ("NET004", _PERMISSIVE_FW_RE),
            ("NET005", _DEFAULT_ACCEPT_RE),
        ):
            for m in regex.finditer(text):
                line_no = line_number_for_offset(text, m.start())
                result.findings.append(
                    make_finding(
                        rule_id,
                        target=rel,
                        line=line_no,
                        evidence=line_snippet(text, line_no),
                    )
                )

        # BGP session authentication & prefix-limit / RPKI checks
        if _BGP_BLOCK_RE.search(text):
            neighbors = []
            for nm in _BGP_NEIGHBOR_RE.finditer(text):
                ip = nm.group(1) or nm.group(2)
                if ip and ip not in neighbors:
                    neighbors.append((ip, line_number_for_offset(text, nm.start())))
            if neighbors:
                has_auth = bool(re.search(r"(?im)(?:neighbor\s+\S+\s+password\b|authentication-key\b|tcp-ao\b)", text))
                if not has_auth:
                    result.findings.append(
                        make_finding(
                            "NET006",
                            target=rel,
                            line=neighbors[0][1],
                            evidence=f"BGP neighbor(s) without MD5/TCP-AO authentication: {', '.join(ip for ip, _ in neighbors[:4])}",
                        )
                    )
                has_max_prefix = bool(re.search(r"(?im)(?:maximum-prefix\b|prefix-limit\b)", text))
                has_rpki = bool(re.search(r"(?im)(?:bgp\s+rpki\b|rpki\s+server\b|validation\s+group\b)", text))
                if not has_max_prefix or not has_rpki:
                    missing = []
                    if not has_max_prefix:
                        missing.append("maximum-prefix")
                    if not has_rpki:
                        missing.append("RPKI validation")
                    result.findings.append(
                        make_finding(
                            "NET007",
                            target=rel,
                            line=neighbors[0][1],
                            evidence=f"BGP config missing {' and '.join(missing)}",
                        )
                    )

        # Network device logging / AAA check (for router/switch configs)
        if re.search(r"(?im)^\s*(?:hostname\s+\S+|line\s+vty\b|set\s+system\s+host-name\b)", text):
            has_logging = bool(re.search(r"(?im)(?:logging\s+(?:host|server)\b|set\s+system\s+syslog\s+host\b)", text))
            if not has_logging:
                result.findings.append(
                    make_finding(
                        "NET008",
                        target=rel,
                        line=1,
                        evidence="Network device configuration has no remote syslog host configured.",
                    )
                )

    # Deep vendor-aware router/switch/ACL/OSPF/BGP/PQC parity via _netconfig_audit (NET001-NET030)
    from remmap.rules import RULES as _ALL_RULES
    from remmap.rules_wave2 import NETCONFIG_STANDALONE_TO_FLAGSHIP
    from remmap.scanners._netconfig_audit.engine import audit_paths as _nc_audit_paths
    from remmap.scanners._netconfig_audit.parser import detect_vendor as _nc_detect_vendor

    nc_paths: list[str] = []
    for path in iter_files(root):
        text = safe_read_text(path)
        if text is None:
            continue
        if _nc_detect_vendor(text) != "unknown":
            nc_paths.append(str(path))

    if nc_paths:
        nc_report = _nc_audit_paths(nc_paths)
        seen_files = result.files_scanned
        result.files_scanned = max(seen_files, len(nc_paths))
        for item in nc_report.get("findings", []):
            raw_id = str(item.get("rule_id", "") if isinstance(item, dict) else getattr(item, "rule_id", ""))
            msg = str(item.get("message", "") if isinstance(item, dict) else getattr(item, "message", ""))
            if raw_id == "NET000":
                result.errors.append(msg)
                continue
            rid = NETCONFIG_STANDALONE_TO_FLAGSHIP.get(raw_id, raw_id)
            if rid not in _ALL_RULES:
                continue
            fpath = str(item.get("file", "") if isinstance(item, dict) else getattr(item, "file", ""))
            line = int((item.get("line") if isinstance(item, dict) else getattr(item, "line", 1)) or 1)
            ev = str((item.get("evidence") or item.get("snippet") or "") if isinstance(item, dict) else (getattr(item, "evidence", "") or ""))[:200]
            t = rel_target(Path(fpath), root) if fpath and Path(fpath).exists() else fpath
            result.findings.append(
                make_finding(rule_id=rid, message=msg, target=t, line=line, evidence=ev)
            )

    result.findings = deduplicate_findings(result.findings)
    return result
