"""Static checks for Docker and Podman launch arguments of MCP servers."""

from __future__ import annotations

import csv
import posixpath
import re
import shlex
from typing import Any

from remmap.models import Finding, Severity

RULE = "MCP035"

_ENGINES = {"docker", "docker.exe", "podman", "podman.exe"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"}

_GLOBAL_VALUES = {
    "--config", "--context", "-c", "--host", "-H", "--log-level", "-l",
    "--tlscacert", "--tlscert", "--tlskey", "--connection", "--url",
    "--identity", "--root", "--runroot", "--storage-driver", "--storage-opt",
    "--tmpdir", "--events-backend", "--hooks-dir", "--runtime", "--ssh",
    "--cdi-spec-dir", "--module",
}

_RUN_VALUES = set("""
--add-host -a --attach --annotation --arch --authfile --blkio-weight
--blkio-weight-device --cap-add --cap-drop --cgroup-conf --cgroup-parent
--cgroupns --cgroups --cidfile --conmon-pidfile --cpu-count --cpu-percent
--cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime -c --cpu-shares
--cpus --cpuset-cpus --cpuset-mems --decryption-key --detach-keys --device
--device-cgroup-rule --device-read-bps --device-read-iops --device-write-bps
--device-write-iops --dns --dns-option --dns-search --dns-opt --domainname
--entrypoint -e --env --env-file --env-merge --expose --gidmap --gpus
--group-add --health-cmd --health-interval --health-on-failure --health-retries
--health-start-interval --health-start-period --health-timeout --hooks-dir
-h --hostname --hostuser --hosts-file --image-volume --init-path --ip --ip6
--ipc --isolation --kernel-memory -l --label --label-file --link
--link-local-ip --log-driver --log-opt --mac-address -m --memory
--memory-reservation --memory-swap --memory-swappiness --mount --name
--net --network --network-alias --oom-score-adj --os --passwd-entry
--personality --pid --pids-limit --platform --pod --pod-id-file --publish -p
--pull --rdt-class --requires --restart --retry --retry-delay --runtime
--seccomp-policy --secret --security-opt --shm-size --signature-policy
--stop-signal --stop-timeout --storage-opt --subgidname --subuidname --sysctl
--systemd --time --timeout --tmpfs --tz --uidmap --ulimit --umask --unsetenv
-u --user --userns --uts --variant -v --volume --volume-driver --volumes-from
-w --workdir --cert-dir --creds
""".split())

_SHORT_VALUES = set("acehlmpuvw")
_BENIGN_ETC = {
    "/etc/localtime", "/etc/timezone", "/etc/ssl/certs", "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
}
_FALSE = {"false", "0", "f", "no", "off"}


def _split(text: str) -> list[str]:
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return text.split()


def _base(value: str) -> str:
    return value.replace(chr(92), "/").rsplit("/", 1)[-1].lower()


def _unwrap(parts: list[str], depth: int = 0) -> list[tuple[str, list[str]]]:
    """Return (engine, run options) for each container launch in a command."""
    if not parts or depth > 4:
        return []
    i = 0
    first = _base(parts[0])

    if first in _SHELLS:
        launches: list[tuple[str, list[str]]] = []
        for j in range(1, len(parts) - 1):
            flag = parts[j]
            if flag == "--command" or (flag.startswith("-") and not flag.startswith("--") and "c" in flag[1:]):
                segment: list[str] = []
                for token in _split(parts[j + 1]) + [";"]:
                    if token and set(token) <= set(";&|"):
                        launches.extend(_unwrap(segment, depth + 1))
                        segment = []
                    else:
                        segment.append(token)
                return launches
        return []

    if first in ("cmd", "cmd.exe", "exec"):
        if first == "exec":
            return _unwrap(parts[1:], depth + 1)
        for j in range(1, len(parts) - 1):
            if parts[j].lower() in ("/c", "/k"):
                rest = parts[j + 1:]
                if len(rest) == 1:
                    rest = _split(rest[0])
                return _unwrap(rest, depth + 1)
        return []

    if first in ("env", "sudo"):
        i = 1
        while i < len(parts):
            p = parts[i]
            if first == "sudo" and p in ("-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t"):
                i += 2
            elif first == "env" and p in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                i += 2
            elif p.startswith("-") or (first == "env" and "=" in p):
                i += 1
            else:
                break
        return _unwrap(parts[i:], depth + 1)

    if first not in _ENGINES:
        return []

    i = 1
    while i < len(parts) and parts[i].startswith("-"):
        p = parts[i]
        i += 2 if p in _GLOBAL_VALUES else 1
    if i < len(parts) and parts[i] == "container":
        i += 1
    if i >= len(parts) or parts[i] not in ("run", "create"):
        return []
    return [(first.removesuffix(".exe"), parts[i + 1:])]

def _parse_run(args: list[str]) -> list[tuple[str, str]]:
    """Parse options up to the image; later arguments belong to the server process."""
    options: list[tuple[str, str]] = []
    aliases = {"-v": "--volume", "-u": "--user", "--net": "--network"}
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--" or not arg.startswith("-") or arg == "-":
            break
        if arg.startswith("--"):
            flag, sep, value = arg.partition("=")
            if flag in _RUN_VALUES and not sep:
                if i >= len(args):
                    break
                value = args[i]
                i += 1
            elif flag == "--privileged" and not sep:
                value = "true"
            options.append((aliases.get(flag, flag), value))
            continue

        # Short boolean options can be combined, e.g. -it or -itu root.
        for j in range(1, len(arg)):
            ch = arg[j]
            if ch not in _SHORT_VALUES:
                continue
            flag = "-" + ch
            value = arg[j + 1:]
            if value.startswith("="):
                value = value[1:]
            elif not value:
                if i >= len(args):
                    return options
                value = args[i]
                i += 1
            options.append((aliases.get(flag, flag), value))
            break
    return options


def _launches(cfg: dict[str, Any]) -> list[tuple[str, list[tuple[str, str]]]]:
    parts: list[str] = []
    command = cfg.get("command")
    if isinstance(command, list):
        parts.extend(str(a) for a in command if isinstance(a, (str, int)) and not isinstance(a, bool))
    elif isinstance(command, str) and command.strip():
        if _base(command.strip()) in _ENGINES | _SHELLS:
            parts.append(command.strip())
        else:
            parts.extend(_split(command))
    args = cfg.get("args")
    if isinstance(args, list):
        parts.extend(str(a) for a in args if isinstance(a, (str, int)) and not isinstance(a, bool))
    return [(engine, _parse_run(options)) for engine, options in _unwrap(parts)]


def _normalize(path: str) -> str:
    p = path.strip().replace(chr(92), "/")
    homes = [
        "~", "$HOME", "$" + "{HOME}", "%" + "USERPROFILE" + "%",
        "$USERPROFILE", "$" + "{USERPROFILE}", "{env:HOME}",
        "$" + "{env:HOME}",
    ]
    for h in homes:
        if p == h or p.startswith(h + "/"):
            p = "~" + p[len(h):]
            break
    if p.startswith("/"):
        p = "/" + p.lstrip("/")
    p = posixpath.normpath(p) if p else p
    return p


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _mount_risk(source: str) -> tuple[Severity, str] | None:
    if not source:
        return None
    raw = source.strip()
    p = _normalize(raw)
    low = p.lower()
    name = low.rsplit("/", 1)[-1]
    if (
        name in ("docker.sock", "containerd.sock", "podman.sock", "crio.sock", "cri-o.sock")
        or low.endswith("/pipe/docker_engine")
        or any(_within(low, d) for d in ("/run/containerd", "/var/run/containerd", "/run/docker", "/var/run/docker"))
    ):
        return Severity.HIGH, "mounts a host container runtime socket (" + raw + ")"
    if p == "/" or re.fullmatch(r"[A-Za-z]:/?", p):
        return Severity.HIGH, "mounts the host root filesystem (" + raw + ")"

    if p in _BENIGN_ETC or any(p.startswith(d + "/") for d in ("/etc/ssl/certs", "/etc/pki/tls/certs")):
        return None

    sensitive = False
    for base in ("/etc", "/private/etc", "/run", "/var/run", "/private/var/run",
                 "/proc", "/sys", "/root"):
        if _within(p, base):
            sensitive = True
            break

    if p in ("~", "/home", "/Users", "/dev", "/var", "/usr", "/boot", "/lib", "/lib64"):
        sensitive = True
    if re.fullmatch(r"/(?:home|Users)/[^/]+", p) or re.fullmatch(r"[A-Za-z]:/Users(?:/[^/]+)?", p):
        sensitive = True
    if any(_within(p, "~/" + d) for d in (".ssh", ".aws", ".gnupg", ".kube")):
        sensitive = True
    if re.match(r"^/(?:home|Users)/[^/]+/(?:\.ssh|\.aws|\.gnupg|\.kube)(?:/|$)", p):
        sensitive = True
    if re.match(r"^[A-Za-z]:/Users/[^/]+/(?:\.ssh|\.aws|\.gnupg|\.kube)(?:/|$)", p):
        sensitive = True
    if sensitive:
        return Severity.MEDIUM, "mounts sensitive host path (" + raw + ")"
    return None


def _volume_source(value: str) -> str:
    # An anonymous volume (for example -v /data) does not mount a host path.
    win = re.match(r"^([A-Za-z]:[\\/].*?):(.+)$", value)
    if win:
        return win.group(1)
    if value.lower().startswith("npipe:"):
        return value
    if ":" not in value:
        return ""
    return value.split(":", 1)[0]


def _long_mount_source(value: str) -> str:
    try:
        fields = next(csv.reader([value], skipinitialspace=True))
    except (csv.Error, StopIteration):
        fields = value.split(",")
    spec: dict[str, str] = {}
    for field in fields:
        key, _, val = field.partition("=")
        spec[key.strip().lower()] = val.strip()
    kind = spec.get("type", "volume").lower()
    if kind in ("tmpfs", "image", "volume"):
        return ""
    source = spec.get("source") or spec.get("src") or ""
    if kind == "bind" or kind == "npipe":
        return source
    # Some configurations omit the type; absolute host sources still expose the host.
    if "type" not in spec and (source.startswith("/") or source.startswith("~") or source.startswith("$")):
        return source
    return ""


def container_risks(cfg: dict[str, Any]) -> list[tuple[Severity, str, str]]:
    """Return (severity, description, source argument) for unsafe container options."""
    risks: list[tuple[Severity, str, str]] = []

    def add(severity: Severity, desc: str, source: str) -> None:
        item = (severity, desc, source)
        if item not in risks:
            risks.append(item)

    for _engine, options in _launches(cfg):
        scalar: dict[str, str] = {}
        for flag, value in options:
            if flag in ("--privileged", "--network", "--pid", "--ipc", "--user"):
                scalar[flag] = value
            elif flag in ("--volume", "--mount"):
                source = _volume_source(value) if flag == "--volume" else _long_mount_source(value)
                risk = _mount_risk(source)
                if risk:
                    add(risk[0], risk[1], value)
            elif flag == "--cap-add":
                for cap in value.split(","):
                    c = cap.strip().upper()
                    if c.startswith("CAP_"):
                        c = c[4:]
                    if c in ("SYS_ADMIN", "ALL", "NET_ADMIN"):
                        add(Severity.MEDIUM, "adds capability " + c, value)
            elif flag == "--security-opt":
                v = value.strip().lower()
                m = re.fullmatch(r"(seccomp|apparmor)\s*[=:]\s*(?:unconfined|disabled|disable)", v)
                if m:
                    add(Severity.MEDIUM, "disables " + m.group(1), value)

        if "--privileged" in scalar and scalar["--privileged"].strip().lower() not in _FALSE:
            add(Severity.HIGH, "runs in privileged mode", "--privileged")
        for flag in ("--network", "--pid", "--ipc"):
            if scalar.get(flag, "").strip().lower() == "host":
                add(Severity.MEDIUM, "shares the host namespace via " + flag + " host", flag)
        if "--user" in scalar:
            user = scalar["--user"].split(":", 1)[0].strip().lower()
            if user == "root" or re.fullmatch(r"\+?0+", user):
                add(Severity.MEDIUM, "runs as root", scalar["--user"])
    return risks


def breaks_container_isolation(cfg: dict[str, Any]) -> bool:
    if not isinstance(cfg, dict):
        return False
    nested = cfg.get("container")
    return bool(container_risks(cfg)) or (
        isinstance(nested, dict) and "command" in nested and bool(container_risks(nested))
    )


def uses_host_network(cfg: dict[str, Any]) -> bool:
    return any(source == "--network" and desc.startswith("shares the host namespace")
               for _, desc, source in container_risks(cfg))


def audit_mcp_containers(data: Any, rel: str, raw: str = "") -> list[Finding]:
    from remmap.rules import make_finding
    from remmap.scanners.mcp_args import _line_for, opencode_servers

    if not isinstance(data, dict):
        return []
    servers: list[tuple[str, dict[str, Any]]] = []
    seen: set[int] = set()
    candidates: list[tuple[str, Any]] = []
    for key in ("mcpServers", "mcp_servers", "servers"):
        group = data.get(key)
        if isinstance(group, dict):
            candidates.extend((str(k), v) for k, v in group.items())
    candidates.extend(opencode_servers(data))

    for name, cfg in candidates:
        if isinstance(cfg, dict) and id(cfg) not in seen:
            seen.add(id(cfg))
            servers.append((name, cfg))

    findings: list[Finding] = []
    for name, cfg in servers:
        launches = _launches(cfg)
        if not launches:
            continue
        engine = launches[0][0]
        risks = container_risks(cfg)
        for severity in (Severity.HIGH, Severity.MEDIUM):
            group = [r for r in risks if r[0] == severity]
            if not group:
                continue
            descriptions = "; ".join(dict.fromkeys(r[1] for r in group))
            message = (
                "MCP server '" + name + "' launched with " + engine + " " + descriptions
                + ". This container must not be treated as an isolated MCP environment."
            )
            findings.append(
                make_finding(
                    RULE,
                    rel,
                    message,
                    line=_line_for(raw, group[0][2], name),
                    evidence=descriptions,
                    severity=severity,
                )
            )
    return findings
