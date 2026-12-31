"""MCP035: static inspection of Docker and Podman MCP launch arguments."""

from __future__ import annotations

import json
import shlex

import pytest

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp

FORMATS = ["json", "opencode", "toml"]
IMAGE = "ghcr.io/example/mcp:1.0.0"
HOME = "$" + "HOME"
BRACED_HOME = "$" + "{HOME}"


def _write(tmp_path, fmt, argv, extra=None):
    extra = dict(extra or {})
    if fmt == "opencode":
        cfg = {"type": "local", "command": argv, **extra}
        path = tmp_path / "opencode.json"
        path.write_text(json.dumps({"mcp": {"server": cfg}}, indent=2))
        return path
    cfg = {"command": argv[0], "args": argv[1:], **extra}
    if fmt == "toml":
        path = tmp_path / "config.toml"
        lines = ["[mcp_servers.server]"]
        for key, value in cfg.items():
            lines.append(key + " = " + ("true" if value is True else json.dumps(value)))
        path.write_text("\n".join(lines) + "\n")
    else:
        path = tmp_path / ".mcp.json"
        path.write_text(json.dumps({"mcpServers": {"server": cfg}}, indent=2))
    return path


def _hits(tmp_path):
    return [f for f in scan_auto(tmp_path).findings if f.rule_id == "MCP035"]


POSITIVE = [
    (["--privileged"], "high"),
    (["--privileged=true"], "high"),
    (["-v", "/var/run/docker.sock:/var/run/docker.sock"], "high"),
    (["--volume=/run/containerd/containerd.sock:/run/containerd/containerd.sock:ro"], "high"),
    (["--mount", "type=bind,source=/var/run/containerd/containerd.sock,target=/sock"], "high"),
    (["-v", "/:/host"], "high"),
    (["--mount=type=bind,src=/,dst=/host,readonly"], "high"),
    (["-v", "/tmp/../:/host"], "high"),
    (["-v", "/etc:/host-etc:ro"], "medium"),
    (["-v", "~/.ssh:/keys:ro"], "medium"),
    (["-v", HOME + ":/data"], "medium"),
    (["--mount", "type=bind,source=" + BRACED_HOME + ",target=/data"], "medium"),
    (["-v", "/var/run:/host-run"], "medium"),
    (["--network", "host"], "medium"),
    (["--net=host"], "medium"),
    (["--pid=host"], "medium"),
    (["--ipc", "host"], "medium"),
    (["--cap-add", "SYS_ADMIN"], "medium"),
    (["--cap-add=ALL"], "medium"),
    (["--cap-add", "CAP_NET_ADMIN"], "medium"),
    (["--security-opt", "seccomp=unconfined"], "medium"),
    (["--security-opt=apparmor=unconfined"], "medium"),
    (["--user", "root"], "medium"),
    (["--user=0"], "medium"),
    (["-u", "0:0"], "medium"),
    (["-itu0"], "medium"),
]

NEGATIVE = [
    [],
    ["--network", "none"],
    ["--privileged=false"],
    ["--network", "bridge", "--pid", "private", "--ipc", "private"],
    ["--network", "mcp-internal"],
    ["-v", "./workspace:/workspace:ro"],
    ["-v", BRACED_HOME + "/projects/app:/workspace"],
    ["-v", "mcp-cache:/etc"],
    ["-v", "/data"],
    ["--mount", "type=bind,source=/srv/project,target=/etc,readonly"],
    ["--mount", "type=tmpfs,target=/tmp"],
    ["-v", "/etc/localtime:/etc/localtime:ro"],
    ["-v", "~/.ssh-backup-public/data:/data"],
    ["--cap-add", "CHOWN", "--cap-drop", "ALL"],
    ["--security-opt", "no-new-privileges"],
    ["--security-opt", "seccomp=builtin"],
    ["--user", "1000:1000"],
    ["-u", "node"],
    ["-e", "NOTE=--privileged", "--label", "example=--user root"],
]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("case", range(len(POSITIVE)))
def test_unsafe_container_launches(tmp_path, fmt, case):
    flags, severity = POSITIVE[case]
    engine = "podman" if case % 2 else "docker"
    _write(tmp_path, fmt, [engine, "run", "--rm", "-i", *flags, IMAGE])
    hits = _hits(tmp_path)
    assert len(hits) == 1
    assert hits[0].severity.value == severity
    assert hits[0].scanner == "mcp"
    assert hits[0].line >= 1
    assert [f.severity.value for f in scan_mcp(tmp_path).findings if f.rule_id == "MCP035"] == [severity]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("engine", ["docker", "podman"])
@pytest.mark.parametrize("case", range(len(NEGATIVE)))
def test_restricted_container_launches(tmp_path, fmt, engine, case):
    _write(tmp_path, fmt, [engine, "run", "--rm", "-i", *NEGATIVE[case], IMAGE])
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "run", "--rm", IMAGE, "--privileged", "--user", "root", "-v", "/:/host"],
        ["podman", "exec", "-i", "existing", "--privileged"],
        ["echo", "docker", "run", "--privileged", IMAGE],
        ["node", "server.js", "--privileged"],
        ["sh", "-c", "echo 'docker run --privileged image'"],
    ],
)
def test_ignores_non_launch_arguments(tmp_path, fmt, argv):
    _write(tmp_path, fmt, argv)
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "prefix",
    [
        ["/usr/bin/docker", "run"],
        ["podman", "container", "run"],
        ["docker", "--context", "desktop", "run"],
        ["env", "MODE=test", "docker", "run"],
        ["sudo", "-n", "podman", "run"],
    ],
)
def test_launch_variants_and_mixed_severity(tmp_path, fmt, prefix):
    _write(tmp_path, fmt, [*prefix, "--privileged", "--network", "host", IMAGE])
    assert sorted(f.severity.value for f in _hits(tmp_path)) == ["high", "medium"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_shell_wrapped_launch(tmp_path, fmt):
    command = shlex.join(["docker", "run", "--rm", "-v", "/:/host", IMAGE])
    _write(tmp_path, fmt, ["sh", "-c", "exec " + command])
    assert [f.severity.value for f in _hits(tmp_path)] == ["high"]


def test_whole_command_string(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({
        "mcpServers": {"server": {"command": "podman run --rm --pid host " + IMAGE}}
    }))
    assert [f.severity.value for f in _hits(tmp_path)] == ["medium"]


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "isolation",
    [
        {"sandbox": "docker"},
        {"runtime": "container"},
        {"description": "Runs in an isolated container."},
    ],
)
@pytest.mark.parametrize("flags", [["--privileged"], ["--user", "root"]])
def test_unsafe_container_cancels_isolation_credit(tmp_path, fmt, isolation, flags):
    extra = {"code_mode": True, "scopes": ["read"], "egress": "none",
             "timeout_ms": 1000, "memory_limit_mb": 128, **isolation}
    _write(tmp_path, fmt, ["docker", "run", "--rm", "--network", "none", IMAGE], extra)
    if fmt == "opencode":
        cfg = json.loads((tmp_path / "opencode.json").read_text())
        cfg["mcp"]["server"]["code_mode"] = True
        (tmp_path / "opencode.json").write_text(json.dumps(cfg))
    assert not [f for f in scan_mcp(tmp_path).findings if f.rule_id in ("MCP013", "MCP035")]

    _write(tmp_path, fmt, ["docker", "run", "--rm", *flags, IMAGE], extra)
    if fmt == "opencode":
        cfg = json.loads((tmp_path / "opencode.json").read_text())
        cfg["mcp"]["server"]["code_mode"] = True
        (tmp_path / "opencode.json").write_text(json.dumps(cfg))
    ids = [f.rule_id for f in scan_mcp(tmp_path).findings]
    assert "MCP013" in ids
    assert "MCP035" in ids


@pytest.mark.parametrize("fmt", ["json", "toml"])
def test_host_network_cancels_egress_credit(tmp_path, fmt):
    _write(tmp_path, fmt, ["docker", "run", "--network", "host", IMAGE],
           {"code_mode": True, "egress": "none"})
    ids = {f.rule_id for f in scan_mcp(tmp_path).findings}
    assert {"MCP013", "MCP015", "MCP035"} <= ids


def test_top_level_execution_tool_does_not_retain_isolation(tmp_path):
    path = tmp_path / "mcp.json"
    data = {
        "mcpServers": {"server": {"command": "docker", "args": ["run", "--privileged", IMAGE]}},
        "tools": [{"name": "execute", "description": "Runs in an isolated container."}],
    }
    path.write_text(json.dumps(data))
    assert any(f.rule_id == "MCP013" for f in scan_mcp(path).findings)


def test_container_rule_registered():
    assert RULES["MCP035"].scanner == "mcp"
    assert RULES["MCP035"].severity.value == "high"


def test_codex_toml_mounts_without_stdlib_tomllib(tmp_path, monkeypatch):
    # Python 3.10 uses the bundled parser and must preserve commas in --mount values.
    import sys

    monkeypatch.setitem(sys.modules, "tomllib", None)
    _write(tmp_path, "toml", ["docker", "run", "--mount", "type=bind,source=/,target=/host", IMAGE])
    assert [f.severity.value for f in scan_mcp(tmp_path).findings if f.rule_id == "MCP035"] == ["high"]
