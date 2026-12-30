"""Comprehensive unit and integration tests for RemMap v0.23.0 modular rulepacks,
Python scanner plugin SDK, and crypto-agile dynamic rule sync."""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from remmap.cli import main
from remmap.models import Finding, ScanResult, Severity
from remmap.plugins import BaseScannerPlugin, discover_plugins, run_plugins
from remmap.policy import apply_policy, load_policy
from remmap.rulepacks import (
    RulepackValidationError,
    init_rulepack,
    load_rulepack,
    run_rulepack_tests,
)
from remmap.rules_sync import (
    RuleSyncError,
    list_cached_packs,
    parse_manifest,
    pull_rulepack,
    resolve_rulepack_ref,
    sync_rulepacks,
    validate_remote_url,
    verify_digests,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_tar_gz(files: dict[str, bytes], *, symlink_entry: tuple[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if symlink_entry is not None:
            link_name, link_target = symlink_entry
            ti = tarfile.TarInfo(name=link_name)
            ti.type = tarfile.SYMTYPE
            ti.linkname = link_target
            tf.addfile(ti)
    return buf.getvalue()


class _MockFeedServer:
    """In-process local HTTP server serving manifest.json and pack artifacts."""

    def __init__(self, routes: dict[str, tuple[int, bytes, str]]) -> None:
        self.routes = routes
        self.requests: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.requests.append(self.path)
                entry = outer.routes.get(self.path)
                if entry is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                code, body, ctype = entry
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockFeedServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


SAMPLE_RULE_YAML = b"""version: 1
rules:
  - id: SYNC-001
    title: Disallowed insecure debug token
    severity: high
    category: custom
    message: Found insecure debug_token in configuration.
    remediation: Remove debug_token before deployment.
    file_globs:
      - "*.yaml"
      - "*.yml"
      - "*.json"
    regex: 'debug_token\\s*[:=]\\s*["\\']?[A-Za-z0-9_-]{6,}'
"""


# ---------------------------------------------------------------------------
# 1. Modular Custom Rulepacks (remmap-pack.yaml), init & test harness
# ---------------------------------------------------------------------------


def test_init_validate_and_test_rulepack_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_dir = tmp_path / "acme-policy"
    rc_init = main(["rules", "init", str(pack_dir)])
    assert rc_init == 0
    assert (pack_dir / "remmap-pack.yaml").is_file()
    assert (pack_dir / "rules" / "example.yaml").is_file()
    assert (pack_dir / "tests" / "positive.yaml").is_file()
    assert (pack_dir / "tests" / "negative.yaml").is_file()

    # Validate the scaffolded rulepack directly
    rc_val = main(["rules", "validate", str(pack_dir), "-f", "json"])
    assert rc_val == 0
    capsys.readouterr()
    rc_val2 = main(["rules", "validate", str(pack_dir), "-f", "json"])
    assert rc_val2 == 0
    val_json = json.loads(capsys.readouterr().out)
    assert val_json["ok"] is True
    assert "CUSTOM-001" in val_json["rule_ids"]

    # Run fixture tests on the scaffolded rulepack
    rc_test = main(["rules", "test", str(pack_dir), "-f", "json"])
    assert rc_test == 0
    test_json = json.loads(capsys.readouterr().out)
    assert test_json["ok"] is True
    assert test_json["failed"] == 0
    assert test_json["passed"] >= 4  # positive.yaml, negative.yaml, 2 yaml cases


def test_rulepack_validation_rejects_bad_manifest_and_traversal(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad-pack"
    bad_dir.mkdir()
    (bad_dir / "remmap-pack.yaml").write_text(
        "name: INVALID NAME!\nversion: not-a-ver\nrules:\n  - ../escape/*.yaml\n",
        encoding="utf-8",
    )
    with pytest.raises(RulepackValidationError) as exc_info:
        load_rulepack(bad_dir)
    msg = " ".join(exc_info.value.diagnostics)
    assert "name" in msg
    assert "version" in msg
    assert ".." in msg


def test_rulepack_validation_rejects_future_min_version_and_redos(tmp_path: Path) -> None:
    p1 = tmp_path / "future-pack"
    (p1 / "rules").mkdir(parents=True)
    (p1 / "remmap-pack.yaml").write_text(
        "name: future-pack\nversion: 1.0.0\nmin_remmap_version: 99.0.0\nrules:\n  - rules/*.yaml\n",
        encoding="utf-8",
    )
    (p1 / "rules" / "r.yaml").write_bytes(SAMPLE_RULE_YAML)
    with pytest.raises(RulepackValidationError) as exc1:
        load_rulepack(p1)
    assert "99.0.0" in str(exc1.value)

    p2 = tmp_path / "redos-pack"
    (p2 / "rules").mkdir(parents=True)
    (p2 / "remmap-pack.yaml").write_text(
        "name: redos-pack\nversion: 1.0.0\nrules:\n  - rules/*.yaml\n",
        encoding="utf-8",
    )
    (p2 / "rules" / "r.yaml").write_text(
        "version: 1\nrules:\n  - id: REDOS-001\n    title: Bad regex\n    severity: high\n    regex: '(a+)+$'\n",
        encoding="utf-8",
    )
    with pytest.raises(RulepackValidationError):
        load_rulepack(p2)


def test_rulepack_test_harness_detects_failing_inline_and_missing_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_dir = tmp_path / "fail-pack"
    init_rulepack(pack_dir, name="fail-pack")
    # Break negative fixture so CUSTOM-001 triggers on an '# ok: CUSTOM-001' line
    (pack_dir / "tests" / "negative.yaml").write_text(
        "# ok: CUSTOM-001\nwebhook_url: http://should-fail-ok.example.com/hook\n",
        encoding="utf-8",
    )
    # Break positive fixture so CUSTOM-001 does NOT trigger on '# ruleid: CUSTOM-001'
    (pack_dir / "tests" / "positive.yaml").write_text(
        "# ruleid: CUSTOM-001\nwebhook_url: https://safe.example.com/hook\n",
        encoding="utf-8",
    )
    rc = main(["rules", "test", str(pack_dir), "-f", "json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["failed"] == 2

    # Non-existent path returns exit code 2
    rc_missing = main(["rules", "test", str(tmp_path / "does-not-exist")])
    assert rc_missing == 2


# ---------------------------------------------------------------------------
# 2. .remmap.toml [rules] composition
# ---------------------------------------------------------------------------


def test_remmap_toml_rules_composition(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_dir = tmp_path / "my-pack"
    (pack_dir / "rules").mkdir(parents=True)
    (pack_dir / "remmap-pack.yaml").write_text(
        "name: my-pack\nversion: 1.0.0\nrules:\n  - rules/*.yaml\n",
        encoding="utf-8",
    )
    (pack_dir / "rules" / "policy.yaml").write_text(
        """version: 1
rules:
  - id: COMP-001
    title: Rule one
    severity: low
    file_globs: ["*.yaml"]
    regex: 'trigger_one'
  - id: COMP-002
    title: Rule two
    severity: high
    file_globs: ["*.yaml"]
    regex: 'trigger_two'
  - id: COMP-003
    title: Rule three
    severity: medium
    file_globs: ["*.yaml"]
    regex: 'trigger_three'
""",
        encoding="utf-8",
    )

    proj = tmp_path / "project"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "src" / "app.yaml").write_text("a: trigger_one\nb: trigger_two\nc: trigger_three\n", encoding="utf-8")
    (proj / "tests" / "sample.yaml").write_text("c: trigger_three\n", encoding="utf-8")
    (proj / ".remmap.toml").write_text(
        f"""[rules]
packs = ["{pack_dir.as_posix()}"]
disable = ["COMP-002"]

[rules.severity_overrides]
COMP-001 = "critical"

[rules.suppress_paths]
COMP-003 = ["tests/**"]
""",
        encoding="utf-8",
    )

    policy = load_policy(str(proj))
    assert str(pack_dir.resolve()) in policy.rulepacks
    assert "COMP-002" in policy.disable_rules
    assert policy.severity_overrides["COMP-001"] == Severity.CRITICAL
    assert policy.suppress_paths["COMP-003"] == ["tests/**"]

    # End-to-end scan honors packs, disable, severity_overrides, suppress_paths
    rc = main(["scan", str(proj), "-f", "json", "--fail-on", "critical"])
    assert rc == 1  # COMP-001 was promoted from low -> critical!
    scan_data = json.loads(capsys.readouterr().out)
    findings = scan_data["findings"]
    by_id = [(f["rule_id"], f["severity"], f["target"]) for f in findings]

    # COMP-001 promoted to critical with original_severity metadata
    comp1 = [f for f in findings if f["rule_id"] == "COMP-001"]
    assert len(comp1) == 1
    assert comp1[0]["severity"] == "critical"
    assert comp1[0]["metadata"].get("original_severity") == "low"

    # COMP-002 disabled
    assert not any(f["rule_id"] == "COMP-002" for f in findings)

    # COMP-003 suppressed in tests/sample.yaml but kept in src/app.yaml
    comp3 = [f for f in findings if f["rule_id"] == "COMP-003"]
    assert len(comp3) == 1
    assert comp3[0]["target"].endswith("src/app.yaml")


# ---------------------------------------------------------------------------
# 3. Dynamic Rule Sync, Crypto-Agile Manifests, SSRF & Archive Safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://remmap.com/rules/manifest.json",
        "file:///etc/passwd",
        "https://user:pass@remmap.com/rules/manifest.json",
        "https://127.0.0.1/rules/manifest.json",
        "https://localhost/rules/manifest.json",
        "https://10.0.0.5/rules/manifest.json",
        "https://192.168.1.10/rules/manifest.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/rules/manifest.json",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/rules/manifest.json",
    ],
)
def test_ssrf_and_https_enforcement_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(RuleSyncError):
        validate_remote_url(bad_url)


def test_sync_crypto_agile_manifest_and_offline_fallback(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    archive_bytes = _make_tar_gz(
        {
            "remmap-pack.yaml": b"name: mcp-zero-day\nversion: 2026.12.30\nrules:\n  - rules/*.yaml\n",
            "rules/zero-day.yaml": SAMPLE_RULE_YAML,
        }
    )
    sha256_hex = hashlib.sha256(archive_bytes).hexdigest()
    sha512_hex = hashlib.sha512(archive_bytes).hexdigest()
    sha3_512_hex = hashlib.sha3_512(archive_bytes).hexdigest()

    manifest = {
        "schema_version": 1,
        "updated_at": "2026-12-30T01:00:00Z",
        "packs": [
            {
                "name": "mcp-zero-day",
                "version": "2026.12.30",
                "url": "",  # filled once server port is bound
                "sha256": sha256_hex,
                "digests": {
                    "sha256": sha256_hex,
                    "sha512": sha512_hex,
                    "sha3_512": sha3_512_hex,
                    "blake3": "a" * 64,  # unknown future alg preserved cleanly
                },
                "rule_count": 1,
                "description": "Rapid-response MCP rules",
                "signatures": [
                    {
                        "alg": "ml-dsa-65",
                        "key_id": "remmap-pqc-2026",
                        "sig": "ZmFrZS1wcWMtc2lnbmF0dXJl",
                    },
                    {
                        "alg": "slh-dsa-sha2-128f",
                        "key_id": "remmap-pqc-backup-2026",
                        "sig": "ZmFrZS1zbGgtZHNhLXNpZw==",
                    },
                ],
            }
        ],
    }

    routes: dict[str, tuple[int, bytes, str]] = {
        "/packs/mcp-zero-day.tar.gz": (200, archive_bytes, "application/gzip"),
    }
    with _MockFeedServer(routes) as srv:
        manifest["packs"][0]["url"] = f"{srv.base_url}/packs/mcp-zero-day.tar.gz"
        routes["/manifest.json"] = (200, json.dumps(manifest).encode("utf-8"), "application/json")

        report = sync_rulepacks(
            source_url=f"{srv.base_url}/manifest.json",
            cache_dir=cache_dir,
            allow_local_test=True,
        )
        assert report.ok is True
        assert len(report.synced) == 1
        meta = report.synced[0]
        assert meta["name"] == "mcp-zero-day"
        assert meta["sha256"] == sha256_hex
        assert meta["digests"]["sha512"] == sha512_hex
        assert meta["digests"]["sha3_512"] == sha3_512_hex
        assert meta["signatures"][0]["alg"] == "ml-dsa-65"
        assert meta["signatures"][1]["alg"] == "slh-dsa-sha2-128f"

    # Cached pack resolves cleanly by bare name and passes offline mode with zero network
    loaded = resolve_rulepack_ref("mcp-zero-day", cache_dir=cache_dir)
    assert loaded.name == "mcp-zero-day"
    assert len(loaded.rules) == 1
    assert loaded.rules[0].metadata.rule_id == "SYNC-001"

    offline_report = sync_rulepacks(
        source_url="https://127.0.0.1:1/unreachable.json",
        cache_dir=cache_dir,
        offline=True,
    )
    assert offline_report.ok is True
    assert offline_report.offline is True
    assert len(offline_report.cached) == 1

    # Unreachable network falls back gracefully to cached verified packs (does not crash CI)
    fallback_report = sync_rulepacks(
        source_url="http://127.0.0.1:1/unreachable.json",
        cache_dir=cache_dir,
        allow_local_test=True,
        timeout=1.0,
    )
    assert fallback_report.ok is True
    assert fallback_report.fallback_used is True
    assert len(fallback_report.cached) == 1


def test_sync_rejects_digest_mismatch_traversal_symlink_and_python_payload(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"

    # 1. SHA-256 mismatch
    good_yaml = SAMPLE_RULE_YAML
    with pytest.raises(RuleSyncError, match="SHA-256 checksum mismatch"):
        verify_digests(good_yaml, "0" * 64)

    # 2. SHA3-512 mismatch even when SHA-256 matches
    with pytest.raises(RuleSyncError, match="SHA3_512 checksum mismatch"):
        verify_digests(good_yaml, hashlib.sha256(good_yaml).hexdigest(), {"sha3_512": "f" * 128})

    # 3. Path traversal in tar.gz
    traversal_tar = _make_tar_gz({"../escape.yaml": SAMPLE_RULE_YAML})
    # 4. Executable .py file in tar.gz
    exec_tar = _make_tar_gz({"rules/pwn.py": b"import os; os.system('id')\n"})
    # 5. Symlink in tar.gz
    sym_tar = _make_tar_gz(
        {"remmap-pack.yaml": b"name: sym\nversion: 1.0.0\nrules:\n  - rules/*.yaml\n"},
        symlink_entry=("rules/evil.yaml", "/etc/passwd"),
    )

    routes: dict[str, tuple[int, bytes, str]] = {
        "/traversal.tar.gz": (200, traversal_tar, "application/gzip"),
        "/exec.tar.gz": (200, exec_tar, "application/gzip"),
        "/sym.tar.gz": (200, sym_tar, "application/gzip"),
        "/single.yaml": (200, SAMPLE_RULE_YAML, "text/yaml"),
    }
    with _MockFeedServer(routes) as srv:
        with pytest.raises(RuleSyncError, match="path traversal"):
            pull_rulepack(
                f"{srv.base_url}/traversal.tar.gz",
                sha256=hashlib.sha256(traversal_tar).hexdigest(),
                cache_dir=cache_dir,
                allow_local_test=True,
            )
        with pytest.raises(RuleSyncError, match="non-declarative or executable"):
            pull_rulepack(
                f"{srv.base_url}/exec.tar.gz",
                sha256=hashlib.sha256(exec_tar).hexdigest(),
                cache_dir=cache_dir,
                allow_local_test=True,
            )
        with pytest.raises(RuleSyncError, match="symlink"):
            pull_rulepack(
                f"{srv.base_url}/sym.tar.gz",
                sha256=hashlib.sha256(sym_tar).hexdigest(),
                cache_dir=cache_dir,
                allow_local_test=True,
            )
        # Direct URL without --sha256 is rejected
        with pytest.raises(RuleSyncError, match="--sha256"):
            pull_rulepack(
                f"{srv.base_url}/single.yaml",
                cache_dir=cache_dir,
                allow_local_test=True,
            )
        # Valid single-file YAML pull succeeds
        pulled = pull_rulepack(
            f"{srv.base_url}/single.yaml",
            sha256=hashlib.sha256(SAMPLE_RULE_YAML).hexdigest(),
            cache_dir=cache_dir,
            allow_local_test=True,
        )
        assert pulled["status"] == "pulled"
        assert pulled["pack"]["name"] == "single"
        assert len(list_cached_packs(cache_dir)) == 1


# ---------------------------------------------------------------------------
# 4. Python Scanner Plugin SDK (discovery, opt-in, error isolation)
# ---------------------------------------------------------------------------


class _GoodPlugin(BaseScannerPlugin):
    name = "acme-good"
    version = "1.0.0"
    description = "Emits one test finding"

    def scan(self, target: Path, *, text: str | None = None, filename: str | None = None) -> list[Finding]:
        return [
            Finding(
                rule_id="PLG001",
                scanner="plugin:acme-good",
                title="Plugin finding",
                message="Detected by custom Python plugin",
                severity=Severity.HIGH,
                target=str(filename or target),
                line=1,
            )
        ]


class _BrokenPlugin(BaseScannerPlugin):
    name = "acme-broken"

    def scan(self, target: Path, *, text: str | None = None, filename: str | None = None) -> list[Finding]:
        raise RuntimeError("boom inside third-party plugin")


def test_plugin_sdk_discovery_opt_in_and_error_isolation(tmp_path: Path) -> None:
    executed = {"good": False}

    def _load_good() -> type[_GoodPlugin]:
        executed["good"] = True
        return _GoodPlugin

    fake_eps = [
        SimpleNamespace(name="acme-good", value="acme:GoodPlugin", group="remmap.scanners", dist=None, load=_load_good),
        SimpleNamespace(name="acme-broken", value="acme:BrokenPlugin", group="remmap.scanners", dist=None, load=lambda: _BrokenPlugin),
    ]

    # Discovery lists plugins WITHOUT executing/loading them
    discovered = discover_plugins(entry_points_fn=lambda: fake_eps)
    assert [d.name for d in discovered] == ["acme-broken", "acme-good"]
    assert executed["good"] is False

    # Opt-in enforcement: when enabled_plugins is False/empty, nothing loads or runs
    res_off = ScanResult(subcommand="scan", target=str(tmp_path))
    assert run_plugins(tmp_path, res_off, enabled_plugins=False, entry_points_fn=lambda: fake_eps) == []
    assert executed["good"] is False
    assert res_off.findings == []

    # Opted-in run executes good plugin and isolates error from broken plugin
    res_on = ScanResult(subcommand="scan", target=str(tmp_path))
    reports = run_plugins(
        tmp_path,
        res_on,
        enabled_plugins=["acme-good", "acme-broken", "missing-plugin"],
        entry_points_fn=lambda: fake_eps,
    )
    by_name = {r["name"]: r for r in reports}
    assert by_name["acme-good"]["status"] == "ok"
    assert by_name["acme-good"]["findings_added"] == 1
    assert by_name["acme-broken"]["status"] == "error"
    assert "RuntimeError: boom" in by_name["acme-broken"]["error"]
    assert by_name["missing-plugin"]["status"] == "not_found"
    assert len(res_on.findings) == 1
    assert res_on.findings[0].rule_id == "PLG001"
    assert "plugin:acme-good" in res_on.scanners_run


# ---------------------------------------------------------------------------
# 5. End-to-end CLI scan --rulepack (text, JSON, SARIF) & list-packs
# ---------------------------------------------------------------------------


def test_e2e_scan_rulepack_text_json_sarif(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_dir = tmp_path / "org-pack"
    init_rulepack(pack_dir, name="org-pack")

    target_dir = tmp_path / "repo"
    target_dir.mkdir()
    (target_dir / "service.yaml").write_text(
        "webhook_url: http://hooks.internal.example.com/notify\n",
        encoding="utf-8",
    )

    # Text output
    rc_txt = main(["scan", str(target_dir), "--rulepack", str(pack_dir), "--offline", "--fail-on", "none"])
    assert rc_txt == 0
    txt_out = capsys.readouterr().out
    assert "CUSTOM-001" in txt_out

    # JSON output
    rc_json = main(["scan", str(target_dir), "--rulepack", str(pack_dir), "-f", "json", "--fail-on", "none"])
    assert rc_json == 0
    json_out = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "CUSTOM-001" for f in json_out["findings"])
    assert "rulepack:org-pack" in json_out["scanners_run"]

    # SARIF output
    rc_sarif = main(["scan", str(target_dir), "--rulepack", str(pack_dir), "-f", "sarif", "--fail-on", "none"])
    assert rc_sarif == 0
    sarif_out = json.loads(capsys.readouterr().out)
    sarif_results = sarif_out["runs"][0]["results"]
    assert any(r["ruleId"] == "CUSTOM-001" for r in sarif_results)

    # CLI list-packs & plugins list
    rc_lp = main(["rules", "list-packs", "--plugins", "-f", "json"])
    assert rc_lp == 0
    lp_data = json.loads(capsys.readouterr().out)
    assert "bundled" in lp_data and "cached" in lp_data and "plugins" in lp_data

    rc_pl = main(["plugins", "list", "-f", "json"])
    assert rc_pl == 0
    pl_data = json.loads(capsys.readouterr().out)
    assert pl_data["group"] == "remmap.scanners"
