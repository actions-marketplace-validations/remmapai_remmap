"""Tests for Infrastructure, CI/CD, K8s, Dockerfile & Network Auditor (INF001 - INF010)."""

from __future__ import annotations

from pathlib import Path

from remmap.scanners.infra import scan_infra


def test_infra_gha_k8s_dockerfile_tf_network(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "bad.yml").write_text(
        "name: Bad\npermissions: write-all\njobs:\n  j:\n    steps:\n"
        "      - uses: thirdparty/some-action@v1\n"
        "      - run: echo ${{ github.event.issue.title }}\n",
        encoding="utf-8",
    )
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n"
        "    - name: app\n      securityContext:\n        privileged: true\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nRUN echo hi\n", encoding="utf-8")
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "sg" {\n'
        '  ingress { from_port = 22 to_port = 22 cidr_blocks = ["0.0.0.0/0"] }\n'
        '  # AKIAIOSFODNN7EXAMPLE\n'
        '}\n',
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.0 TLSv1.1;\n", encoding="utf-8")
    (tmp_path / "router.cfg").write_text(
        "line vty 0 4\n transport input telnet\nsnmp-server community public RO\n",
        encoding="utf-8",
    )

    ids = {f.rule_id for f in scan_infra(tmp_path).findings}
    for expected in [f"INF{i:03d}" for i in range(1, 11)]:
        assert expected in ids, f"Missing {expected} in {ids}"


def test_infra_clean_dockerfile(tmp_path: Path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.12-slim\nUSER remmap\n", encoding="utf-8")
    assert scan_infra(df).findings == []
