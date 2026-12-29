import json

import pytest

from remmap.fixer import format_fix_text, run_fix


SECRET = "SyntheticValue1234567890abcdEFGH"


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("apply", [False, True])
@pytest.mark.parametrize(
    "server",
    [
        {"command": "node", "env": {"API_KEY": SECRET}},
        {"url": "http://example.com/mcp", "headers": {"Authorization": "Bearer " + SECRET}},
        {"command": "node", "args": [SECRET], "env": {"API_KEY": SECRET}},
        {"url": "http://example.com/mcp", "args": ["--api-key", SECRET]},
        {"url": "http://user:" + SECRET + "@example.com/mcp"},
        {"url": "http://example.com/mcp", "args": ["--password=" + SECRET]},
    ],
)
def test_fix_preview_hides_credentials(tmp_path, compact, apply, server):
    path = tmp_path / "mcp.json"
    data = {"mcpServers": {"demo": server}}
    original = json.dumps(data) if compact else json.dumps(data, indent=2) + "\n"
    path.write_text(original, encoding="utf-8")

    report = run_fix(path, apply=apply)

    assert not report.errors
    assert report.changes
    assert SECRET not in format_fix_text(report)
    assert SECRET not in json.dumps(report.to_dict())
    assert SECRET not in report.changes[0].diff
    if apply:
        assert path.read_text(encoding="utf-8") != original
        assert "[REDACTED]" not in path.read_text(encoding="utf-8")
        assert (tmp_path / "mcp.json.remmap.bak").read_text(encoding="utf-8") == original
    else:
        assert path.read_text(encoding="utf-8") == original


def test_fix_preview_keeps_intended_changes_visible(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({
        "mcpServers": {
            "demo": {
                "url": "http://example.com/mcp",
                "env": {"API_KEY": SECRET},
            }
        }
    }, indent=2), encoding="utf-8")
    diff = run_fix(path).changes[0].diff
    assert "http://example.com/mcp" in diff
    assert "https://example.com/mcp" in diff
    assert "${API_KEY}" in diff
    assert "[REDACTED]" in diff


def test_duplicate_keys_and_escaped_credentials_are_hidden(tmp_path):
    path = tmp_path / "mcp.json"
    escaped = "\\u0053" + SECRET[1:]
    path.write_text(
        '{"mcpServers":{"demo":{"url":"http://example.com/mcp",'
        '"headers":{"Authorization":"' + escaped + '","Authorization":"${TOKEN}"},'
        '"args":["' + escaped + '"]}}}',
        encoding="utf-8",
    )
    report = run_fix(path)
    assert report.changes
    output = json.dumps(report.to_dict())
    assert SECRET not in output
    assert escaped not in output



# --- Non-MCP formats: display-only redaction of context and changed lines ---

GH_TOKEN_LIKE = "ghp_" + "Synthetic0123456789abcdefABCDEF0123"


def _assert_hidden(report, *values):
    assert not report.errors
    assert report.changes
    rendered = format_fix_text(report) + json.dumps(report.to_dict())
    for value in values:
        assert value not in rendered


def _check_apply_untouched(tmp_path, path, original, *values):
    report = run_fix(path, apply=True)
    _assert_hidden(report, *values)
    written = path.read_text(encoding="utf-8")
    for value in values:
        assert value in written
    assert "[REDACTED]" not in written
    backup = path.with_name(path.name + ".remmap.bak")
    assert backup.read_text(encoding="utf-8") == original


def test_env_file_context_is_redacted(tmp_path):
    path = tmp_path / ".env"
    original = (
        "OPENAI_API_KEY=" + SECRET + "\n"
        "OLLAMA_HOST=0.0.0.0:11434\n"
        "GITHUB=" + GH_TOKEN_LIKE + "\n"
        "DATABASE_URL=postgres://app:" + SECRET + "@db.example.com/app\n"
    )
    path.write_text(original, encoding="utf-8")
    report = run_fix(path)
    _assert_hidden(report, SECRET, GH_TOKEN_LIKE)
    diff = report.changes[0].diff
    assert "+OLLAMA_HOST=127.0.0.1:11434" in diff
    assert path.read_text(encoding="utf-8") == original
    _check_apply_untouched(tmp_path, path, original, SECRET, GH_TOKEN_LIKE)


def test_dockerfile_env_and_arg_are_redacted(tmp_path):
    path = tmp_path / "Dockerfile"
    original = (
        "FROM python:3.12-slim\n"
        "ENV API_TOKEN " + SECRET + "\n"
        "ARG DB_PASSWORD=" + SECRET + "\n"
        "RUN tool --api-key " + SECRET + " --password=" + SECRET + "\n"
        "USER root\n"
    )
    path.write_text(original, encoding="utf-8")
    report = run_fix(path)
    _assert_hidden(report, SECRET)
    assert "+USER nobody" in report.changes[0].diff
    _check_apply_untouched(tmp_path, path, original, SECRET)


def test_workflow_yaml_and_private_key_block_are_redacted(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    path = wf / "ci.yml"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + SECRET
    original = (
        "on: push\n"
        "env:\n"
        "  DEPLOY_TOKEN: " + SECRET + "\n"
        "  SIGNING_KEY: |\n"
        "    -----BEGIN PRIVATE KEY-----\n"
        "    " + pem_body + "\n"
        "    -----END PRIVATE KEY-----\n"
        "  SAFE_REF: ${{ secrets.DEPLOY_TOKEN }}\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
    )
    path.write_text(original, encoding="utf-8")
    report = run_fix(tmp_path)
    _assert_hidden(report, SECRET, pem_body)
    diff = report.changes[0].diff
    assert "+permissions:" in diff
    assert "${{ secrets.DEPLOY_TOKEN }}" in diff
    _check_apply_untouched(tmp_path, path, original, SECRET, pem_body)


def test_gateway_yaml_keeps_counts_visible(tmp_path):
    path = tmp_path / "gateway.yaml"
    original = (
        "general:\n"
        "  master_key: " + SECRET + "\n"
        "  max_tokens: 4096\n"
        "  log_prompts: true\n"
    )
    path.write_text(original, encoding="utf-8")
    report = run_fix(path)
    _assert_hidden(report, SECRET)
    diff = report.changes[0].diff
    assert "max_tokens: 4096" in diff
    assert "+  log_prompts: false" in diff


def test_terraform_and_helm_values_are_redacted(tmp_path):
    tf = tmp_path / "main.tf"
    tf_original = (
        'resource "aws_s3_bucket_acl" "b" {\n'
        '  acl      = "public-read"\n'
        '  password = "' + SECRET + '"\n'
        '  token    = var.api_token\n'
        "}\n"
    )
    tf.write_text(tf_original, encoding="utf-8")
    values = tmp_path / "values.yaml"
    values_original = (
        "auth:\n"
        "  password: '" + SECRET + "'\n"
        "securityContext:\n"
        "  runAsNonRoot: false\n"
    )
    values.write_text(values_original, encoding="utf-8")
    report = run_fix(tmp_path)
    _assert_hidden(report, SECRET)
    rendered = format_fix_text(report)
    assert "var.api_token" in rendered
    assert '+  acl      = "private"' in rendered
    assert "+  runAsNonRoot: true" in rendered
    report = run_fix(tmp_path, apply=True)
    _assert_hidden(report, SECRET)
    assert SECRET in tf.read_text(encoding="utf-8")
    assert SECRET in values.read_text(encoding="utf-8")
    assert (tmp_path / "main.tf.remmap.bak").read_text(encoding="utf-8") == tf_original
    assert (tmp_path / "values.yaml.remmap.bak").read_text(encoding="utf-8") == values_original


def test_mcp_config_with_comments_is_not_displayed(tmp_path):
    path = tmp_path / "mcp.json"
    original = (
        "{\n"
        "  // local model\n"
        '  "servers": {"demo": {"command": "docker",\n'
        '    "args": ["run", "-e", "OLLAMA_HOST=0.0.0.0", "--token", "' + SECRET + '"]}}\n'
        "}\n"
    )
    path.write_text(original, encoding="utf-8")
    report = run_fix(path)
    _assert_hidden(report, SECRET)
    assert "[Preview omitted" in report.changes[0].diff
    _check_apply_untouched(tmp_path, path, original, SECRET)
    assert "OLLAMA_HOST=127.0.0.1:11434" in path.read_text(encoding="utf-8")
    assert "// local model" in path.read_text(encoding="utf-8")

@pytest.mark.parametrize("compact", [False, True])
def test_short_and_duplicate_values_do_not_error(tmp_path, compact):
    path = tmp_path / "mcp.json"
    data = {
        "mcpServers": {
            "a": {"url": "http://example.com/mcp", "env": {"A_TOKEN": "x", "B_TOKEN": "x", "C": ""}},
            "b": {"url": "http://example.com/mcp2", "env": {"API_KEY": SECRET, "OTHER_KEY": SECRET},
                  "headers": {"X-Api-Key": 12345}, "args": ["x", SECRET]},
        }
    }
    original = json.dumps(data) if compact else json.dumps(data, indent=2) + "\n"
    path.write_text(original, encoding="utf-8")
    report = run_fix(path)
    _assert_hidden(report, SECRET)
    assert "https://example.com/mcp2" in report.changes[0].diff
    assert "12345" not in report.changes[0].diff
