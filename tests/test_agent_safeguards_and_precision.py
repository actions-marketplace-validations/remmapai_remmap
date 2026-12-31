"""Precision regressions and coverage for agent safeguards and repeated request tools."""
import json
from pathlib import Path

import pytest

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.mcp_bind import analyze_source
from remmap.scanners.optimization import scan_optimization
from remmap.scanners._skill_scan.scanners import _scan_text_lines
from remmap.scanners._skill_scan.script_analyzer import analyze_js_script
from remmap.scanners._skill_scan.manifest import check_referenced_file_integrity
from remmap.scanners._mcp_auth_audit.auditors import audit_server_config

LG = "from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer\n"
CL = "from claude_agent_sdk import ClaudeAgentOptions\n"
OA = "from agents.mcp import MCPServerStreamableHttp\n"
CJS = "import { query } from '@anthropic-ai/claude-agent-sdk';\n"
TOOL = {"type": "function", "function": {"name": "lookup", "description": "Find a private sample", "parameters": {"type": "object"}}}
OTHER = {"type": "function", "function": {"name": "other", "description": "Other tool"}}


def write(root: Path, name: str, text: str) -> Path:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def scan(root, name, text, rule):
    write(root, name, text)
    result = scan_optimization(root) if rule.startswith("OPT") else scan_auto(root)
    return [f for f in result.findings if f.rule_id == rule]


POSITIVE = [
    ("MCP040", "app.py", LG + "s = JsonPlusSerializer(pickle_fallback=True)\n"),
    ("MCP040", "app.py", LG + "s = JsonPlusSerializer(allowed_json_modules=True)\n"),
    ("MCP040", "app.py", "from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer as S\nopts = {'pickle_fallback': True}\ns = S(**opts)\n"),
    ("MCP040", "app.py", "import langgraph.checkpoint.serde.jsonplus as serde\ns = serde.JsonPlusSerializer(pickle_fallback=True)\n"),
    ("MCP041", "app.py", CL + "o = ClaudeAgentOptions(permission_mode='bypassPermissions')\n"),
    ("MCP041", "app.py", "from claude_agent_sdk import ClaudeAgentOptions as C\nmode = 'bypassPermissions'\no = C(permission_mode=mode)\n"),
    ("MCP041", "app.py", OA + "s = MCPServerStreamableHttp(params={}, require_approval='never')\n"),
    ("MCP041", "app.py", "from agents import MCPServerStdio\ns = MCPServerStdio(params={}, require_approval=False)\n"),
    ("MCP041", "app.ts", CJS + "query({options: {permissionMode: 'bypassPermissions'}});\n"),
    ("OPT026", "app.py", f"def run(client):\n    return client.chat.completions.create(model='m', tools={[TOOL, TOOL]!r})\n"),
    ("OPT026", "app.py", f"tool = {TOOL!r}\ntools = [tool, {OTHER!r}, tool]\nmodel.bind_tools(tools)\n"),
    ("OPT026", "app.py", "client.messages.create(model='m', tools=[{'name':'a','description':'A'}, {'description':'A','name':'a'}])\n"),
    ("OPT026", "app.ts", f"client.responses.create({{model:'m', tools:{json.dumps([TOOL, TOOL])}}});\n"),
    ("OPT026", "app.js", "const tools=[{name:'a',description:'A'},{name:'a',description:'A'}];\nclient.messages.create({tools});\n"),
    ("OPT026", "app.mjs", f"model.bindTools({json.dumps([TOOL, TOOL])});\n"),
]

NEGATIVE = [
    ("MCP040", "app.py", LG + "s = JsonPlusSerializer()\n"),
    ("MCP040", "app.py", LG + "s = JsonPlusSerializer(pickle_fallback=False, allowed_json_modules=[('pkg','Type')])\n"),
    ("MCP040", "app.py", LG + "s = JsonPlusSerializer(pickle_fallback=flag)\n"),
    ("MCP040", "app.py", "from custom import JsonPlusSerializer\ns=JsonPlusSerializer(pickle_fallback=True)\n"),
    ("MCP040", "app.py", LG + "# JsonPlusSerializer(pickle_fallback=True)\n"),
    ("MCP041", "app.py", CL + "o=ClaudeAgentOptions(permission_mode='default')\n"),
    ("MCP041", "app.py", OA + "s=MCPServerStreamableHttp(params={},require_approval={'always':{'tool_names':['delete']},'never':{'read_only':True}})\n"),
    ("MCP041", "app.py", "ClaudeAgentOptions(permission_mode='bypassPermissions')\n"),
    ("MCP041", "app.ts", CJS + "// query({options:{permissionMode:'bypassPermissions'}});\n"),
    ("MCP041", "app.ts", CJS + "const s = \"permissionMode: 'bypassPermissions'\";\n"),
    ("MCP041", "app.ts", "const options={permissionMode:'bypassPermissions'};\n"),
    ("MCP041", "app.ts", CJS + "query({options:{permissionMode:'plan'}});\n"),
    ("OPT026", "app.py", f"client.responses.create(model='m',tools={[TOOL, OTHER]!r})\n"),
    ("OPT026", "app.py", f"store.create(tools={[TOOL, TOOL]!r})\n"),
    ("OPT026", "app.py", f"tools=[{TOOL!r},{TOOL!r}]\ntools.pop()\nclient.responses.create(model='m',tools=tools)\n"),
    ("OPT026", "app.py", "client.responses.create(model='m',tools=[dynamic,dynamic])\n"),
    ("OPT026", "app.ts", f"client.responses.create({{tools:{json.dumps([TOOL, OTHER])}}});\n"),
    ("OPT026", "app.js", f"const tools={json.dumps([TOOL, TOOL])};\ntools.pop();\nmodel.bindTools(tools);\n"),
    ("OPT026", "app.js", f"// model.bindTools({json.dumps([TOOL, TOOL])});\n"),
    ("OPT026", "app.js", f"model.bindTools([...extra,{json.dumps(TOOL)}]);\n"),
]


@pytest.mark.parametrize("rule,filename,source", POSITIVE)
def test_new_rule_positive(tmp_path, rule, filename, source):
    found = scan(tmp_path, filename, source, rule)
    assert len(found) == 1, found
    assert RULES[rule].remediation
    if rule.startswith("OPT"):
        assert any(f.rule_id == rule for f in scan_auto(tmp_path, allowed_scanners={"optimization"}).findings)
        assert "private sample" not in repr(found)
    else:
        assert len([f for f in scan_mcp(tmp_path).findings if f.rule_id == rule]) == 1


@pytest.mark.parametrize("rule,filename,source", NEGATIVE)
def test_new_rule_negative(tmp_path, rule, filename, source):
    assert not scan(tmp_path, filename, source, rule)


@pytest.mark.parametrize("rule,filename,source", [POSITIVE[0], POSITIVE[4], POSITIVE[9]])
def test_new_rules_respect_modules_and_test_directories(tmp_path, rule, filename, source):
    write(tmp_path, filename, source)
    assert not [f for f in scan_auto(tmp_path, allowed_scanners={"model"}).findings if f.rule_id == rule]
    (tmp_path / filename).unlink()
    assert not scan(tmp_path, "tests/" + filename, source, rule)


PY_SERVER = "from mcp.server.fastmcp import FastMCP\nimport subprocess, tempfile\nfrom pathlib import Path\nmcp=FastMCP('demo')\n"


def subprocess_hits(text, suffix=".py"):
    return [f for f in analyze_source(Path("server" + suffix), text, "server" + suffix) if f.rule_id == "MCP030"]


@pytest.mark.parametrize("body", [
    "ARGS='fixed'\nsubprocess.run(['git','show',ARGS])\n",
    "def f(ref):\n return subprocess.run(['git','show',f'refs/heads/{ref}'])\n",
    "def f(code):\n return subprocess.run([sys.executable,'-c',code])\n",
    "def f():\n work=Path(tempfile.mkdtemp())\n return subprocess.run(['tool',str(work/'file')])\n",
])
def test_mcp030_ignores_arguments_that_are_not_options(body):
    assert not subprocess_hits(PY_SERVER + body)


@pytest.mark.parametrize("body", [
    "ARGS='fixed'\ndef f(ARGS):\n return subprocess.run(['git','show',ARGS])\n",
    "def f(ref):\n return subprocess.run(['git','show',f'{ref}/fixed'])\n",
    "ARGS='-unsafe'\nsubprocess.run(['git','show',ARGS])\n",
    "def f(ref):\n return subprocess.run(['custom','-c',ref])\n",
    "def f(ref):\n return subprocess.run(['git','show','fixed',ref])\n",
])
def test_mcp030_retains_dynamic_tool_arguments(body):
    assert len(subprocess_hits(PY_SERVER + body)) == 1


def test_mcp030_distinguishes_mentions_clients_and_servers():
    maintenance = '"""Generate notes for FastMCP releases."""\nimport subprocess\ndef f(ref):\n server=None\n return subprocess.run(["git","show",ref])\n'
    assert not subprocess_hits(maintenance)
    client = "import {Client} from '@modelcontextprotocol/sdk/client/index.js';\nspawn('git',[ref]);\n"
    assert not subprocess_hits(client, ".ts")
    proxy = client + "import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';\n"
    assert len(subprocess_hits(proxy, ".ts")) == 1
    assert not subprocess_hits("import '@modelcontextprotocol/sdk/server/mcp.js';\nspawn('node',[fileURLToPath(new URL('./cli.js', import.meta.url))]);", ".ts")


def test_skill_regex_exec_is_not_shell_execution():
    base = "import {execFileSync, exec} from 'child_process';\nconst pattern = /a+b/g;\n"
    findings, _ = analyze_js_script(base + "pattern.exec(text);\n/x/.exec(text);\n", "script.js")
    assert not [f for f in findings if f.rule_id == "SKL034"]
    for call in ("exec(command);", "pattern.exec(text); cp.exec(command);"):
        findings, _ = analyze_js_script(base + call + "\n", "script.js")
        assert [f for f in findings if f.rule_id == "SKL034"]
    findings, _ = analyze_js_script(base.replace("pattern = /a+b/g", "pattern = childProcess") + "pattern.exec(command);\n", "script.js")
    assert [f for f in findings if f.rule_id == "SKL034"]


Q = chr(96)


def skill_lines(text, path="reference.md"):
    findings = []
    _scan_text_lines(text.replace("~Q~", Q), path, findings)
    return [f for f in findings if f.rule_id == "SKL006"]


def test_skill_install_prose_boundaries():
    assert not skill_lines("Use a lockfile (e.g. pip install -r requirements.txt) unless told otherwise.\n")
    assert not skill_lines("Mention ~Q~pip install~Q~ without a package.\n")
    found = skill_lines("| Python | ~Q~pip install requests~Q~ |\n")
    assert len(found) == 1 and "'pip install requests'" in found[0].message
    assert skill_lines("~Q~pip install requests==2.32.0 otherpkg~Q~\n")
    assert not skill_lines("~Q~pip install requests==2.32.0~Q~ and then continue.\n")


def test_skill_document_links_and_mutable_scripts():
    base = "https://raw.githubusercontent.com/example/project/main/"
    assert not skill_lines(f"Use WebFetch to load ~Q~{base}README.md~Q~.\n")
    assert skill_lines(f"Run ~Q~{base}install.sh~Q~.\n")
    assert skill_lines(f"Download ~Q~{base}README.md~Q~ and ~Q~{base}install.sh~Q~.\n")
    assert skill_lines(f"curl {base}README.md | sh\n")


def test_auth_schema_is_not_active_configuration():
    schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
              "properties": {"auth": {"type": "object"}}}
    missing = lambda fs: [f for f in fs if f.rule_id == "AUTH018" and "missing token validation" in f.message]
    assert not missing(audit_server_config(schema, "schema.json"))
    inferred = {"$ref": "#/$defs/Config", "$defs": {"Config": {"type": "object", "properties": {"auth": {"type": "object"}}}}}
    assert not missing(audit_server_config(inferred, "schema.json"))
    assert missing(audit_server_config({"auth": {"enabled": True}}, "config.json"))
    assert missing(audit_server_config({"auth": {"enabled": True}}, "schema.json"))
    schema["$defs"] = {"Secret": {"description": "x", "issuer": "http://example.org"}}
    assert any("must use https" in f.message for f in audit_server_config(schema, "schema.json"))


def test_skill_illustrative_commands_and_client_configuration(tmp_path):
    text = (
        f"Invoke bundled scripts through their interpreter in the prose ({Q}bash scripts/tool.sh{Q}, {Q}node scripts/tool.js{Q}).\n"
        f"Scans Claude Desktop, Claude Code, Cursor, and {Q}./mcp.json{Q}.\n"
    )
    def missing(content):
        p = write(tmp_path, "SKILL.md", content)
        return [f for f in check_referenced_file_integrity(tmp_path, p, content) if f.rule_id == "SKL036"]
    assert not missing(text)
    assert len(missing("Run [the script](scripts/tool.sh).\nRead [configuration](./mcp.json).\n")) == 2
    assert missing("Run [the script](scripts/tool.sh) through their interpreter.\n")


def test_default_agent_limits_in_tests_and_examples(tmp_path):
    from remmap.scanners.optimization_precision import nonproduction_context
    source = (
        "from agents import Agent, Runner\n"
        "agent=Agent(name='demo')\n"
        "Runner.run_sync(agent,'hello')\n"
    )
    write(tmp_path, "app.py", source)
    test = write(tmp_path, "tests/test_app.py", source)
    write(tmp_path, "integration_tests/_flow.py", source)
    write(tmp_path, "examples/demo.py", source)
    found = [f for f in scan_optimization(tmp_path).findings if f.rule_id == "OPT010"]
    assert [str(f.target) for f in found] == ["app.py"]
    assert [f for f in scan_optimization(test).findings if f.rule_id == "OPT010"]
    assert nonproduction_context("integration_tests/_contract.py") == "test"
    limited = source.replace("Runner.run_sync(agent,'hello')", "Runner.run_sync(agent,'hello',max_turns=2)")
    write(tmp_path, "app.py", limited)
    assert not [f for f in scan_optimization(tmp_path).findings if f.rule_id == "OPT010"]
