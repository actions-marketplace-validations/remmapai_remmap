"""Regression coverage for scanner precision, parsing bounds, and diagnostics."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from remmap.models import Severity
from remmap.scanners._agent_optimize import scanner_cost, scanner_prompt
from remmap.scanners._mcp_scan import parsers
from remmap.scanners._skill_scan.manifest import check_referenced_file_integrity
from remmap.scanners._skill_scan.scanners import _scan_text_lines
from remmap.scanners.auto import scan_auto
from remmap.scanners.deps import scan_deps
from remmap.scanners.license import scan_license
from remmap.scanners.mcp_auth import scan_mcp_auth
from remmap.scanners.optimization import scan_optimization, summarize_optimization_impact
from remmap.scanners.optimize import scan_optimize
from remmap.scanners.optimize.a2a_eff import scan_a2a_efficiency
from remmap.scanners.optimize.mcp_bloat import scan_mcp_json
from remmap.scanners.optimize.runtime_health import scan_health_file
from remmap.scanners.llms import scan_llms


def write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def hits(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


def test_yaml_nested_sequences_and_progress_are_bounded():
    code = (
        "from remmap.scanners._mcp_scan.parsers import parse_simple_yaml\n"
        "text = '''items:\n"
        "  - name: one\n"
        "    - alpha\n"
        "    - beta\n"
        "    command: server\n"
        "  - name: two\n"
        "'''\n"
        "print(repr(parse_simple_yaml(text)))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True, timeout=10,
        env={**__import__("os").environ, "PYTHONPATH": str(Path(parsers.__file__).resolve().parents[3])},
    )
    assert proc.returncode == 0, proc.stderr
    data = parsers.parse_simple_yaml(
        "mcpServers:\n"
        "  local:\n"
        "    command: node\n"
        "    args:\n"
        "      - server.js\n"
        "items:\n"
        "  - name: first\n"
        "    - nested\n"
        "    enabled: true\n"
        "  - name: second\n"
    )
    assert data["mcpServers"]["local"] == {"command": "node", "args": ["server.js"]}
    assert data["items"][0]["_items"] == ["nested"]
    assert data["items"][0]["enabled"] is True
    assert data["items"][1] == {"name": "second"}


def test_yaml_depth_cache_and_partial_results(tmp_path, monkeypatch):
    deep = "".join(" " * i + f"k{i}:\n" for i in range(120)) + " " * 120 + "end: value\n"
    warnings = []
    parsers.parse_simple_yaml(deep, warnings)
    assert warnings

    monkeypatch.setattr(parsers, "_MAX_YAML_LINES", 3)
    p = write(tmp_path, "server.yaml", "mcpServers:\n  a:\n    command: a\nother: value\n")
    parsers._clear_parse_cache()
    artifact = parsers.parse_file(p)
    assert artifact is not None and artifact.partial

    calls = []
    original = parsers._parse_file_uncached

    def counted(path, raw_text=None):
        calls.append(path)
        return original(path, raw_text)

    monkeypatch.setattr(parsers, "_parse_file_uncached", counted)
    q = write(tmp_path, "cached.yaml", "mcpServers:\n  svc:\n    command: first\n")
    monkeypatch.setattr(parsers, "_MAX_YAML_LINES", 100)
    first = parsers.parse_file(q)
    second = parsers.parse_file(q)
    assert len(calls) == 1
    assert first == second and first is not second
    q.write_text("mcpServers:\n  svc:\n    command: changed\n", encoding="utf-8")
    third = parsers.parse_file(q)
    assert len(calls) == 2
    assert third.servers[0].command == "changed"


@pytest.mark.parametrize("source", [
    "from a2a.server.agent_execution import AgentExecutor\nAgentExecutor(agent=a)\n",
    "class AgentExecutor: pass\nAgentExecutor(agent=a)\n",
    "from langgraph.prebuilt import ToolNode\nsearch = ToolNode([])\nsearch.invoke({})\n",
    "from langchain_core.tools import tool\nimport langgraph\n@tool\ndef lookup(x): return x\nlookup.invoke({})\n",
    "from local_runner import Runner\nRunner.run(a, 'hello')\n",
    "from langgraph.graph import StateGraph\nbuilder=StateGraph(dict)\ngraph=builder.compile()\n"
    "app=graph.with_config(config={'recursion_limit': 10})\napp.invoke({})\n",
    "from langgraph.graph import StateGraph\napp=StateGraph(dict).compile()\n"
    "config={}\nconfig['recursion_limit']=10\napp.invoke({}, config=config)\n",
])
def test_opt010_resolves_receiver_types_and_graph_limits(tmp_path, source):
    write(tmp_path, "app.py", source)
    assert not hits(scan_optimization(tmp_path), "OPT010")


def test_opt010_defaults_aliases_and_test_context(tmp_path):
    source = (
        "from langgraph.prebuilt import create_react_agent as make_graph\n"
        "from langchain.agents import AgentExecutor as Executor\n"
        "from agents import Runner as R\n"
        "runner_graph = make_graph(model, tools)\n"
        "runner_graph.invoke({})\n"
        "Executor(agent=a, tools=[])\n"
        "R.run(a, 'hello')\n"
    )
    write(tmp_path / "prod", "app.py", source)
    prod = scan_optimization(tmp_path / "prod")
    found = hits(prod, "OPT010")
    assert len(found) == 3
    assert {f.metadata["framework_default_limit"] for f in found} == {25, 15, 10}
    assert all(f.metadata["savings_kind"] == "runtime-cap" for f in found)
    assert all(f.metadata["estimated_tokens_saved_per_turn"] == 0 for f in found)
    assert summarize_optimization_impact(found)["runtime_cap_findings"] == 3

    write(tmp_path / "suite", "tests/test_app.py",
          "from autogen import AssistantAgent\na=AssistantAgent(name='a')\na.initiate_chat(b)\n")
    tested = hits(scan_optimization(tmp_path / "suite"), "OPT010")
    assert len(tested) == 1
    assert tested[0].severity == Severity.INFO


PARAGRAPH = (
    "Review every proposed change carefully, preserve the public interface, and run the complete "
    "verification suite before integrating changes into the shared development branch for deployment. "
    "Record the outcome for the maintainers."
)


def test_opt006_counts_only_coloaded_instructions(tmp_path):
    write(tmp_path, "AGENTS.md", PARAGRAPH + "\n")
    write(tmp_path, "service/AGENTS.md", PARAGRAPH + "\n")
    write(tmp_path, "one/SKILL.md", PARAGRAPH + "\n")
    citation = (
        "Citation: Example Author, Another Author, and Third Author (2025). A study of instruction "
        "loading in software agents. International Journal of Software Engineering, volume 12, pages 1-20."
    )
    write(tmp_path, "two/SKILL.md", citation + "\n\n" + PARAGRAPH + "\n")
    write(tmp_path, "three/CLAUDE.md", "Different content.\n")
    write(tmp_path, "four/SKILL.md", citation + "\n")
    found = hits(scan_optimization(tmp_path), "OPT006")
    active = [f for f in found if f.metadata.get("co_loaded")]
    informational = [f for f in found if not f.metadata.get("co_loaded")]
    assert [f.target for f in active] == ["service/AGENTS.md"]
    assert informational and all(
        f.severity == Severity.INFO and f.metadata["estimated_tokens_saved_per_turn"] == 0
        for f in informational
    )
    assert not any("Citation:" in f.evidence for f in found)


def test_opt006_independent_skills_and_explicit_imports(tmp_path):
    write(tmp_path, "a/SKILL.md", PARAGRAPH + "\n")
    write(tmp_path, "b/SKILL.md", PARAGRAPH + "\n")
    result = scan_optimization(tmp_path)
    assert len(hits(result, "OPT006")) == 1
    assert summarize_optimization_impact(hits(result, "OPT006"))["estimated_tokens_saved_per_turn"] == 0

    other = tmp_path.parent / (tmp_path.name + "-imports")
    write(other, "CLAUDE.md", PARAGRAPH + "\n\n@shared/SKILL.md\n")
    write(other, "shared/SKILL.md", PARAGRAPH + "\n")
    found = hits(scan_optimization(other), "OPT006")
    assert len(found) == 1 and found[0].metadata["co_loaded"]


def test_opt004_skill_savings_are_conditional(tmp_path):
    content = "Follow the documented procedure when this workflow is requested. " * 300
    write(tmp_path, "skills/demo/SKILL.md", content)
    write(tmp_path, "AGENTS.md", "Use clear names. " * 1200)
    result = scan_optimization(tmp_path)
    by_file = {f.target: f for f in hits(result, "OPT004")}
    skill = by_file["skills/demo/SKILL.md"]
    always = by_file["AGENTS.md"]
    assert skill.metadata["load_mode"] == "on-demand"
    assert skill.metadata["estimated_tokens_saved_per_turn"] == 0
    assert skill.metadata["estimated_conditional_tokens_saved"] > 0
    assert "when activated" in skill.message
    assert always.metadata["estimated_tokens_saved_per_turn"] > 0
    assert summarize_optimization_impact(result.findings)["estimated_conditional_tokens_saved"] == (
        skill.metadata["estimated_conditional_tokens_saved"]
    )


@pytest.mark.parametrize("source,name,count", [
    ("for c in response.iter_content(chunk_size=8192):\n    pass\n", "download.py", 0),
    ("docs=db.search(query='x', top_k=100)\n", "store.py", 0),
    ("db.delete(top_k=100)\nllm.invoke('remove')\n", "delete.py", 0),
    ("docs=db.similarity_search(query='x', top_k=100)\n", "tests/test_search.py", 0),
    ("docs=db.similarity_search(query='x', top_k=100)\nanswer=llm.invoke(docs)\n", "rag.py", 1),
    ("splitter=RecursiveCharacterTextSplitter(chunk_size=4000)\n", "split.py", 1),
    ("retriever=db.as_retriever(search_kwargs={'k': 40})\n", "retrieve.py", 1),
])
def test_opt014_requires_retrieval_context(tmp_path, source, name, count):
    write(tmp_path, name, source)
    found = hits(scan_optimization(tmp_path), "OPT014")
    assert len(found) == count


def test_llms017_accepts_optional_bracketed_labels(tmp_path):
    write(tmp_path, "llms.txt",
          "# Project\n\n> Summary\n\n## Docs\n\n"
          "- [One](https://example.com/one): description\n"
          "- [Two](https://example.com/two) [OSS]: description\n"
          "- [Three](https://example.com/three) [OSS] [Beta]: description\n"
          "- [Four](https://example.com/four) description\n")
    found = hits(scan_llms(tmp_path), "LLMS017")
    assert len(found) == 1
    assert "Four" in found[0].message
    assert found[0].severity == Severity.INFO


@pytest.mark.parametrize("manager", ["pnpm", "npm", "yarn"])
def test_dep008_ancestor_workspace_lockfiles(tmp_path, manager):
    (tmp_path / ".git").mkdir()
    root = {"name": "root", "private": True}
    if manager == "pnpm":
        write(tmp_path, "pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n  - '!packages/excluded'\n")
        write(tmp_path, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies: {}\n\n  packages/a:\n    dependencies: {}\n")
    else:
        root["workspaces"] = ["packages/*", "!packages/excluded"]
        if manager == "npm":
            write(tmp_path, "package-lock.json", json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "packages/a": {"dependencies": {"left-pad": "1.3.0"}},
                    "node_modules/left-pad": {"version": "1.3.0"},
                },
            }))
        else:
            write(tmp_path, "yarn.lock", '# yarn lockfile v1\n\nleft-pad@1.3.0:\n  version "1.3.0"\n')
    write(tmp_path, "package.json", json.dumps(root))
    manifest = json.dumps({"name": "a", "dependencies": {"left-pad": "1.3.0"}})
    write(tmp_path, "packages/a/package.json", manifest)
    write(tmp_path, "packages/excluded/package.json", manifest)
    write(tmp_path, "standalone/package.json", manifest)
    found = {f.target for f in hits(scan_deps(tmp_path), "DEP008")}
    assert found == {"packages/excluded/package.json", "standalone/package.json"}


def test_verbose_mcp_descriptions_in_tests_are_informational(tmp_path):
    data = json.dumps({"tools": [{
        "name": "lookup",
        "description": "Look up a record and return its details. " * 12,
        "inputSchema": {"type": "object", "properties": {}},
    }]})
    active, _ = scan_mcp_json(tmp_path / "tools.json", "tools.json", data)
    test, _ = scan_mcp_json(tmp_path / "__tests__" / "tools.json", "__tests__/tools.json", data)
    a = [f for f in active if f.rule_id == "OPT-MCP-002"]
    b = [f for f in test if f.rule_id == "OPT-MCP-002"]
    assert len(a) == len(b) == 1
    assert a[0].metadata.get("estimated_reclaimable_tokens", 0) > 0
    assert b[0].severity == Severity.INFO
    assert not b[0].metadata.get("estimated_reclaimable_tokens", 0)


def test_skill_install_continuations_prose_and_schema():
    findings = []
    text = (
        "pip install \\\n  alpha==1.0 \\\n  beta==2.0\n"
        "pip install \\\n  gamma\n"
        "The pip install is described in this paragraph.\n"
        '{"$schema": "https://raw.githubusercontent.com/example/project/main/schema.json"}\n'
        "curl https://raw.githubusercontent.com/example/project/main/install.sh\n"
    )
    _scan_text_lines(text, "SKILL.md", findings)
    ids = [f for f in findings if f.rule_id == "SKL006"]
    messages = [f.message for f in ids]
    assert not any("alpha" in m or "beta" in m for m in messages)
    assert any("gamma" in m and f.line == 4 for f, m in zip(ids, messages))
    assert sum("raw.githubusercontent.com" in m for m in messages) == 1
    assert not any("'is'" in m for m in messages)


def test_cost_rule_resolves_llm_clients(tmp_path):
    source = (
        "from openai import OpenAI as Client\n"
        "from elasticsearch import Elasticsearch\n"
        "es=Elasticsearch()\n"
        "es.indices.create(index='x')\n"
        "es.responses_config.create()\n"
        "sdk=Client()\n"
        "sdk.chat.completions.create(model='m', messages=[])\n"
        "client=Elasticsearch()\n"
        "client.messages.create(index='x')\n"
    )
    found = [f for f in scanner_cost._check_python_ast("app.py", source) if f.rule_id == "OPT-COST-004"]
    assert len(found) == 1
    assert "sdk.chat.completions.create" in found[0].message

    js = (
        "import OpenAI from 'openai';\n"
        "openai.responses_config.create({model: 'm'})\n"
        "elasticsearch.messages.create({index: 'x'})\n"
        "openai.chat.completions.create({model: 'm'})\n"
    )
    js_found = [f for f in scanner_cost._check_ts_js_source("app.ts", js) if f.rule_id == "OPT-COST-004"]
    assert len(js_found) == 1

    write(tmp_path, "tests/test_llm.py", source)
    tested = hits(scan_optimize(tmp_path), "OPT-COST-004")
    assert len(tested) == 1 and tested[0].severity == Severity.INFO


def test_a2a_delegation_requires_executable_calls(tmp_path):
    p = tmp_path / "agent.py"
    ignored = (
        '"""Document a handoff(agent) transition."""\n'
        "# delegate_to(agent)\n"
        "label = 'handoff'\n"
        "from framework import delegate_to\n"
    )
    assert not [f for f in scan_a2a_efficiency(p, ignored, "agent.py") if f.rule_id == "OPT-A2A-002"]
    active = "def run(agent):\n    return delegate_to(agent)\n"
    assert [f for f in scan_a2a_efficiency(p, active, "agent.py") if f.rule_id == "OPT-A2A-002"]
    guarded = "def run(agent):\n    max_turns = 3\n    return delegate_to(agent)\n"
    assert not [f for f in scan_a2a_efficiency(p, guarded, "agent.py") if f.rule_id == "OPT-A2A-002"]
    js = tmp_path / "agent.ts"
    assert not [f for f in scan_a2a_efficiency(js, '// handoff(a)\nconst s = "delegate_to(a)";\n', "agent.ts")
                if f.rule_id == "OPT-A2A-002"]
    assert [f for f in scan_a2a_efficiency(js, "await handoff(agent);\n", "agent.ts")
            if f.rule_id == "OPT-A2A-002"]


def test_health_fetch_ignores_method_definitions(tmp_path):
    path = tmp_path / "worker.ts"
    text = (
        "export default {\n"
        "  async fetch(request, env, ctx) {\n"
        "    return new Response('ok');\n"
        "  },\n"
        "};\n"
        "function fetch(input) { return input; }\n"
        "const outgoing = fetch('https://example.com');\n"
        "// mcp\n"
    )
    found = [f for f in scan_health_file(path, "worker.ts", text) if f.rule_id == "OPT-HEALTH-002"]
    assert [f.line for f in found] == [7]


def test_unpinned_actions_are_reported_once(tmp_path):
    (tmp_path / ".git").mkdir()
    write(tmp_path, ".github/workflows/ci.yml",
          "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
          "      - uses: example/action@v1\n")
    result = scan_auto(tmp_path)
    combined = [f for f in result.findings if f.rule_id in ("CI001", "INF001")]
    assert len(combined) == 1
    assert combined[0].rule_id == "CI001"
    assert combined[0].metadata["aliases"] == ["INF001"]


def test_license_inherits_nearest_ancestor_for_examples(tmp_path):
    write(tmp_path, "LICENSE", "MIT License\n\nCopyright (c) Example\n")
    write(tmp_path, "suite/LICENSE.md", "MIT License\n")
    manifest = json.dumps({"name": "demo", "version": "1.0.0"})
    write(tmp_path, "suite/examples/demo/package.json", manifest)
    write(tmp_path, "service/package.json", manifest)
    found = {f.target: f for f in hits(scan_license(tmp_path), "LIC009")}
    example = found["suite/examples/demo/package.json"]
    assert example.severity == Severity.INFO
    assert example.metadata["inherited_license"] == "suite/LICENSE.md"
    assert found["service/package.json"].severity != Severity.INFO


def test_skill_references_distinguish_examples_and_bundled_links(tmp_path):
    q = chr(96)
    text = (
        f"- Configuration is stored in {q}.claude/mcp.json{q}.\n"
        f"- **File:** The workflow path (e.g., {q}.github/workflows/review.yml{q})\n"
        f"- Examples: {q}references/sample.md{q}\n"
        "- Read [the guide](references/missing.md), for example before starting.\n"
        f"- Run {q}scripts/required.py{q}.\n"
    )
    skill = write(tmp_path, "SKILL.md", text)
    found = check_referenced_file_integrity(tmp_path, skill, text)
    messages = [f.message for f in found if f.rule_id == "SKL036"]
    assert len(messages) == 2
    assert any("references/missing.md" in m for m in messages)
    assert any("scripts/required.py" in m for m in messages)


def test_prompt_stop_rule_only_for_autonomous_workflows(tmp_path):
    coding = "Use descriptive names and keep functions small throughout the codebase. " * 40
    autonomous = coding + "\nThis autonomous agent repeats until the task is complete. Work autonomously."
    p = write(tmp_path, "skills/demo/SKILL.md", coding)
    found, _ = scanner_prompt.scan_prompt_file(p, "skills/demo/SKILL.md", coding, scan_root=tmp_path)
    assert not [f for f in found if f.rule_id == "OPT-PROMPT-004"]

    p.write_text(autonomous, encoding="utf-8")
    found, _ = scanner_prompt.scan_prompt_file(p, "skills/demo/SKILL.md", autonomous, scan_root=tmp_path)
    selected = [f for f in found if f.rule_id == "OPT-PROMPT-004"]
    assert len(selected) == 1 and selected[0].severity == "low"

    write(tmp_path, "AGENTS.md", "Stop and ask the user if an operation fails.\n")
    found, _ = scanner_prompt.scan_prompt_file(p, "skills/demo/SKILL.md", autonomous, scan_root=tmp_path)
    assert not [f for f in found if f.rule_id == "OPT-PROMPT-004"]


def test_auth_parser_diagnostics_and_json_variants(tmp_path):
    write(tmp_path, "array.json", json.dumps([{"keys": []}]))
    write(tmp_path, ".vscode/settings.json", '{\n // editor settings\n "token_endpoint": "https://example.com/token",\n}\n')
    write(tmp_path, ".oxlintrc.json", '{\n // lint settings\n "token_endpoint": "https://example.com/token",\n}\n')
    write(tmp_path, "broken.json", '{"keys": [}')
    write(tmp_path, "strict.json", '{\n // comment\n "keys": []\n}\n')
    result = scan_mcp_auth(tmp_path)
    assert len(result.errors) == 2
    assert any(e.startswith("broken.json: MCP auth JSON parser:") for e in result.errors)
    assert any(e.startswith("strict.json: MCP auth JSON parser:") for e in result.errors)
    assert all(str(tmp_path) not in e for e in result.errors)


def test_repeated_and_cyclic_receiver_resolution_is_bounded(tmp_path):
    lines = ["from openai import OpenAI", "from langgraph.graph import StateGraph"]
    for i in range(12):
        lines.append(f"v{i} = unknown_{i}")
    for i in range(11):
        lines.append(f"v{i} = v{i + 1}")
        lines.append(f"v{i} = choose(v{i}, v{i + 1})")
    lines += [
        "client = OpenAI()",
        "alias = client",
        "alias.chat.completions.create(model='m', messages=[])",
        "factory = OpenAI",
        "indirect = factory()",
    ]
    for i in range(30):
        lines.append("v0.chat.completions.create(model='m', messages=[])")
    source = "\n".join(lines)
    script = (
        "import sys; from remmap.scanners._agent_optimize import scanner_cost; "
        "fs=scanner_cost._check_python_ast('app.py', sys.stdin.read()); "
        "print([f.message for f in fs if f.rule_id == 'OPT-COST-004'])"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], input=source, text=True,
        capture_output=True, timeout=10, check=True,
    )
    assert "alias.chat.completions.create" in result.stdout

    write(tmp_path, "agent.py", "\n".join([
        "from langgraph.graph import StateGraph",
        "graph = StateGraph(dict)",
        "other = graph",
        "graph = other",
        "config = {}",
        "config['recursion_limit'] = 10",
        "limited = StateGraph(dict).compile().with_config(config)",
        "limited.invoke({})",
        "unbounded = StateGraph(dict).compile()",
        "unbounded.invoke({})",
    ]))
    found = hits(scan_optimization(tmp_path), "OPT010")
    assert all(f.line != 8 for f in found)
    assert any(f.line == 10 for f in found)

    write(tmp_path, "client.py", "from openai import OpenAI as Factory\n")
    alias_source = "from openai import ChatOpenAI as Model\nmodel = Model(model='m')\n"
    from_alias = scanner_cost._check_python_ast("client.py", alias_source)
    direct = scanner_cost._check_python_ast("client.py", "from openai import ChatOpenAI\nmodel = ChatOpenAI(model='m')\n")
    assert len(from_alias) == len(direct)
