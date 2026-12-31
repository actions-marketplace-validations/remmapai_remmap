"""Positive and negative coverage for MCP039, MDL042, OPT024, and OPT025."""

import json
from pathlib import Path

import pytest

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.model import scan_model
from remmap.scanners.optimization import scan_optimization

LC = "from langchain_community.vectorstores import FAISS\n"
VL = "from vllm import EngineArgs\n"
JS = "import OpenAI from 'openai';\n"


def scan(root: Path, filename: str, source: str, rule: str):
    p = root / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(source, encoding="utf-8")
    result = scan_optimization(root) if rule.startswith("OPT") else scan_auto(root)
    return [f for f in result.findings if f.rule_id == rule]


def py_prompt(prompt):
    return f"def ask(client):\n    return client.responses.create(model='m', input={prompt!r})\n"


def js_prompt(prompt):
    return JS + "const prompt = " + json.dumps(prompt) + ";\nconst x = generateText({model, prompt});\n"


POSITIVE = [
    ("MCP039", "index.py", LC + "db = FAISS.load_local('index', embeddings, allow_dangerous_deserialization=True)\n"),
    ("MCP039", "index.py", "from langchain.llms.loading import load_llm\nlm = load_llm('saved', allow_dangerous_deserialization=True)\n"),
    ("MCP039", "index.py", LC + "async def load(e):\n    enabled = True\n    return await FAISS.aload_local('index', e, allow_dangerous_deserialization=enabled)\n"),
    ("MCP039", "index.py", LC + "opts = {'allow_dangerous_deserialization': True}\ndb = FAISS.load_local('index', embeddings, **opts)\n"),
    ("MDL042", "serve.sh", "#!/bin/sh\nvllm serve org/model \\\n  --trust-request-chat-template\n"),
    ("MDL042", "Dockerfile", 'FROM vllm/vllm-openai\nCMD ["--model", "org/model", "--trust-request-chat-template"]\n'),
    ("MDL042", "deploy.yaml", "image: vllm/vllm-openai\ntrust_request_chat_template: true\n"),
    ("MDL042", "deploy.yaml", "spec:\n  image: vllm/vllm-openai\n  args:\n    - --trust-request-chat-template=true\n"),
    ("MDL042", "serve.py", VL + "args = EngineArgs(model='org/model', trust_request_chat_template=True)\n"),
    ("MDL042", "serve.py", "import subprocess\nsubprocess.run(['vllm', 'serve', 'org/model', '--trust-request-chat-template'])\n"),
    ("OPT024", "agent.py", py_prompt("Check whether this string is a palindrome: racecar")),
    ("OPT024", "agent.py", py_prompt("Is 2024 a leap year?")),
    ("OPT024", "agent.py", "def ask(client, name):\n    return client.chat.completions.create(model='m', messages=[{'role':'user','content':f'Extract the file extension from this path: {name}'}])\n"),
    ("OPT024", "agent.ts", js_prompt("Determine if this word is a palindrome: level")),
    ("OPT024", "agent.js", js_prompt("Extract the file extension from this filename: report.pdf")),
    ("OPT025", "embed.py", "def run(client):\n    return client.embeddings.create(model='m', input=['alpha', 'beta', 'alpha'])\n"),
    ("OPT025", "embed.py", "def run(embeddings):\n    docs = ['private sample', 'private sample']\n    return embeddings.embed_documents(docs)\n"),
    ("OPT025", "embed.py", "import ollama\nasync def run():\n    return ollama.embed(model='m', input=('one', 'one'))\n"),
    ("OPT025", "embed.ts", JS + "await client.embeddings.create({model:'m', input:['alpha', 'alpha']});\n"),
    ("OPT025", "embed.js", "const docs = ['alpha', 'beta', 'alpha'];\nawait embeddings.embedDocuments(docs);\n"),
    ("OPT025", "embed.mjs", "await embedMany({model, values:['one', 'one']});\n"),
]

NEGATIVE = [
    ("MCP039", "index.py", LC + "db = FAISS.load_local('index', embeddings, allow_dangerous_deserialization=False)\n"),
    ("MCP039", "index.py", LC + "db = FAISS.load_local('index', embeddings)\n"),
    ("MCP039", "index.py", LC + "# db = FAISS.load_local('index', embeddings, allow_dangerous_deserialization=True)\nnote = 'FAISS.load_local(index, allow_dangerous_deserialization=True)'\n"),
    ("MCP039", "index.py", "db = Custom.load_local('index', embeddings, allow_dangerous_deserialization=True)\n"),
    ("MCP039", "index.py", LC + "def load_local(path, allow_dangerous_deserialization=True):\n    return path\n"),
    ("MCP039", "index.py", LC + "def load(allowed):\n    return FAISS.load_local('index', embeddings, allow_dangerous_deserialization=allowed)\n"),
    ("MDL042", "serve.sh", "vllm serve org/model --chat-template fixed.jinja\n# vllm serve org/model --trust-request-chat-template\n"),
    ("MDL042", "serve.sh", "vllm serve org/model --trust-request-chat-template=false\nvllm serve org/model # --trust-request-chat-template\n"),
    ("MDL042", "deploy.yaml", "image: vllm/vllm-openai\ntrust_request_chat_template: false\n"),
    ("MDL042", "serve.py", VL + '"""Never use --trust-request-chat-template."""\nargs = EngineArgs(model="m", trust_request_chat_template=False)\n'),
    ("MDL042", "serve.sh", "other-server --trust-request-chat-template\n"),
    ("MDL042", "serve.sh", "echo 'Do not enable --trust-request-chat-template on vllm'\n"),
    ("OPT024", "agent.py", py_prompt("Explain how to check whether this string is a palindrome.")),
    ("OPT024", "agent.py", py_prompt("Check whether this string is a palindrome and write a poem about it.")),
    ("OPT024", "agent.py", py_prompt("Is 2024 a leap year?\nThen describe its historical events.")),
    ("OPT024", "agent.py", "client.responses.create(model='m', input='Is 2024 a leap year?', tools=[{'type':'function','name':'calendar'}])\n"),
    ("OPT024", "agent.js", "// " + "generateText({model, prompt:'Is 2024 a leap year?'});\n"),
    ("OPT024", "agent.ts", js_prompt("Extract the file extension and summarize the document.")),
    ("OPT024", "agent.py", "database.create(prompt='Is 2024 a leap year?')\n"),
    ("OPT025", "embed.py", "client.embeddings.create(model='m', input=['alpha', 'Alpha', 'alpha '])\n"),
    ("OPT025", "embed.py", "client.embeddings.create(model='m', input=[[1, 2], [1, 2]])\n"),
    ("OPT025", "embed.py", "database.create(input=['alpha', 'alpha'])\n"),
    ("OPT025", "embed.py", "client.embeddings.create(model='m', input='alpha')\n"),
    ("OPT025", "embed.py", "client.embeddings.create(model='m', input=['', '', 'alpha'])\n"),
    ("OPT025", "embed.ts", JS + "await client.embeddings.create({model:'m', input:['alpha', 'beta']});\n"),
    ("OPT025", "embed.js", "const docs=['alpha','alpha'];\ndocs.splice(0,1);\nembeddings.embedDocuments(docs);\n"),
    ("OPT025", "embed.js", "// client.embeddings.create({model:'m', input:['alpha','alpha']});\n"),
    ("OPT025", "embed.js", "client.chat.completions.create({model:'m', input:['alpha','alpha']});\n"),
]


@pytest.mark.parametrize("rule,scanner", [
    ("MCP039", "mcp"), ("MDL042", "model"), ("OPT024", "optimization"), ("OPT025", "optimization"),
])
def test_registered(rule, scanner):
    assert RULES[rule].scanner == scanner
    assert RULES[rule].description and RULES[rule].remediation


@pytest.mark.parametrize("rule,filename,source", POSITIVE)
def test_positive(tmp_path, rule, filename, source):
    found = scan(tmp_path, filename, source, rule)
    assert len(found) == 1, found
    if rule == "MCP039":
        assert len([f for f in scan_mcp(tmp_path).findings if f.rule_id == rule]) == 1
    elif rule == "MDL042":
        assert len([f for f in scan_model(tmp_path).findings if f.rule_id == rule]) == 1
    else:
        assert len([f for f in scan_auto(tmp_path, allowed_scanners={'optimization'}).findings if f.rule_id == rule]) == 1


@pytest.mark.parametrize("rule,filename,source", NEGATIVE)
def test_negative(tmp_path, rule, filename, source):
    assert not scan(tmp_path, filename, source, rule)


@pytest.mark.parametrize("rule,filename,source", [POSITIVE[0], POSITIVE[4], POSITIVE[10], POSITIVE[15]])
def test_excluded_test_directory(tmp_path, rule, filename, source):
    assert not scan(tmp_path, "tests/" + filename, source, rule)


@pytest.mark.parametrize("rule,filename,source", [POSITIVE[0], POSITIVE[6], POSITIVE[15]])
def test_respects_disabled_scanner(tmp_path, rule, filename, source):
    (tmp_path / filename).write_text(source, encoding="utf-8")
    allowed = {"mcp"} if rule == "MDL042" else {"model"}
    assert not [f for f in scan_auto(tmp_path, allowed_scanners=allowed).findings if f.rule_id == rule]


def test_embedding_evidence_does_not_contain_input(tmp_path):
    found = scan(tmp_path, "embed.py", "client.embeddings.create(model='m', input=['private sample', 'private sample'])\n", "OPT025")
    assert len(found) == 1
    assert "private sample" not in repr(found)
