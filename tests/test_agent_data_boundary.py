"""Positive and negative coverage for MCP036, MCP037, MCP038, and OPT023."""

from pathlib import Path

import pytest

from remmap.rules import RULES
from remmap.scanners.auto import scan_auto
from remmap.scanners.mcp import scan_mcp
from remmap.scanners.optimization import scan_optimization

PY = "from mcp.server.fastmcp import FastMCP\nimport subprocess, httpx, sys, logging\nmcp = FastMCP('demo')\n\n"
JS = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { execSync } from 'node:child_process';\n\n"
MEM = "import httpx\nfrom mem0 import Memory\nmemory = Memory()\n\n"


def scan(root: Path, filename: str, source: str, rule: str):
    p = root / filename
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(source, encoding="utf-8")
    result = scan_optimization(root) if rule.startswith("OPT") else scan_auto(root)
    return [f for f in result.findings if f.rule_id == rule]


def pytool(body: str) -> str:
    return PY + "@mcp.tool()\ndef tool(url: str):\n" + "".join("    " + line + "\n" for line in body.splitlines())


def jstool(body: str) -> str:
    return JS + "async function tool(url) {\n" + body + "\n}\n"


BT = chr(96)
TEMPLATE = "const result = execSync('git status');\nconst message = " + BT + "failed: " + "$" + "{result.stderr}" + BT + ";\nreturn message;"

POSITIVE = [
    ("MCP036", "server.py", pytool("result = subprocess.run(['git', 'fetch'], capture_output=True, text=True)\nreturn f'Git failed: {result.stderr}'")),
    ("MCP036", "server.py", pytool("result = subprocess.run(['git', 'fetch'], capture_output=True)\nerror = result.stderr.decode()\nraise ToolError(error)")),
    ("MCP036", "server.py", pytool("try:\n    fetch()\nexcept GitCommandError as exc:\n    raise ToolError(str(exc))")),
    ("MCP036", "server.ts", jstool("try { execSync('git fetch'); } catch (err) {\n return { content: [{ type: 'text', text: String(err.stderr) }], isError: true };\n}")),
    ("MCP036", "server.js", jstool(TEMPLATE)),
    ("MCP037", "server.py", PY + "def refresh(refresh_token):\n payload = {'grant_type': 'refresh_token', 'refresh_token': refresh_token}\n return httpx.post('https://auth.example.com/token', data=payload, follow_redirects=True)\n"),
    ("MCP037", "server.py", PY + "import requests\ndef exchange(secret):\n return requests.post('https://auth.example.com/token', json={'client_secret': secret}, allow_redirects=True)\n"),
    ("MCP037", "server.ts", JS + "async function refresh(refresh_token) {\n return await fetch('https://auth.example.com/token', {\n method: 'POST',\n redirect: 'follow',\n body: JSON.stringify({ grant_type: 'refresh_token', refresh_token }),\n });\n}\n"),
    ("MCP037", "server.js", JS + "async function refresh(secret) {\n return axios.post('https://auth.example.com/token', { client_secret: secret }, { maxRedirects: 5 });\n}\n"),
    ("MCP038", "agent.py", MEM + "def remember(url):\n response = httpx.get(url)\n memory.add(response.text, user_id='u')\n"),
    ("MCP038", "agent.py", MEM + "async def remember(session):\n result = await session.call_tool('read_page', {})\n memory.add([{'role': 'user', 'content': str(result.content)}])\n"),
    ("MCP038", "agent.ts", JS + "async function remember(memory, url) {\n const response = await fetch(url);\n const text = await response.text();\n await memory.add(text);\n}\n"),
    ("OPT023", "agent.py", "def ask(client):\n return client.chat.completions.create(model='m', messages=[{'role': 'user', 'content': 'What is the current date?'}])\n"),
    ("OPT023", "agent.py", "def ask(client, text):\n prompt = f'Count the number of words in the following text:\\n{text}'\n return client.responses.create(model='m', input=prompt)\n"),
    ("OPT023", "agent.py", "def ask(client, word):\n return client.messages.create(model='m', messages=[{'role': 'user', 'content': 'Reverse the following string: ' + word}])\n"),
    ("OPT023", "agent.ts", "const x = client.chat.completions.create({model:'m', messages:[{role:'user', content:'Extract the hostname from the following URL: https://example.com/a'}]});\n"),
    ("OPT023", "agent.js", "const prompt = 'Count the characters in this text: hello';\nconst x = generateText({ model, prompt });\n"),
]

NEGATIVE = [
    ("MCP036", "server.py", pytool("result = subprocess.run(['git', 'fetch'], capture_output=True, text=True)\nlogging.error(result.stderr)\nreturn 'Git operation failed'")),
    ("MCP036", "server.py", pytool("result = subprocess.run(['git', 'fetch'], capture_output=True, text=True)\nreturn redact_url(result.stderr)")),
    ("MCP036", "server.py", pytool("result = subprocess.run(['git', 'fetch'], capture_output=True, text=True)\nreturn 'failed' if result.stderr else 'ok'")),
    ("MCP036", "server.py", pytool("print('diagnostic', file=sys.stderr)\nreturn sys.stderr")),
    ("MCP036", "server.py", "import subprocess\ndef tool():\n result = subprocess.run(['ls'], capture_output=True)\n return result.stderr\n"),
    ("MCP036", "server.ts", jstool("const result = execSync('git status');\nconsole.error(result.stderr);\nreturn redactSecrets(result.stderr);")),
    ("MCP036", "server.ts", jstool("// return result.stderr;\nreturn 'result.stderr';")),
    ("MCP037", "server.py", PY + "def refresh(token):\n return httpx.post('https://auth.example.com/token', data={'refresh_token': token}, follow_redirects=False)\n"),
    ("MCP037", "server.py", PY + "def metadata():\n return httpx.post('https://auth.example.com/check', json={'query': 'status'}, follow_redirects=True)\n"),
    ("MCP037", "server.py", PY + "def refresh():\n return httpx.post('https://auth.example.com/token', data={'refresh_token': ''}, follow_redirects=True)\n"),
    ("MCP037", "server.ts", JS + "async function refresh(refresh_token) {\n return fetch('https://auth.example.com/token', {method:'POST', redirect:'error', body:JSON.stringify({refresh_token})});\n}\n"),
    ("MCP037", "server.ts", JS + "async function query() {\n return fetch('https://api.example.com', {method:'POST', redirect:'follow', body:JSON.stringify({query:'status'})});\n}\n"),
    ("MCP038", "agent.py", MEM + "def remember(url):\n response = httpx.get(url)\n memory.add(sanitize_memory_content(response.text), user_id='u')\n"),
    ("MCP038", "agent.py", MEM + "def remember(url):\n response = httpx.get(url)\n memory.add(response.text, user_id='u', metadata={'trusted': False})\n"),
    ("MCP038", "agent.py", MEM + "def remember(preference, cache, url):\n memory.add(preference, user_id='u')\n cache.add(httpx.get(url).text)\n memory.add(str(httpx.get(url).status_code))\n"),
    ("MCP038", "agent.ts", JS + "async function remember(memory, url) {\n const response = await fetch(url);\n const text = sanitize(await response.text());\n await memory.add(text);\n}\n"),
    ("OPT023", "agent.py", "def ask(client):\n return client.chat.completions.create(model='m', messages=[{'role':'user','content':'Explain how to count the number of words in a document.'}])\n"),
    ("OPT023", "agent.py", "def ask(client):\n return client.responses.create(model='m', input='What is the current date?', tools=[{'type':'function','name':'clock'}])\n"),
    ("OPT023", "agent.py", "def ask(client):\n return client.responses.create(model='m', input='Write a paragraph of about 100 words about the ocean.')\n"),
    ("OPT023", "agent.py", "def ask(client):\n return database.create(prompt='Count the characters in this text: hello')\n"),
    ("OPT023", "agent.ts", "const x = client.responses.create({model:'m', prompt:'Summarize this document and count its words.'});\n"),
    ("OPT023", "agent.js", "// generateText({model, prompt:'What is the current date?'});\nconst x = 1;\n"),
]


@pytest.mark.parametrize("rule", ["MCP036", "MCP037", "MCP038", "OPT023"])
def test_boundary_rules_registered(rule):
    expected = "optimization" if rule == "OPT023" else "mcp"
    assert RULES[rule].scanner == expected
    assert RULES[rule].description and RULES[rule].remediation


@pytest.mark.parametrize("rule,filename,source", POSITIVE)
def test_boundary_positive(tmp_path, rule, filename, source):
    found = scan(tmp_path, filename, source, rule)
    assert len(found) == 1, found
    if not rule.startswith("OPT"):
        direct = [f for f in scan_mcp(tmp_path).findings if f.rule_id == rule]
        assert len(direct) == 1, direct


@pytest.mark.parametrize("rule,filename,source", NEGATIVE)
def test_boundary_negative(tmp_path, rule, filename, source):
    assert not scan(tmp_path, filename, source, rule)


@pytest.mark.parametrize("rule,filename,source", [POSITIVE[0], POSITIVE[5], POSITIVE[9], POSITIVE[12]])
def test_boundary_skips_test_directories(tmp_path, rule, filename, source):
    assert not scan(tmp_path, "tests/" + filename, source, rule)


def test_credential_is_not_copied_into_finding(tmp_path):
    source = PY + "def refresh():\n return httpx.post('https://auth.example.com/token', data={'refresh_token':'example-sensitive-value'}, follow_redirects=True)\n"
    found = scan(tmp_path, "server.py", source, "MCP037")
    assert len(found) == 1
    assert "example-sensitive-value" not in repr(found)
