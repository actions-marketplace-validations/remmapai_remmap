import json

import pytest

from remmap.rules import RULES
from remmap.scanners.a2a import scan_a2a
from remmap.scanners.auto import scan_auto
from remmap.scanners.gateway import scan_gateway
from remmap.scanners.model import scan_model
from remmap.scanners.optimization import scan_optimization

SCANNERS = {"A2A030": scan_a2a, "GWY007": scan_gateway, "MDL043": scan_model, "OPT028": scan_optimization}

POSITIVE = [
    ("A2A030", "agent.py", "from google.adk.code_executors import UnsafeLocalCodeExecutor\nexecutor = UnsafeLocalCodeExecutor()\n"),
    ("A2A030", "agent.py", "from google.adk import code_executors as ce\nexecutor = ce.UnsafeLocalCodeExecutor(timeout_seconds=10)\n"),
    ("A2A030", "agent.py", "import google.adk.code_executors\nexecutor = google.adk.code_executors.UnsafeLocalCodeExecutor()\n"),
    ("A2A030", "agent.py", "from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor as Local\nexecutor = Local(work_dir='work')\n"),
    ("A2A030", "agent.py", "from langchain_experimental.tools import PythonREPLTool\ntool = PythonREPLTool()\n"),
    ("A2A030", "agent.ts", "import { UnsafeLocalCodeExecutor as Local } from '@google/adk';\nconst executor = new Local();\n"),
    ("A2A030", "agent.js", "import * as adk from '@google/adk';\nconst executor = new adk.UnsafeLocalCodeExecutor();\n"),
    ("GWY007", "proxy.yaml", "model_list: []\ngeneral_settings:\n  allow_requests_on_db_unavailable: true\n"),
    ("GWY007", "proxy.yml", "general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\n  allow_requests_on_db_unavailable: 'true' # temporary\n"),
    ("GWY007", "proxy.yaml", "general_settings: {allow_requests_on_db_unavailable: true}\n"),
    ("GWY007", "proxy.json", json.dumps({"general_settings": {"allow_requests_on_db_unavailable": True}})),
    ("GWY007", "configmap.yaml", "kind: ConfigMap\ndata:\n  config.yaml: |\n    litellm_settings:\n      drop_params: true\n    general_settings:\n      allow_requests_on_db_unavailable: true\n"),
    ("MDL043", "Dockerfile", "FROM ollama/ollama\nENV OLLAMA_ORIGINS=*\n"),
    ("MDL043", "serve.sh", 'OLLAMA_ORIGINS="https://app.example.com,*" ollama serve\n'),
    ("MDL043", "compose.yaml", "services:\n  ollama:\n    environment:\n      - OLLAMA_ORIGINS=*\n"),
    ("MDL043", "compose.yml", "services:\n  ollama:\n    environment:\n      OLLAMA_ORIGINS: 'https://*'\n"),
    ("MDL043", "deployment.yaml", "env:\n  - name: OLLAMA_ORIGINS\n    value: '*'\n"),
    ("MDL043", ".env", "OLLAMA_ORIGINS=*\n"),
    ("MDL043", "serve.py", "import os\nos.environ['OLLAMA_ORIGINS'] = '*'\n"),
    ("MDL043", "serve.py", "env = {'OLLAMA_ORIGINS': '*'}\n"),
    ("OPT028", "serve.py", "from vllm import LLM\nllm = LLM(model='model', enable_prefix_caching=False)\n"),
    ("OPT028", "serve.py", "import vllm as v\nargs = v.EngineArgs(model='model', enable_prefix_caching=False)\n"),
    ("OPT028", "serve.py", "import subprocess\nsubprocess.run(['vllm', 'serve', 'model', '--no-enable-prefix-caching'])\n"),
    ("OPT028", "serve.sh", "vllm serve model \\\n  --no-enable-prefix-caching\n"),
    ("OPT028", "Dockerfile", 'FROM vllm/vllm-openai\nCMD ["--model", "model", "--no-enable-prefix-caching"]\n'),
    ("OPT028", "deployment.yaml", "image: vllm/vllm-openai\nargs:\n  - --no-enable-prefix-caching\n"),
    ("OPT028", "vllm.json", json.dumps({"engine": "vllm", "enable_prefix_caching": False})),
]

NEGATIVE = [
    ("A2A030", "agent.py", "from google.adk.code_executors import ContainerCodeExecutor\nexecutor = ContainerCodeExecutor()\n"),
    ("A2A030", "agent.py", "from custom_sandbox import UnsafeLocalCodeExecutor\nexecutor = UnsafeLocalCodeExecutor()\n"),
    ("A2A030", "agent.py", "from google.adk.code_executors import UnsafeLocalCodeExecutor\n# UnsafeLocalCodeExecutor()\ntext = 'UnsafeLocalCodeExecutor()'\n"),
    ("A2A030", "agent.py", "from google.adk.code_executors import UnsafeLocalCodeExecutor\ndef check(x):\n    return isinstance(x, UnsafeLocalCodeExecutor)\n"),
    ("A2A030", "agent.ts", "import { UnsafeLocalCodeExecutor } from '@google/adk';\n// new UnsafeLocalCodeExecutor();\nconst x = 'new UnsafeLocalCodeExecutor()';\n"),
    ("A2A030", "agent.ts", "import { UnsafeLocalCodeExecutor } from './sandbox';\nconst x = new UnsafeLocalCodeExecutor();\n"),
    ("A2A030", "agent.py", "def broken(:\n"),
    ("GWY007", "proxy.yaml", "general_settings:\n  allow_requests_on_db_unavailable: false\n"),
    ("GWY007", "proxy.yaml", "general_settings:\n  # allow_requests_on_db_unavailable: true\n  master_key: os.environ/LITELLM_MASTER_KEY\n"),
    ("GWY007", "proxy.yaml", "other:\n  allow_requests_on_db_unavailable: true\n"),
    ("GWY007", "proxy.yaml", "general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\nother:\n  allow_requests_on_db_unavailable: true\n"),
    ("GWY007", "proxy.yaml", "general_settings:\n  nested:\n    allow_requests_on_db_unavailable: true\n"),
    ("GWY007", "proxy.json", json.dumps({"general_settings": {"allow_requests_on_db_unavailable": False}})),
    ("GWY007", "proxy.yaml", "general_settings: {allow_requests_on_db_unavailable: false}\n"),
    ("MDL043", "Dockerfile", "FROM ollama/ollama\nENV OLLAMA_ORIGINS=https://app.example.com\n"),
    ("MDL043", "serve.sh", "OLLAMA_ORIGINS=chrome-extension://*,moz-extension://* ollama serve\n"),
    ("MDL043", "serve.sh", "# OLLAMA_ORIGINS=*\necho 'OLLAMA_ORIGINS=*'\n"),
    ("MDL043", "deployment.yaml", "env:\n  - name: OLLAMA_ORIGINS\n    valueFrom:\n      secretKeyRef:\n        name: origins\n        key: value\n  - name: OTHER\n    value: '*'\n"),
    ("MDL043", "serve.py", "import os\nvalue = os.environ.get('OLLAMA_ORIGINS', '')\n"),
    ("MDL043", "serve.py", "description = \"OLLAMA_ORIGINS=*\"\n"),
    ("MDL043", "serve.sh", 'OLLAMA_ORIGINS="$ALLOWED_ORIGINS" ollama serve\n'),
    ("OPT028", "serve.py", "from vllm import LLM\nllm = LLM(model='model', enable_prefix_caching=True)\n"),
    ("OPT028", "serve.py", "from other import LLM\n# vllm\nllm = LLM(model='model', enable_prefix_caching=False)\n"),
    ("OPT028", "serve.sh", "# vllm serve model --no-enable-prefix-caching\nvllm serve model --enable-prefix-caching\n"),
    ("OPT028", "serve.sh", "vllm serve model --no-enable-prefix-caching=false\n"),
    ("OPT028", "settings.yaml", "engine: other\nenable_prefix_caching: false\n"),
    ("OPT028", "serve.py", "from vllm import LLM\n# LLM(enable_prefix_caching=False)\n"),
    ("OPT028", "serve.py", "from vllm import LLM\nllm = LLM(model='model', enable_prefix_caching=cached)\n"),
]


def write(root, name, content):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


@pytest.mark.parametrize("rule,name,content", POSITIVE)
def test_agent_runtime_positive(tmp_path, rule, name, content):
    write(tmp_path, name, content)
    direct = [f for f in SCANNERS[rule](tmp_path).findings if f.rule_id == rule]
    assert len(direct) == 1, direct
    auto = scan_auto(tmp_path, allowed_scanners={"optimization"}) if rule == "OPT028" else scan_auto(tmp_path)
    assert len([f for f in auto.findings if f.rule_id == rule]) == 1


@pytest.mark.parametrize("rule,name,content", NEGATIVE)
def test_agent_runtime_negative(tmp_path, rule, name, content):
    write(tmp_path, name, content)
    assert not [f for f in SCANNERS[rule](tmp_path).findings if f.rule_id == rule]


@pytest.mark.parametrize("rule,name,content", [POSITIVE[0], POSITIVE[7], POSITIVE[12], POSITIVE[20]])
def test_agent_runtime_exclusions_and_modules(tmp_path, rule, name, content):
    for directory in ("tests", "examples", "fixtures"):
        write(tmp_path / directory, name, content)
    assert not [f for f in SCANNERS[rule](tmp_path).findings if f.rule_id == rule]
    write(tmp_path, name, content)
    module = RULES[rule].scanner
    assert len([f for f in scan_auto(tmp_path, allowed_scanners={module}).findings if f.rule_id == rule]) == 1
    assert not [f for f in scan_auto(tmp_path, allowed_scanners={"mcp"}).findings if f.rule_id == rule]
    assert RULES[rule].remediation
