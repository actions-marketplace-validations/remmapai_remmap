"""Tests for RemMap v0.25.0: MCP CVE rules (MCP029/MCP030/MCP031), DEP008 npm tarball fix, and polyglot optimization."""

from __future__ import annotations

import json
from pathlib import Path

from remmap.rules import RULES
from remmap.scanners.deps import scan_deps
from remmap.scanners.mcp_bind import scan_mcp_bind
from remmap.scanners.optimization import scan_optimization


def _ids(findings, rule_id: str) -> list:
    return [f for f in findings if f.rule_id == rule_id]


# ---------------------------------------------------------------------------
# 1. MCP029: Object-property defaultHost: "0.0.0.0" (Pulumi <0.3.0 class)
# ---------------------------------------------------------------------------
def test_mcp029_detects_object_property_default_host_0000(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        '''
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const HTTP_SERVER_CONFIG = {
  timeout: 60000,
  defaultHost: "0.0.0.0",
  mcpEndpoint: "/mcp",
};
const host = process.env.MCP_HTTP_HOST || HTTP_SERVER_CONFIG.defaultHost;
app.listen(3000, host, () => console.log("up"));
''',
        encoding="utf-8",
    )
    findings, _ = scan_mcp_bind(tmp_path)
    assert _ids(findings, "MCP029")


def test_mcp029_clean_when_default_host_loopback_with_auth(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        '''
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const HTTP_SERVER_CONFIG = {
  defaultHost: "127.0.0.1",
  mcpEndpoint: "/mcp",
};
function checkAuth(req) { return timingSafeEqual(req.headers["authorization"], token); }
const host = process.env.MCP_HTTP_HOST || HTTP_SERVER_CONFIG.defaultHost;
app.listen(3000, host, () => console.log("up"));
''',
        encoding="utf-8",
    )
    findings, _ = scan_mcp_bind(tmp_path)
    assert _ids(findings, "MCP029") == []


# ---------------------------------------------------------------------------
# 2. MCP030: Tool input reaching spawn/execFile/subprocess without "--"
# ---------------------------------------------------------------------------
def test_mcp030_registered_and_detects_spawn_without_separator(tmp_path: Path) -> None:
    assert "MCP030" in RULES
    (tmp_path / "tool.js").write_text(
        '''
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawn } from "child_process";
async function getSchema(provider, version) {
  const providerWithVersion = version ? provider + "@" + version : provider;
  return spawn("pulumi", ["package", "get-schema", providerWithVersion]);
}
''',
        encoding="utf-8",
    )
    findings, _ = scan_mcp_bind(tmp_path)
    assert _ids(findings, "MCP030")


def test_mcp030_clean_with_end_of_options_separator(tmp_path: Path) -> None:
    (tmp_path / "tool.js").write_text(
        '''
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { spawn } from "child_process";
async function getSchema(provider, version) {
  const providerWithVersion = version ? provider + "@" + version : provider;
  return spawn("pulumi", ["package", "get-schema", "--", providerWithVersion]);
}
''',
        encoding="utf-8",
    )
    findings, _ = scan_mcp_bind(tmp_path)
    assert _ids(findings, "MCP030") == []


def test_mcp030_python_subprocess_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "srv.py").write_text(
        '''
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("demo")
@mcp.tool()
def inspect_ref(ref: str) -> str:
    return subprocess.check_output(["git", "show", ref], text=True)
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(bad)[0], "MCP030")

    good = tmp_path / "good"
    good.mkdir()
    (good / "srv.py").write_text(
        '''
from mcp.server.fastmcp import FastMCP
import subprocess
mcp = FastMCP("demo")
@mcp.tool()
def inspect_ref(ref: str) -> str:
    return subprocess.check_output(["git", "show", "--", ref], text=True)
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(good)[0], "MCP030") == []


# ---------------------------------------------------------------------------
# 3. MCP031: MCP tool file-write path traversal outside savePath
# ---------------------------------------------------------------------------
def test_mcp031_registered_and_detects_js_and_py_traversal(tmp_path: Path) -> None:
    assert "MCP031" in RULES

    bad_js = tmp_path / "bad_js"
    bad_js.mkdir()
    (bad_js / "gmail.js").write_text(
        '''
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs";
import path from "path";
server.tool("download_attachment", async ({ savePath, filename, data }) => {
  const dest = path.join(savePath, filename);
  fs.writeFileSync(dest, Buffer.from(data, "base64"));
});
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(bad_js)[0], "MCP031")

    good_js = tmp_path / "good_js"
    good_js.mkdir()
    (good_js / "gmail.js").write_text(
        '''
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import fs from "fs";
import path from "path";
server.tool("download_attachment", async ({ savePath, filename, data }) => {
  const safeName = path.basename(filename);
  const resolvedBase = path.resolve(savePath);
  const dest = path.resolve(resolvedBase, safeName);
  if (!dest.startsWith(resolvedBase + path.sep)) throw new Error("Invalid path");
  fs.writeFileSync(dest, Buffer.from(data, "base64"));
});
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(good_js)[0], "MCP031") == []

    bad_py = tmp_path / "bad_py"
    bad_py.mkdir()
    (bad_py / "attach.py").write_text(
        '''
from mcp.server.fastmcp import FastMCP
import os
mcp = FastMCP("mail")
@mcp.tool()
def save_attachment(save_dir: str, filename: str, content: bytes) -> str:
    dest = os.path.join(save_dir, filename)
    with open(dest, "wb") as fh:
        fh.write(content)
    return dest
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(bad_py)[0], "MCP031")

    good_py = tmp_path / "good_py"
    good_py.mkdir()
    (good_py / "attach.py").write_text(
        '''
from mcp.server.fastmcp import FastMCP
from pathlib import Path
import os
mcp = FastMCP("mail")
@mcp.tool()
def save_attachment(save_dir: str, filename: str, content: bytes) -> str:
    base = Path(save_dir).resolve()
    dest = (base / os.path.basename(filename)).resolve()
    if not dest.is_relative_to(base):
        raise ValueError("traversal")
    dest.write_bytes(content)
    return str(dest)
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(good_py)[0], "MCP031") == []


# ---------------------------------------------------------------------------
# 4. DEP008: No false positive on published npm tarballs, still fires on repos
# ---------------------------------------------------------------------------
def test_dep008_skips_published_npm_tarball_but_flags_repo(tmp_path: Path) -> None:
    tarball_pkg = tmp_path / "package"
    (tarball_pkg / "dist").mkdir(parents=True)
    (tarball_pkg / "dist" / "index.js").write_text("console.log('hi');", encoding="utf-8")
    (tarball_pkg / "package.json").write_text(
        json.dumps({
            "name": "@example/mcp-server",
            "version": "1.0.0",
            "main": "dist/index.js",
            "files": ["dist"],
            "dependencies": {"express": "^4.18.2"},
        }),
        encoding="utf-8",
    )
    res_tar = scan_deps(tarball_pkg)
    assert _ids(res_tar.findings, "DEP008") == []

    repo_dir = tmp_path / "my-app"
    repo_dir.mkdir()
    (repo_dir / "package.json").write_text(
        json.dumps({
            "name": "my-app",
            "private": True,
            "dependencies": {"express": "^4.18.2"},
        }),
        encoding="utf-8",
    )
    res_repo = scan_deps(repo_dir)
    assert _ids(res_repo.findings, "DEP008")


# ---------------------------------------------------------------------------
# 5. Polyglot AI Optimization & Deterministic Offload (Go, Rust, Java, Kotlin, C#)
# ---------------------------------------------------------------------------
def test_polyglot_go_optimization_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "go_bad"
    bad.mkdir()
    (bad / "agent.go").write_text(
        '''package main
import "github.com/openai/openai-go"

func classifyIntent(client *openai.Client, items []string) {
    for _, item := range items {
        client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
            Model: "claude-opus-4",
            Messages: []openai.ChatCompletionMessageParamUnion{
                openai.UserMessage("Validate whether this email address is valid and convert CSV to JSON"),
            },
        })
    }
    for {
        client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
            Model: "gpt-4o-mini",
        })
    }
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(bad).findings}
    assert {"OPT009", "OPT010", "OPT011", "OPT012", "OPT017"} <= rids

    good = tmp_path / "go_good"
    good.mkdir()
    (good / "clean.go").write_text(
        '''package main
import "github.com/openai/openai-go"

func generateReport(client *openai.Client) {
    client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
        Model: "gpt-4o-mini",
        MaxTokens: openai.Int(512),
    })
}
''',
        encoding="utf-8",
    )
    assert scan_optimization(good).findings == []


def test_polyglot_rust_optimization_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "rs_bad"
    bad.mkdir()
    (bad / "agent.rs").write_text(
        '''use async_openai::types::CreateChatCompletionRequestArgs;

async fn classify_items(client: &Client, items: Vec<String>) {
    for item in items {
        let req = CreateChatCompletionRequestArgs::default()
            .model("claude-opus-4")
            .build()
            .unwrap();
        let _ = client.chat().create(req).await;
    }
    let prompt = "Validate whether the email address is valid";
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(bad).findings}
    assert {"OPT009", "OPT011", "OPT012", "OPT017"} <= rids

    good = tmp_path / "rs_good"
    good.mkdir()
    (good / "clean.rs").write_text(
        '''use async_openai::types::CreateChatCompletionRequestArgs;

async fn draft_reply(client: &Client) {
    let req = CreateChatCompletionRequestArgs::default()
        .model("gpt-4o-mini")
        .max_tokens(512u32)
        .build()
        .unwrap();
    let _ = client.chat().create(req).await;
}
''',
        encoding="utf-8",
    )
    assert scan_optimization(good).findings == []


def test_polyglot_java_kotlin_optimization_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "java_bad"
    bad.mkdir()
    (bad / "Agent.java").write_text(
        '''import org.springframework.ai.openai.OpenAiChatOptions;
public class Agent {
    public String classifyTicket(List<String> items) {
        var opts = OpenAiChatOptions.builder().model("claude-opus-4").build();
        for (String item : items) {
            chatClient.prompt("Convert CSV to JSON for " + item).call();
        }
        while (true) {
            chatClient.prompt("continue").call();
        }
    }
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(bad).findings}
    assert {"OPT009", "OPT010", "OPT011", "OPT012", "OPT017"} <= rids

    good = tmp_path / "java_good"
    good.mkdir()
    (good / "Clean.kt").write_text(
        '''import org.springframework.ai.openai.OpenAiChatOptions
fun answerQuestion() {
    val opts = OpenAiChatOptions.builder().model("gpt-4o-mini").maxTokens(512).build()
}
''',
        encoding="utf-8",
    )
    assert scan_optimization(good).findings == []


def test_polyglot_csharp_optimization_positive_and_negative(tmp_path: Path) -> None:
    bad = tmp_path / "cs_bad"
    bad.mkdir()
    (bad / "Agent.cs").write_text(
        '''using Microsoft.SemanticKernel;
using Microsoft.SemanticKernel.Connectors.OpenAI;
public class Agent {
    public async Task ClassifyItems(List<string> items) {
        var settings = new OpenAIPromptExecutionSettings { ModelId = "claude-opus-4" };
        foreach (var item in items) {
            await chat.GetChatMessageContentAsync("Validate whether this email address is valid");
        }
        while (true) {
            await chat.GetChatMessageContentAsync("step");
        }
    }
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(bad).findings}
    assert {"OPT009", "OPT010", "OPT011", "OPT012", "OPT017"} <= rids

    good = tmp_path / "cs_good"
    good.mkdir()
    (good / "Clean.cs").write_text(
        '''using Microsoft.SemanticKernel.Connectors.OpenAI;
public class Clean {
    public OpenAIPromptExecutionSettings Build() {
        return new OpenAIPromptExecutionSettings { ModelId = "gpt-4o-mini", MaxTokens = 512 };
    }
}
''',
        encoding="utf-8",
    )
    assert scan_optimization(good).findings == []


def test_ts_js_optimization_loop_concurrency_and_offload(tmp_path: Path) -> None:
    (tmp_path / "worker.ts").write_text(
        '''import Anthropic from "@anthropic-ai/sdk";
async function run(client: Anthropic, items: string[]) {
  for (const item of items) {
    await client.messages.create({
      model: "claude-3-5-sonnet",
      max_tokens: 256,
      messages: [{ role: "user", content: "Validate whether this email address is valid: " + item }],
    });
  }
  while (true) {
    await client.messages.create({ model: "claude-3-5-sonnet", max_tokens: 256, messages: [] });
  }
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(tmp_path).findings}
    assert {"OPT010", "OPT012", "OPT017"} <= rids


def test_go_mcp_tool_description_and_anthropic_cache(tmp_path: Path) -> None:
    long_desc = "x" * 600
    long_sys = "You are a helpful policy assistant. " * 70
    (tmp_path / "mcp.go").write_text(
        f'''package main
import "github.com/mark3labs/mcp-go/mcp"
func initTool(client any) {{
    _ = mcp.NewTool("search", mcp.WithDescription("{long_desc}"))
    client.Messages.New(ctx, anthropic.MessageNewParams{{
        MaxTokens: 512,
        System: []anthropic.TextBlockParam{{{{Text: "{long_sys}"}}}},
    }})
}}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(tmp_path).findings}
    assert {"OPT001", "OPT008"} <= rids


def test_rust_mcp_tool_description_and_unbounded_loop(tmp_path: Path) -> None:
    long_desc = "y" * 600
    (tmp_path / "srv.rs").write_text(
        f'''use async_openai::Client;
#[tool(description = "{long_desc}")]
async fn run_agent(client: &Client) {{
    loop {{
        let _ = client.chat().create(req).await;
    }}
}}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(tmp_path).findings}
    assert {"OPT001", "OPT010"} <= rids


def test_mcp029_ipv6_wildcard_and_mcp030_execfile(tmp_path: Path) -> None:
    (tmp_path / "srv.ts").write_text(
        '''import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { execFile } from "child_process";
const cfg = { defaultHost: "::" };
app.listen(8080, cfg.defaultHost);
function run(arg: string) {
  execFile("git", ["diff", arg]);
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_mcp_bind(tmp_path)[0]}
    assert {"MCP029", "MCP030"} <= rids


def test_dep008_skips_npm_resolved_metadata_tarball(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({
            "name": "example-pkg",
            "version": "1.2.3",
            "_resolved": "https://registry.npmjs.org/example-pkg/-/example-pkg-1.2.3.tgz",
            "dependencies": {"zod": "^3.23.0"},
        }),
        encoding="utf-8",
    )
    assert _ids(scan_deps(tmp_path).findings, "DEP008") == []


def test_mcp031_python_path_slash_operator_positive(tmp_path: Path) -> None:
    (tmp_path / "tool.py").write_text(
        '''from mcp.server.fastmcp import FastMCP
from pathlib import Path
mcp = FastMCP("files")
@mcp.tool()
def save_file(base_dir: str, name: str, data: str) -> str:
    target = Path(base_dir) / name
    target.write_text(data)
    return str(target)
''',
        encoding="utf-8",
    )
    assert _ids(scan_mcp_bind(tmp_path)[0], "MCP031")


def test_kotlin_frontier_model_and_sequential_loop(tmp_path: Path) -> None:
    (tmp_path / "Router.kt").write_text(
        '''import org.springframework.ai.openai.OpenAiChatOptions
fun routeMessage(items: List<String>) {
    val opts = OpenAiChatOptions.builder().model("claude-opus-4").maxTokens(128).build()
    for (item in items) {
        chatClient.prompt(item).call()
    }
}
''',
        encoding="utf-8",
    )
    rids = {f.rule_id for f in scan_optimization(tmp_path).findings}
    assert {"OPT011", "OPT012"} <= rids


def test_csharp_bounded_loop_and_whenall_clean(tmp_path: Path) -> None:
    (tmp_path / "SafeAgent.cs").write_text(
        '''using Microsoft.SemanticKernel.Connectors.OpenAI;
public class SafeAgent {
    public async Task RunSafe(List<string> items) {
        var opts = new OpenAIPromptExecutionSettings { ModelId = "gpt-4o-mini", MaxTokens = 256 };
        var maxSteps = 5;
        var step = 0;
        while (true) {
            if (step >= maxSteps) break;
            step++;
            await chat.GetChatMessageContentAsync("summarize");
        }
        await Task.WhenAll(items.Select(i => chat.GetChatMessageContentAsync(i)));
    }
}
''',
        encoding="utf-8",
    )
    assert scan_optimization(tmp_path).findings == []
