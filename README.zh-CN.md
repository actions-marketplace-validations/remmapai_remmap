# RemMap

语言: [English](README.md) · **简体中文** · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md)

> 本文为英文 README 的译文，仅供参考。如有出入，以[英文 README](README.md)为准。

**面向 AI、MCP、智能体、机器学习模型及 Snowflake 的统一安全 CLI。**

RemMap 是一款用于 AI 智能体、MCP 及软件供应链安全的开源命令行扫描器。它没有运行时依赖，要求 Python 版本为 3.10 或更高。扫描结果可导出为 SARIF 2.1.0 或 OCSF 1.3.0 安全发现格式，且每条规则均标记了 OWASP Agentic Top 10（`ASI01`–`ASI10`）和 OWASP MCP Top 10（`MCP01`–`MCP10`）。

## 快速开始

```bash
# Install from PyPI (or run without installing, using uvx)
pip install remmap
# or
uvx remmap scan .

# Standalone binary (macOS/Linux, no Python required)
curl -fsSL https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.sh | bash

# Auto-discover AI agents, MCP configs & skills
remmap scan --agents

# Run with Docker (multi-arch: linux/amd64, linux/arm64)
docker run --rm -v "$PWD:/workspace" ghcr.io/remmapai/remmap scan /workspace
```

## 30 秒完成配置

```bash
pip install remmap
remmap init
```

`remmap init` 会检查代码仓库并生成一个最小化配置，其中版本均已锁定：

- **GitHub 仓库**：生成 `.github/workflows/remmap.yml`，该文件运行锁定到发布版本完整 commit SHA 的 RemMap GitHub Action，将 SARIF 上传至 GitHub 代码扫描，并使用只读 checkout 凭证。
- **GitLab 仓库**：添加对 RemMap GitLab CI/CD 组件的 `include`，并锁定到发布版本。现有的 `.gitlab-ci.yml` 会被扩展，而不会被替换。
- **pre-commit**：在 `.pre-commit-config.yaml` 中添加 `remmap-scan` 条目。

使用 `remmap init --dry-run` 可在不写入文件的情况下预览所有更改。再次运行 `remmap init` 不会产生任何变更，且除非传入 `--force`，否则现有文件永远不会被覆盖。添加 `--integrations` 参数可同时注册 Claude Code Stop 钩子和 remmap MCP 服务器。

### README 徽章

`remmap badge` 会扫描仓库并输出该仓库的徽章数据及 README 片段。徽章为可选功能，仅反映生成它的仓库自身的扫描结果。

## 扫描命令

| 命令 | 检查内容 |
| :--- | :--- |
| `remmap scan <path>` | 一次性运行所有适用的安全扫描器 |
| `remmap mcp <path>` | MCP 配置：OAuth/PKCE、Origin/CORS、SSRF、工具投毒及 rug pull |
| `remmap skill <path>` | `SKILL.md`、`AGENTS.md`、`CLAUDE.md` 及 `.cursorrules`：提示注入与数据外泄 |
| `remmap deps <path>` | npm、Python、Rust 及 Go 的清单文件、锁文件及注册表配置 |
| `remmap model <path>` | 模型文件：pickle 操作码、SafeTensors、GGUF、ONNX、Keras 及 Hugging Face 配置 |
| `remmap infra <path>` | GitHub Actions、Kubernetes、Terraform、Dockerfile、TLS 及网络配置 |
| `remmap rules` | 列出所有内置规则及其 OWASP 和 CWE 映射 |

所有扫描器均支持 `--format text|json|jsonl|sarif|ocsf` 和 `--fail-on critical|high|medium|low|none`。若要在现有仓库中引入 RemMap 而无需一次性修复所有旧发现，可使用 `remmap scan . --write-baseline .remmap-baseline.json` 生成基线，然后在 CI 中运行 `--baseline .remmap-baseline.json`，以便仅报告新发现。

## 与 AI 智能体及 MCP 客户端配合使用

RemMap 内置了一个无需 API 密钥的 stdio MCP 服务器。可在 Claude Desktop、Claude Code、Cursor、VS Code 或 Codex 中运行：

```json
{
  "mcpServers": {
    "remmap": {
      "type": "stdio",
      "command": "remmap",
      "args": ["mcp"]
    }
  }
}
```

该服务器暴露了 `scan_repo`、`audit_site`、`map_framework` 和 `triage_advisory` 等精简工具。`audit_site` 仅检查公共 URL，并阻止 SSRF、私有 IP 及 localhost。

RemMap 还在 `skills/` 目录中提供了 Agent Skills。它们指导编码智能体如何运行 CLI、解读发现并提出修复建议。使用以下命令安装：

```bash
npx skills add remmapai/remmap
```

## 链接

- 网站：https://remmap.com
- 配置指南：https://remmap.com/guides/set-up-remmap-in-your-repository
- 研究：https://remmap.com/research
- 源代码：https://github.com/remmapai/remmap
- VS Code 扩展：https://github.com/remmapai/remmap-vscode
- 安装详情：docs/INSTALL.md

## 许可证

MIT
