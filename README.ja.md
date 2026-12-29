# RemMap

言語: [English](README.md) · [简体中文](README.zh-CN.md) · **日本語** · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md)

> この文書は英語版 README の翻訳です。内容に相違がある場合は、[英語版 README](README.md) が優先されます。

**AI、MCP、エージェント、MLモデル、Snowflake向けの統合セキュリティCLI。**

RemMapは、AIエージェント、MCP、ソフトウェアサプライチェーンのセキュリティをスキャンするためのオープンソースのコマンドラインツールです。ランタイム依存関係はゼロであり、Python 3.10以降が必要です。結果はSARIF 2.1.0またはOCSF 1.3.0 Security Findingsとしてエクスポートでき、すべてのルールにはOWASP Agentic Top 10 (`ASI01`–`ASI10`) およびOWASP MCP Top 10 (`MCP01`–`MCP10`) がタグ付けされています。

## クイックスタート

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

## 30秒でセットアップ

```bash
pip install remmap
remmap init
```

`remmap init` はリポジトリを解析し、バージョンが固定された最小限のセットアップを書き込みます。

- **GitHubリポジトリ**: リリースの完全なコミットSHAに固定されたRemMap GitHub Actionを実行し、SARIFをGitHub コードスキャニングにアップロードし、読み取り専用のチェックアウト資格情報を使用する `.github/workflows/remmap.yml` を書き込みます。
- **GitLabリポジトリ**: リリースバージョンに固定されたRemMap GitLab CI/CDコンポーネントの `include` を追加します。既存の `.gitlab-ci.yml` は拡張され、上書きされることはありません。
- **pre-commit**: `.pre-commit-config.yaml` に `remmap-scan` エントリを追加します。

`remmap init --dry-run` を使用すると、ファイルを書き込まずにすべての変更をプレビューできます。`remmap init` を再度実行しても何も変更されず、既存のファイルは `--force` を指定しない限り上書きされません。`--integrations` を追加すると、Claude Code Stopフックとremmap MCPサーバーも登録されます。

### READMEバッジ

`remmap badge` はリポジトリをスキャンし、そのリポジトリのバッジデータとREADMEスニペットを出力します。バッジは任意で利用でき、生成したリポジトリ自身のスキャン結果のみを示します。

## スキャンコマンド

| コマンド | 確認内容 |
| :--- | :--- |
| `remmap scan <path>` | 適用可能なすべてのセキュリティスキャナーを1パスで実行します |
| `remmap mcp <path>` | MCP設定: OAuth/PKCE、Origin/CORS、SSRF、ツールポイズニング、ラグプル（rug pull） |
| `remmap skill <path>` | `SKILL.md`、`AGENTS.md`、`CLAUDE.md`、`.cursorrules`: プロンプトインジェクションとデータ漏洩 |
| `remmap deps <path>` | npm、Python、Rust、Goのマニフェスト、ロックファイル、レジストリ設定 |
| `remmap model <path>` | モデルファイル: pickleオペコード、SafeTensors、GGUF、ONNX、Keras、Hugging Face設定 |
| `remmap infra <path>` | GitHub Actions、Kubernetes、Terraform、Dockerfile、TLS、ネットワーク設定 |
| `remmap rules` | OWASPおよびCWEマッピング付きのすべての組み込みルールを一覧表示します |

すべてのスキャナーは `--format text|json|jsonl|sarif|ocsf` および `--fail-on critical|high|medium|low|none` をサポートしています。既存のリポジトリでRemMapを導入する際、古い検出結果を一度に修正せずに済むよう、`remmap scan . --write-baseline .remmap-baseline.json` でベースラインを作成し、CIでは `--baseline .remmap-baseline.json` を使用して、新しい検出結果のみが報告されるように設定できます。

## AIエージェントおよびMCPクライアントとの連携

RemMapには、APIキーを必要としないstdio MCPサーバーが含まれています。Claude Desktop、Claude Code、Cursor、VS Code、Codex内で実行できます。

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

サーバーは、`scan_repo`、`audit_site`、`map_framework`、`triage_advisory` などのコンパクトなツールを公開します。`audit_site` はパブリックURLのみをチェックし、SSRF、プライベートIP、localhostをブロックします。

RemMapには、`skills/` にAgent Skillsも同梱されています。これらは、コーディングエージェントがCLIを実行し、検出結果を解釈し、修正を提案する方法を指示します。以下のコマンドでインストールできます。

```bash
npx skills add remmapai/remmap
```

## リンク

- ウェブサイト: https://remmap.com
- セットアップガイド: https://remmap.com/guides/set-up-remmap-in-your-repository
- リサーチ: https://remmap.com/research
- ソースコード: https://github.com/remmapai/remmap
- VS Code拡張機能: https://github.com/remmapai/remmap-vscode
- インストール詳細: docs/INSTALL.md

## ライセンス

MIT
