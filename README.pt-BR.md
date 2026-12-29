# RemMap

Idiomas: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · **Português (Brasil)** · [Deutsch](README.de.md)

> Esta é uma tradução do README em inglês. Em caso de divergência, prevalece o [README em inglês](README.md).

**Uma CLI de segurança unificada para IA, MCP, agentes, modelos de ML e Snowflake.**

RemMap é um scanner de linha de comando de código aberto para segurança de agentes de IA, MCP e cadeia de suprimentos de software. Ele possui zero dependências em tempo de execução e requer Python 3.10 ou superior. Os resultados podem ser exportados como SARIF 2.1.0 ou como OCSF 1.3.0 Security Findings, e cada regra é marcada com o OWASP Agentic Top 10 (`ASI01`–`ASI10`) e o OWASP MCP Top 10 (`MCP01`–`MCP10`).

## Início Rápido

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

## Configuração em 30 segundos

```bash
pip install remmap
remmap init
```

`remmap init` inspeciona o repositório e cria uma configuração mínima com versões fixadas:

- **Repositórios GitHub**: cria `.github/workflows/remmap.yml`, que executa a GitHub Action do RemMap fixada no SHA completo do commit da release, faz upload do SARIF para o GitHub code scanning e usa credenciais de checkout somente leitura.
- **Repositórios GitLab**: adiciona um `include` do componente de CI/CD do RemMap no GitLab, fixado na versão da release. Um arquivo `.gitlab-ci.yml` existente é estendido, nunca substituído.
- **pre-commit**: adiciona uma entrada `remmap-scan` em `.pre-commit-config.yaml`.

Use `remmap init --dry-run` para pré-visualizar todas as alterações sem gravar arquivos. Executar `remmap init` novamente não altera nada, e arquivos existentes nunca são sobrescritos, a menos que você passe `--force`. Adicione `--integrations` para também registrar o hook Stop do Claude Code e o servidor MCP do remmap.

### Badge no README

`remmap badge` varre o repositório e imprime os dados do badge e trechos de README para esse repositório. O badge é opcional e reflete apenas o resultado da verificação do próprio repositório que o gera.

## Comandos de varredura

| Comando | O que verifica |
| :--- | :--- |
| `remmap scan <path>` | Executa todos os scanners de segurança aplicáveis em uma única passagem |
| `remmap mcp <path>` | Configs de MCP: OAuth/PKCE, Origin/CORS, SSRF, envenenamento de ferramentas e rug pulls |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md` e `.cursorrules`: injeção de prompt e exfiltração de dados |
| `remmap deps <path>` | Manifestos, lockfiles e configurações de registro de npm, Python, Rust e Go |
| `remmap model <path>` | Arquivos de modelo: opcodes de pickle, SafeTensors, GGUF, ONNX, Keras e configs do Hugging Face |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS e configurações de rede |
| `remmap rules` | Lista todas as regras embutidas com seus mapeamentos OWASP e CWE |

Cada scanner suporta `--format text|json|jsonl|sarif|ocsf` e `--fail-on critical|high|medium|low|none`. Para adotar o RemMap em um repositório existente sem corrigir todos os achados antigos de uma vez, crie uma linha de base com `remmap scan . --write-baseline .remmap-baseline.json` e, em seguida, execute o CI com `--baseline .remmap-baseline.json` para que apenas novos achados sejam relatados.

## Uso com agentes de IA e clientes MCP

O RemMap inclui um servidor MCP stdio que não requer chave de API. Execute-o dentro do Claude Desktop, Claude Code, Cursor, VS Code ou Codex:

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

O servidor expõe ferramentas compactas como `scan_repo`, `audit_site`, `map_framework` e `triage_advisory`. `audit_site` verifica apenas URLs públicas e bloqueia SSRF, IPs privados e localhost.

O RemMap também distribui Agent Skills em `skills/`. Eles informam a um agente de programação como executar a CLI, interpretar achados e propor correções. Instale-os com:

```bash
npx skills add remmapai/remmap
```

## Links

- Site: https://remmap.com
- Guia de configuração: https://remmap.com/guides/set-up-remmap-in-your-repository
- Pesquisa: https://remmap.com/research
- Código-fonte: https://github.com/remmapai/remmap
- Extensão do VS Code: https://github.com/remmapai/remmap-vscode
- Detalhes de instalação: docs/INSTALL.md

## Licença

MIT
