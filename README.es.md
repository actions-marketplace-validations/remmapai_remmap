# RemMap

Idiomas: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · **Español** · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md)

> Esta es una traducción del README en inglés. En caso de discrepancia, prevalece el [README en inglés](README.md).

**Una CLI de seguridad unificada para IA, MCP, agentes, modelos de ML y Snowflake.**

RemMap es un escáner de línea de comandos de código abierto para la seguridad de agentes de IA, MCP y la cadena de suministro de software. No tiene dependencias en tiempo de ejecución y requiere Python 3.10 o posterior. Los resultados se pueden exportar en formato SARIF 2.1.0 o como hallazgos de seguridad OCSF 1.3.0, y cada regla está etiquetada con el OWASP Agentic Top 10 (`ASI01`–`ASI10`) y el OWASP MCP Top 10 (`MCP01`–`MCP10`).

## Inicio rápido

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

## Configuración en 30 segundos

```bash
pip install remmap
remmap init
```

`remmap init` inspecciona el repositorio y escribe una configuración mínima en la que las versiones están fijadas:

- **Repositorios de GitHub**: escribe `.github/workflows/remmap.yml`, que ejecuta la acción de GitHub de RemMap fijada al SHA completo del commit de la versión, sube el SARIF al análisis de código de GitHub y utiliza credenciales de checkout de solo lectura.
- **Repositorios de GitLab**: añade un `include` del componente de CI/CD de GitLab de RemMap, fijado a la versión publicada. Un archivo `.gitlab-ci.yml` existente se extiende, nunca se reemplaza.
- **pre-commit**: añade una entrada `remmap-scan` a `.pre-commit-config.yaml`.

Use `remmap init --dry-run` para previsualizar cada cambio sin escribir archivos. Ejecutar `remmap init` de nuevo no cambia nada, y los archivos existentes nunca se sobrescriben a menos que pase `--force`. Añada `--integrations` para registrar también el hook Stop de Claude Code y el servidor MCP de remmap.

### Insignia del README

`remmap badge` escanea el repositorio e imprime los datos de la insignia y fragmentos de README para ese repositorio. La insignia es opcional y refleja únicamente el resultado del análisis del repositorio que la genera.

## Comandos de escaneo

| Comando | Qué verifica |
| :--- | :--- |
| `remmap scan <path>` | Ejecuta cada escáner de seguridad aplicable en una sola pasada |
| `remmap mcp <path>` | Configuraciones de MCP: OAuth/PKCE, Origin/CORS, SSRF, envenenamiento de herramientas y rug pulls |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md` y `.cursorrules`: inyección de prompts y exfiltración de datos |
| `remmap deps <path>` | Manifiestos, lockfiles y configuraciones de registro de npm, Python, Rust y Go |
| `remmap model <path>` | Archivos de modelos: opcodes de pickle, SafeTensors, GGUF, ONNX, Keras y configuraciones de Hugging Face |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS y configuraciones de red |
| `remmap rules` | Lista todas las reglas integradas con sus mapeos de OWASP y CWE |

Cada escáner admite `--format text|json|jsonl|sarif|ocsf` y `--fail-on critical|high|medium|low|none`. Para adoptar RemMap en un repositorio existente sin corregir todos los hallazgos antiguos de una vez, escriba una línea base con `remmap scan . --write-baseline .remmap-baseline.json` y luego ejecute CI con `--baseline .remmap-baseline.json` para que solo se reporten los hallazgos nuevos.

## Uso con agentes de IA y clientes MCP

RemMap incluye un servidor MCP stdio que no requiere clave de API. Ejecútelo dentro de Claude Desktop, Claude Code, Cursor, VS Code o Codex:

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

El servidor expone herramientas compactas como `scan_repo`, `audit_site`, `map_framework` y `triage_advisory`. `audit_site` verifica solo URLs públicas y bloquea SSRF, IPs privadas y localhost.

RemMap también incluye Agent Skills en `skills/`. Le indican a un agente de programación cómo ejecutar la CLI, interpretar los hallazgos y proponer correcciones. Instálelos con:

```bash
npx skills add remmapai/remmap
```

## Enlaces

- Sitio web: https://remmap.com
- Guía de configuración: https://remmap.com/guides/set-up-remmap-in-your-repository
- Investigación: https://remmap.com/research
- Código fuente: https://github.com/remmapai/remmap
- Extensión de VS Code: https://github.com/remmapai/remmap-vscode
- Detalles de instalación: docs/INSTALL.md

## Licencia

MIT
