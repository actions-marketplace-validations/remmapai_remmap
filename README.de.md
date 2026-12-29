# RemMap

Sprachen: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · **Deutsch**

> Dies ist eine Übersetzung der englischen README. Bei Abweichungen ist die [englische README](README.md) maßgeblich.

**Ein einheitliches Security-CLI für KI, MCP, Agenten, ML-Modelle und Snowflake.**

RemMap ist ein quelloffener Befehlszeilen-Scanner für die Sicherheit von KI-Agenten, MCP und der Software-Supply-Chain. Er hat keine Laufzeitabhängigkeiten und erfordert Python 3.10 oder höher. Ergebnisse können als SARIF 2.1.0 oder als OCSF 1.3.0 Security Findings exportiert werden. Jede Regel ist mit dem OWASP Agentic Top 10 (`ASI01`–`ASI10`) und dem OWASP MCP Top 10 (`MCP01`–`MCP10`) gekennzeichnet.

## Schnellstart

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

## In 30 Sekunden einrichten

```bash
pip install remmap
remmap init
```

`remmap init` prüft das Repository und schreibt ein minimales Setup, in dem Versionen festgelegt sind:

- **GitHub-Repositories**: Es wird `.github/workflows/remmap.yml` geschrieben, das die RemMap GitHub Action ausführt (gepinnt auf den vollständigen Commit-SHA des Releases), SARIF an GitHub Code Scanning hochlädt und schreibgeschützte Checkout-Credentials verwendet.
- **GitLab-Repositories**: Es wird ein `include` der RemMap GitLab CI/CD-Komponente hinzugefügt, die auf die Release-Version gepinnt ist. Eine vorhandene `.gitlab-ci.yml` wird erweitert, nie ersetzt.
- **pre-commit**: Es wird ein `remmap-scan`-Eintrag zu `.pre-commit-config.yaml` hinzugefügt.

Verwenden Sie `remmap init --dry-run`, um alle Änderungen vorab anzuzeigen, ohne Dateien zu schreiben. Ein erneutes Ausführen von `remmap init` ändert nichts, und vorhandene Dateien werden nie überschrieben, es sei denn, Sie übergeben `--force`. Fügen Sie `--integrations` hinzu, um auch den Claude Code Stop Hook und den remmap MCP-Server zu registrieren.

### README-Badge

`remmap badge` scannt das Repository und gibt Badge-Daten sowie README-Snippets für dieses Repository aus. Das Badge ist optional und zeigt nur das Scan-Ergebnis des Repositorys an, das es erzeugt.

## Scan-Befehle

| Befehl | Was wird geprüft |
| :--- | :--- |
| `remmap scan <path>` | Führt jeden anwendbaren Security-Scanner in einem Durchlauf aus |
| `remmap mcp <path>` | MCP-Konfigurationen: OAuth/PKCE, Origin/CORS, SSRF, Tool-Poisoning und Rug Pulls |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md` und `.cursorrules`: Prompt-Injection und Datenexfiltration |
| `remmap deps <path>` | npm-, Python-, Rust- und Go-Manifeste, Lockfiles und Registry-Konfigurationen |
| `remmap model <path>` | Modelldateien: Pickle-Opcodes, SafeTensors, GGUF, ONNX, Keras und Hugging Face-Konfigurationen |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfiles, TLS und Netzwerk-Konfigurationen |
| `remmap rules` | Listet alle eingebauten Regeln mit ihren OWASP- und CWE-Zuordnungen auf |

Jeder Scanner unterstützt `--format text|json|jsonl|sarif|ocsf` und `--fail-on critical|high|medium|low|none`. Um RemMap in einem bestehenden Repository einzuführen, ohne alle alten Befunde auf einmal zu beheben, schreiben Sie eine Baseline mit `remmap scan . --write-baseline .remmap-baseline.json` und führen Sie CI dann mit `--baseline .remmap-baseline.json` aus, sodass nur neue Befunde gemeldet werden.

## Verwendung mit KI-Agenten und MCP-Clients

RemMap enthält einen stdio-MCP-Server, der keinen API-Key benötigt. Führen Sie ihn in Claude Desktop, Claude Code, Cursor, VS Code oder Codex aus:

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

Der Server stellt kompakte Tools wie `scan_repo`, `audit_site`, `map_framework` und `triage_advisory` bereit. `audit_site` prüft nur öffentliche URLs und blockiert SSRF, private IPs und localhost.

RemMap liefert außerdem Agent Skills in `skills/` aus. Sie zeigen einem Coding-Agenten, wie er das CLI ausführt, Befunde interpretiert und Korrekturen vorschlägt. Installieren Sie sie mit:

```bash
npx skills add remmapai/remmap
```

## Links

- Website: https://remmap.com
- Einrichtungsguide: https://remmap.com/guides/set-up-remmap-in-your-repository
- Forschung: https://remmap.com/research
- Quellcode: https://github.com/remmapai/remmap
- VS Code-Erweiterung: https://github.com/remmapai/remmap-vscode
- Installationsdetails: docs/INSTALL.md

## Lizenz

MIT
