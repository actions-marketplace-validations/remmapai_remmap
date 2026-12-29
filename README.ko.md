# RemMap

언어: [English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · **한국어** · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [Deutsch](README.de.md)

> 이 문서는 영문 README의 번역본입니다. 내용이 다를 경우 [영문 README](README.md)를 기준으로 합니다.

**AI, MCP, 에이전트, ML 모델, Snowflake를 위한 통합 보안 CLI.**

RemMap은 AI 에이전트, MCP, 소프트웨어 공급망 보안을 위한 오픈소스 명령줄 스캐너입니다. 런타임 의존성이 없으며 Python 3.10 이상을 요구합니다. 결과는 SARIF 2.1.0 또는 OCSF 1.3.0 Security Findings 형식으로 내보낼 수 있으며, 모든 규칙에는 OWASP Agentic Top 10 (`ASI01`–`ASI10`) 및 OWASP MCP Top 10 (`MCP01`–`MCP10`)이 태그로 지정됩니다.

## 빠른 시작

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

## 30초 안에 설정하기

```bash
pip install remmap
remmap init
```

`remmap init`은 저장소를 검사하고 버전이 고정된 최소한의 설정을 작성합니다:

- **GitHub 저장소**: 릴리스의 전체 커밋 SHA로 고정된 RemMap GitHub Action을 실행하고, SARIF를 GitHub 코드 스캐닝에 업로드하며, 읽기 전용 체크아웃 자격 증명을 사용하는 `.github/workflows/remmap.yml`을 작성합니다.
- **GitLab 저장소**: 릴리스 버전으로 고정된 RemMap GitLab CI/CD 컴포넌트의 `include`를 추가합니다. 기존 `.gitlab-ci.yml`은 확장되며 대체되지 않습니다.
- **pre-commit**: `.pre-commit-config.yaml`에 `remmap-scan` 항목을 추가합니다.

`remmap init --dry-run`을 사용하면 파일을 작성하지 않고 모든 변경 사항을 미리 볼 수 있습니다. `remmap init`를 다시 실행해도 변경 사항이 없으며, `--force`를 전달하지 않는 한 기존 파일은 절대 덮어쓰지 않습니다. Claude Code Stop 훅과 remmap MCP 서버를 등록하려면 `--integrations`를 추가하세요.

### README 배지

`remmap badge`는 저장소를 스캔하고 해당 저장소에 대한 배지 데이터와 README 스니펫을 출력합니다. 배지는 선택 사항이며, 배지를 생성한 저장소 자체의 스캔 결과만 나타냅니다.

## 스캔 명령어

| 명령어 | 검사 내용 |
| :--- | :--- |
| `remmap scan <path>` | 모든 적용 가능한 보안 스캐너를 한 번에 실행 |
| `remmap mcp <path>` | MCP 설정: OAuth/PKCE, Origin/CORS, SSRF, 도구 오염, 러그 풀(rug pull) |
| `remmap skill <path>` | `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`: 프롬프트 주입 및 데이터 탈취 |
| `remmap deps <path>` | npm, Python, Rust, Go 매니페스트, 락파일, 레지스트리 설정 |
| `remmap model <path>` | 모델 파일: pickle 오퍼코드, SafeTensors, GGUF, ONNX, Keras, Hugging Face 설정 |
| `remmap infra <path>` | GitHub Actions, Kubernetes, Terraform, Dockerfile, TLS, 네트워크 설정 |
| `remmap rules` | OWASP 및 CWE 매핑과 함께 모든 내장 규칙 나열 |

모든 스캐너는 `--format text|json|jsonl|sarif|ocsf` 및 `--fail-on critical|high|medium|low|none`을 지원합니다. 기존 저장소에서 RemMap을 도입하면서 기존 발견 사항을 한 번에 수정하지 않으려면 `remmap scan . --write-baseline .remmap-baseline.json`으로 베이스라인을 작성한 후, CI에서 `--baseline .remmap-baseline.json`을 실행하여 새로운 발견 사항만 보고되도록 하세요.

## AI 에이전트 및 MCP 클라이언트와 함께 사용

RemMap에는 API 키가 필요 없는 stdio MCP 서버가 포함되어 있습니다. Claude Desktop, Claude Code, Cursor, VS Code, Codex 내에서 실행하세요:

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

이 서버는 `scan_repo`, `audit_site`, `map_framework`, `triage_advisory`와 같은 컴팩트한 도구를 노출합니다. `audit_site`는 공개 URL만 검사하며 SSRF, 사설 IP, localhost를 차단합니다.

RemMap은 `skills/`에 Agent Skills도 제공합니다. 이는 코딩 에이전트가 CLI를 실행하고, 발견 사항을 해석하며, 수정을 제안하는 방법을 알려줍니다. 다음 명령으로 설치하세요:

```bash
npx skills add remmapai/remmap
```

## 링크

- 웹사이트: https://remmap.com
- 설정 가이드: https://remmap.com/guides/set-up-remmap-in-your-repository
- 연구: https://remmap.com/research
- 소스 코드: https://github.com/remmapai/remmap
- VS Code 확장: https://github.com/remmapai/remmap-vscode
- 설치 세부 정보: docs/INSTALL.md

## 라이선스

MIT
