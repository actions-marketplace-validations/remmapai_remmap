# RemMap agent skills

Agent Skills for AI coding agents. Each skill is a folder with a `SKILL.md` that tells the agent how to run the [RemMap](https://github.com/remmapai/remmap) CLI, read the results, and propose fixes. The skills follow the [Agent Skills specification](https://agentskills.io/specification).

| Skill | Purpose |
| :--- | :--- |
| [remmap-agent-config-audit](remmap-agent-config-audit/SKILL.md) | Audit MCP server configs, agent skills, and instruction files, then propose fixes |
| [remmap-harden-mcp-config](remmap-harden-mcp-config/SKILL.md) | Harden MCP client configuration with a dry-run fix preview and manual hardening steps |
| [remmap-premerge-supply-chain](remmap-premerge-supply-chain/SKILL.md) | Check the changes in a branch or the staging area for AI supply-chain risks before merge |

## Install

Install into a project with the [skills CLI](https://github.com/vercel-labs/skills), which places skills where Claude Code, Cursor, Codex, GitHub Copilot, Gemini CLI, and other agents look for them:

```bash
npx skills add remmapai/remmap
```

Or copy a skill folder into the skills directory your agent reads:

| Agent | Project directory |
| :--- | :--- |
| Claude Code | `.claude/skills/<skill>/` |
| OpenAI Codex, Gemini CLI, Cursor, GitHub Copilot | `.agents/skills/<skill>/` |
| GitHub Copilot | `.github/skills/<skill>/` |
| Cursor | `.cursor/skills/<skill>/` |

The skills call the `remmap` CLI (0.17.1 or later). If it is not installed, they fall back to `uvx remmap==0.19.1`.

## Safety

The skills tell the agent to treat scanned files and finding evidence as untrusted data, to keep credentials redacted, and to preview fixes with `remmap fix --dry-run` before changing anything, showing only a summary of each proposed change.
