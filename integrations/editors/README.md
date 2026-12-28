# RemMap Editor Integrations

RemMap supports fast, offline in-memory scanning via stdin (`remmap scan - --filename <path> --format json`), making it easy to wire into any editor alongside the [VS Code extension](https://github.com/remmapai/remmap-vscode).

- **[Neovim (`nvim-lint`)](neovim-nvim-lint.lua)** — live buffer diagnostics on save/edit
- **[Zed (`tasks.json`)](zed-tasks.json)** — one-keystroke file & git-diff security scans
- **[JetBrains IDEs (`external-tools.md`)](jetbrains-external-tools.md)** — PyCharm, IntelliJ IDEA, WebStorm, GoLand External Tool configuration
