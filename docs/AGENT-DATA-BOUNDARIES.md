# Agent data boundaries and deterministic text operations

| Rule | Detects | Remediation |
|---|---|---|
| MCP036 | MCP servers returning raw subprocess error output or Git command errors to the model | Return a generic error or redact diagnostic output |
| MCP037 | MCP, A2A, and agent credential exchanges that explicitly follow HTTP redirects | Disable redirects and use the trusted final HTTPS endpoint |
| MCP038 | Web or external tool content written directly into persistent agent memory | Validate the content and retain its provenance as untrusted data |
| OPT023 | LLM requests used only to read the current date or time, count text units, reverse text, or extract URL components | Use the system clock, native string operations, or a URL parser |

These checks support Python, JavaScript, and TypeScript source. MCP036, MCP037, and MCP038 run with the MCP scanner and the unified scan; OPT023 runs with the optimization scanner. Test files, fixtures, and sample directories are excluded from directory scans.

MCP036 is concerned with sensitive diagnostic content, independently of output size. MCP037 does not report unauthenticated requests. MCP038 does not report memory writes that redact or validate the content, or that mark it as untrusted. OPT023 does not report requests that provide tools to the model or ask it to explain a task.

See also the public references for [Git MCP error disclosure](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr), [MCP Publisher redirect disclosure](https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-wf9q-5m7r-8266), and [multi-hop memory propagation](https://arxiv.org/abs/2612.47304).
