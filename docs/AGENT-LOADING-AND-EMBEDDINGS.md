## Agent loading, model serving, and embedding efficiency

| Rule | Detects | Remediation |
|---|---|---|
| MCP039 | LangChain loaders that explicitly enable dangerous deserialization | Rebuild indexes from trusted documents or use data-only formats |
| MDL042 | vLLM configurations that accept caller-supplied chat templates | Disable request-supplied templates and use a reviewed server-side template |
| OPT024 | LLM requests used only for palindrome checks, leap-year checks, or file extension extraction | Use native string, calendar, or path functions |
| OPT025 | Embedding requests containing duplicate literal texts | Embed each distinct text once and reuse its vector |

MCP039 analyzes Python. MDL042 analyzes Python source and deployment configuration. OPT024 and OPT025 analyze Python, JavaScript, and TypeScript. Test files, fixtures, and sample directories are excluded. OPT024 does not report explanatory or mixed-language tasks, or calls that provide tools to the model. OPT025 considers only literal text lists and ignores distinct, dynamic, or tokenized inputs.
