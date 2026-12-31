## Agent execution, gateway authentication, and model serving

| Rule | Detects | Remediation |
|---|---|---|
| A2A030 | Google ADK UnsafeLocalCodeExecutor, AutoGen LocalCommandLineCodeExecutor, and LangChain PythonREPLTool, which execute model-generated code on the host | Use an isolated container or hosted sandbox executor |
| GWY007 | LiteLLM gateway with allow_requests_on_db_unavailable enabled, allowing requests when the database cannot verify virtual keys | Disable fail-open access |
| MDL043 | OLLAMA_ORIGINS includes a universal wildcard origin | List only trusted origins |
| OPT028 | vLLM explicitly disables automatic prefix caching | Enable prefix caching for workloads sharing prefixes, unless disabled intentionally for benchmarking or cache isolation |

A2A030 analyzes Python and, for Google ADK, JavaScript and TypeScript. GWY007 analyzes YAML and JSON gateway configurations. MDL043 and OPT028 analyze Python and deployment configurations. All four rules exclude test, fixture, and example directories. MDL043 does not report origins limited to specific browser-extension schemes. OPT028 is informational.

References: [Google ADK local code executor](https://github.com/google/adk-python/blob/main/src/google/adk/code_executors/unsafe_local_code_executor.py), [LiteLLM configuration settings](https://docs.litellm.ai/docs/proxy/config_settings), [Ollama FAQ](https://docs.ollama.com/faq), and [vLLM automatic prefix caching](https://docs.vllm.ai/en/latest/features/automatic_prefix_caching/).
