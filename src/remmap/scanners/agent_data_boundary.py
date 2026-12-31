"""Agent data-boundary checks: subprocess diagnostics, credential redirects, and persistent memory."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from remmap.models import Finding
from remmap.rules import make_finding
from remmap.scanners.common import iter_files, rel_target, safe_read_text

_PY = ".py"
_JS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_MCP = re.compile(r"modelcontextprotocol|fastmcp|\bmcp\b|mcp[_-]|from\s+['\"]mcp", re.I)
_AI = re.compile(
    r"modelcontextprotocol|fastmcp|\bmcp\b|mcp[_-]|mcp-publisher|\ba2a\b|a2a[_-]|"
    r"\blangchain\b|\blanggraph\b|\bautogen\b|\bcrewai\b|\bmem0\b|\bopenai\b|"
    r"\banthropic\b|\blitellm\b|\bllama_index\b|\bsmolagents\b|langchain|\bopenai-agents\b",
    re.I,
)
_MEMORY_CONTEXT = re.compile(
    r"mem0|\bzep\b|getzep|\bletta\b|\blangchain\b|\blanggraph\b|\bautogen\b|\bag2\b|"
    r"\bcrewai\b|\bllama_index\b|\bopenai\b|\banthropic\b|\bsmolagents\b|"
    r"modelcontextprotocol|fastmcp|\bmcp\b|\ba2a\b|\bagents\b", re.I,
)
_PROCESS = re.compile(r"subprocess|child_process|child-process|\bgit\b|GitCommandError|\bexeca\b|\bBun\.spawn|\bDeno\.Command|\bspawn\b|\bexecSync\b|\bexecFile", re.I)
_SANITIZE = re.compile(r"redact|sanitiz|scrub|mask|redacted|censor|anonymi|strip_?(?:secret|credential|url)|remove_?(?:secret|credential)|validate_?(?:memory|content)|prompt_?guard|guardrail", re.I)
_CRED = re.compile(
    r"(?<![\w])(?:refresh_?token|client_?secret|client_?assertion|access_?token|"
    r"subject_?token|actor_?token|(?:mcp_)?github_?token|private_?token|mcp_github_token)(?![\w])",
    re.I,
)
_MEMORY = re.compile(
    r"(?:^|[._])(?:memory|memories|mem0|long_?term_?memory|agent_?memory|memory_?store|"
    r"memory_?client|memory_?manager|memory_?service|persistent_?memory|ltm)$", re.I)
_MEMORY_METHODS = {"add", "aadd", "save", "asave", "store", "astore", "write", "put", "aput", "remember", "insert", "add_memory"}
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_SKIP = {"tests", "test", "__tests__", "fixtures", "fixture", "testdata", "__mocks__",
         "docs", "doc", "examples", "example", "samples", "node_modules", ".git", ".venv",
         "venv", "vendor", "_vendor", "third_party", "site-packages"}
_TEST_NAME = re.compile(r"(?:^test_|[._-](?:test|spec)\.[^.]+$|_test\.py$|^conftest\.py$)", re.I)

_MESSAGES = {
    "MCP036": "MCP server returns raw subprocess error output to the model; subprocess diagnostics can contain credentials embedded in URLs.",
    "MCP037": "Agent credential exchange explicitly follows HTTP redirects; a redirect can forward the credential payload to another destination.",
    "MCP038": "Agent stores untrusted external content directly in persistent memory, where it can influence later sessions.",
}


def _chain(n: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
    return ".".join(reversed(parts))


def _const(n: ast.AST | None):
    return n.value if isinstance(n, ast.Constant) else None


def _scopes(tree: ast.AST):
    """Partition nodes once, keeping nested scopes separate."""
    stack = [tree]
    while stack:
        scope = stack.pop()
        nodes: list[ast.AST] = []
        work = list(ast.iter_child_nodes(scope))
        while work:
            n = work.pop()
            if isinstance(n, _SCOPES):
                stack.append(n)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    work.extend(n.decorator_list)
                continue
            nodes.append(n)
            work.extend(ast.iter_child_nodes(n))
        yield scope, nodes


class _Scope:
    def __init__(self, nodes: list[ast.AST]):
        assigned: dict[str, list[ast.AST]] = {}
        writes: dict[str, int] = {}
        for n in nodes:
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                writes[n.id] = writes.get(n.id, 0) + 1
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                assigned.setdefault(n.targets[0].id, []).append(n.value)
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                assigned.setdefault(n.target.id, []).append(n.value)
        self.values = {k: v[0] for k, v in assigned.items() if len(v) == 1 and writes.get(k) == 1}

    def resolve(self, n: ast.AST) -> ast.AST:
        seen: set[str] = set()
        while isinstance(n, ast.Name) and n.id in self.values and n.id not in seen and len(seen) < 8:
            seen.add(n.id)
            n = self.values[n.id]
        return n


_TRANSFORM = {
    "str", "decode", "strip", "rstrip", "lstrip", "strip_ansi", "toString",
    "TextContent", "CallToolResult", "ToolError", "McpError", "ErrorData",
    "dumps", "json", "text", "read", "format", "join", "MemoryContent",
    "Document", "Message", "bytes",
}


def _flow(n: ast.AST | None, scope: _Scope, source, depth: int = 0, seen: frozenset = frozenset()) -> bool:
    if n is None or depth > 24 or id(n) in seen:
        return False
    seen = seen | {id(n)}

    def go(x):
        return _flow(x, scope, source, depth + 1, seen)

    direct = source(n)
    if direct is not None:
        if direct != "continue":
            return bool(direct)
    if isinstance(n, ast.Name):
        return go(scope.values.get(n.id))
    if isinstance(n, ast.Await):
        return go(n.value)
    if isinstance(n, ast.JoinedStr):
        return any(go(v) for v in n.values)
    if isinstance(n, ast.FormattedValue):
        return go(n.value)
    if isinstance(n, ast.BinOp):
        return go(n.left) or go(n.right)
    if isinstance(n, ast.BoolOp):
        return any(go(v) for v in n.values)
    if isinstance(n, ast.IfExp):
        return go(n.body) or go(n.orelse)
    if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
        return any(go(v) for v in n.elts)
    if isinstance(n, ast.Dict):
        return any(go(v) for v in n.values)
    if isinstance(n, ast.Subscript):
        return go(n.value)
    if isinstance(n, ast.Attribute):
        return go(n.value)
    if isinstance(n, ast.Call):
        name = _chain(n.func).rsplit(".", 1)[-1]
        if not name and isinstance(n.func, ast.Attribute):
            name = n.func.attr
        if _SANITIZE.search(name):
            return False
        if name in _TRANSFORM:
            if isinstance(n.func, ast.Attribute) and go(n.func.value):
                return True
            if name in {"TextContent"}:
                return any(go(k.value) for k in n.keywords if k.arg == "text") or any(go(a) for a in n.args)
            return any(go(a) for a in n.args) or any(
                go(k.value) for k in n.keywords
                if k.arg in {"text", "content", "message", "structuredContent", "structured_content", "error", "data"}
            )
    return False


def _payload_has_credentials(n: ast.AST | None, scope: _Scope, depth: int = 0) -> bool:
    if n is None or depth > 12:
        return False

    def go(x):
        return _payload_has_credentials(x, scope, depth + 1)

    if isinstance(n, ast.Name):
        if n.id in scope.values:
            return go(scope.values[n.id])
        return bool(_CRED.fullmatch(n.id))
    if isinstance(n, ast.Attribute):
        return bool(_CRED.fullmatch(n.attr))
    if isinstance(n, ast.Dict):
        for k, v in zip(n.keys, n.values):
            key = _const(k)
            if isinstance(key, str) and _CRED.fullmatch(key):
                if not (isinstance(v, ast.Constant) and v.value in (None, "", False)):
                    return True
            if k is None and go(v):
                return True
            if isinstance(v, (ast.Dict, ast.List, ast.Tuple)) and go(v):
                return True
        return False
    if isinstance(n, (ast.List, ast.Tuple)):
        if len(n.elts) == 2 and isinstance(_const(n.elts[0]), str) and _CRED.fullmatch(str(_const(n.elts[0]))):
            return True
        return any(go(x) for x in n.elts)
    if isinstance(n, ast.BinOp):
        return go(n.left) or go(n.right)
    if isinstance(n, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue) and go(v.value)
            or isinstance(v, ast.Constant) and isinstance(v.value, str)
            and bool(re.search(r"(?:refresh_token|client_secret|client_assertion|access_token)=", v.value))
            for v in n.values
        )
    if isinstance(n, ast.Call):
        name = _chain(n.func).rsplit(".", 1)[-1]
        if name in {"dict", "urlencode", "dumps", "encode"}:
            if isinstance(n.func, ast.Attribute) and name == "encode" and go(n.func.value):
                return True
            return any(go(a) for a in n.args) or any(
                (k.arg is not None and bool(_CRED.fullmatch(k.arg))) or go(k.value) for k in n.keywords
            )
    return False


_FETCH_FUNCS = re.compile(
    r"(?:^|\.)(?:fetch|fetch_url|fetch_page|fetch_web_page|fetch_webpage|scrape|scrape_page|"
    r"web_search|search_web|call_tool|acall_tool|callTool|read_url|get_webpage)$", re.I)
_HTTP_RECEIVERS = re.compile(r"(?:^|[._])(?:requests|httpx|client|http|http_client|session|async_client|aiohttp)$", re.I)


def _external_call(n: ast.AST) -> bool:
    if not isinstance(n, ast.Call):
        return False
    chain = _chain(n.func)
    if not chain:
        return False
    if _FETCH_FUNCS.search(chain):
        return True
    receiver, _, method = chain.rpartition(".")
    return method in {"get", "post", "request"} and bool(_HTTP_RECEIVERS.search(receiver)) and not _MEMORY.search(receiver)


def _python(text: str, mcp: bool, ai: bool, memory: bool) -> list[tuple[str, int]]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out: list[tuple[str, int]] = []
    process = mcp and bool(_PROCESS.search(text))
    for scope_node, nodes in _scopes(tree):
        scope = _Scope(nodes)
        git_errors: set[str] = set()
        if process:
            for n in nodes:
                if isinstance(n, ast.ExceptHandler) and n.name and n.type is not None:
                    names = {_chain(x).rsplit(".", 1)[-1] for x in ast.walk(n.type) if isinstance(x, (ast.Name, ast.Attribute))}
                    if names & {"GitCommandError", "GitCommandNotFound"}:
                        git_errors.add(n.name)

        def err_source(n):
            if isinstance(n, ast.Attribute) and n.attr == "stderr":
                base = _chain(n.value)
                return "continue" if base in {"sys", "os", "process"} or not base else True
            if isinstance(n, ast.Name) and n.id in git_errors:
                return True
            if isinstance(n, ast.Attribute) and n.attr == "write" and _chain(n.value) in {"sys.stderr", "sys.stdout"}:
                return False
            return None

        def web_source(n):
            if _external_call(n):
                return True
            if isinstance(n, ast.Subscript):
                # Response objects carry external content; numeric fields do not.
                return None
            if isinstance(n, ast.Attribute):
                if n.attr in {"status_code", "status", "ok", "is_error"}:
                    return False
                if n.attr in {"text", "content", "body"}:
                    return None
            return None

        for n in nodes:
            if process:
                if isinstance(n, ast.Return) and n.value is not None and isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # CLI application entry points do not return content to a model.
                    if scope_node.name not in {"main", "cli"} and _flow(n.value, scope, err_source):
                        out.append(("MCP036", n.lineno))
                elif isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call):
                    if _chain(n.exc.func).rsplit(".", 1)[-1] in {"ToolError", "McpError", "ResourceError"} and _flow(n.exc, scope, err_source):
                        out.append(("MCP036", n.lineno))
                elif isinstance(n, ast.Call) and _chain(n.func).rsplit(".", 1)[-1] in {"TextContent", "CallToolResult"}:
                    if _flow(n, scope, err_source):
                        out.append(("MCP036", n.lineno))

            if not isinstance(n, ast.Call):
                continue
            chain = _chain(n.func)
            receiver, _, method = chain.rpartition(".")
            kw = {k.arg: k.value for k in n.keywords if k.arg}

            if ai and method in {"post", "put", "request", "patch", "send", "stream", "Request", "build_request"}:
                enabled = any(_const(kw.get(k)) is True for k in ("follow_redirects", "allow_redirects"))
                if enabled:
                    receiver_ok = bool(re.search(r"httpx|requests|client|session|http|transport|urllib|aiohttp", receiver, re.I)) or chain in {"httpx.Request"}
                    if receiver_ok:
                        payloads = [kw[k] for k in ("data", "json", "content", "body", "params") if k in kw]
                        if any(_payload_has_credentials(p, scope) for p in payloads):
                            out.append(("MCP037", n.lineno))

            if memory and method in _MEMORY_METHODS and _MEMORY.search(receiver):
                meta = kw.get("metadata")
                guarded = False
                if meta is not None:
                    m = scope.resolve(meta)
                    if isinstance(m, ast.Dict):
                        for k, v in zip(m.keys, m.values):
                            key = _const(k)
                            val = _const(v)
                            if key in {"trusted", "verified"} and val is False:
                                guarded = True
                            if key in {"quarantined", "untrusted"} and val is True:
                                guarded = True
                            if key == "trust" and val == "untrusted":
                                guarded = True
                content = list(n.args)
                # LangGraph store.put(namespace, key, value): first two are identifiers.
                if method in {"put", "aput"}:
                    content = list(n.args[2:])
                content += [kw[k] for k in ("messages", "message", "content", "data", "value", "text", "memory", "memories", "documents") if k in kw]
                if not guarded and any(_flow(c, scope, web_source) for c in content):
                    out.append(("MCP038", n.lineno))
    return out


def _statement(code: str, start: int, limit: int = 3000) -> str:
    """Read a bounded JS statement, respecting balanced brackets and strings."""
    stack: list[str] = []
    quote = ""
    end = min(len(code), start + limit)
    i = start
    while i < end:
        c = code[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"\x60":
            quote = c
        elif c in "([{":
            stack.append(c)
        elif c in ")]}":
            if not stack:
                break
            stack.pop()
        elif not stack and c in ";\n":
            prev = code[start:i].rstrip()
            if c == ";" or not prev.endswith(("=", "+", ",", "?", ":", "||", "&&", "return", "=>")):
                break
        i += 1
    return code[start:min(i, end)]


def _js_vars(code: str) -> dict[str, str]:
    values: dict[str, str] = {}
    counts: dict[str, int] = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,100})?=(?!=|>)\s*", code):
        name = m.group(1)
        counts[name] = counts.get(name, 0) + 1
        values[name] = _statement(code, m.end())
    return {k: v for k, v in values.items() if counts[k] == 1}


def _remove_calls(expr: str, predicate) -> str:
    from remmap.scanners.security_context import close_bracket
    chars = list(expr)
    consumed = -1
    for m in re.finditer(r"([A-Za-z_$][\w$.]*)\s*\(", expr):
        if m.start() < consumed:
            continue
        if predicate(m.group(1)):
            end = close_bracket(expr, m.end() - 1)
            for i in range(m.start(), min(len(chars), end + 1)):
                chars[i] = " "
            consumed = end + 1
    return "".join(chars)


def _strip_js_strings(expr: str) -> str:
    # Preserve template interpolations; discard ordinary literal text.
    def repl(m):
        s = m.group(0)
        if s[0] == "\x60":
            return " " + " ".join(re.findall(r"\$\{([^{}]{1,500})\}", s)) + " "
        return " "
    return re.sub(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60)""", repl, expr, flags=re.S)


def _js_expand(expr: str, variables: dict[str, str], depth: int = 0, skip_members: bool = False) -> str:
    expr = _remove_calls(expr, lambda name: bool(_SANITIZE.search(name)))
    if depth >= 3:
        return expr
    clean = _strip_js_strings(expr)
    extra = []
    for m in re.finditer(r"(?<![\w$.])[A-Za-z_$][\w$]*", clean):
        name = m.group(0)
        tail = clean[m.end():]
        if skip_members:
            # A property lookup does not return unrelated contents of its object.
            if re.match(r"\s*(?:\?\.|\.|\[|!\.)", tail):
                if not re.match(r"\s*\.\s*(?:toString|trim|toLowerCase|toUpperCase)\s*\(", tail):
                    continue
            # Object keys and function names are not values.
            if re.match(r"\s*:", tail) and not re.search(r"\?[^?:]*$", clean[:m.start()]):
                continue
            if re.match(r"\s*\(", tail):
                continue
        if name in variables and variables[name] != expr:
            value = _js_expand(variables[name], variables, depth + 1, skip_members)
            if value not in extra:
                extra.append(value)
        if len(extra) >= 12:
            break
    result = expr + ("\n" + "\n".join(extra) if extra else "")
    return result[:12000]


_JS_STDERR = re.compile(r"(?<![\w$.])(?!(?:process|Deno|Bun|console)\.)[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*?\??\.stderr\b")
_JS_WEB = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\.get|\.post)?)\s*\(|"
    r"\b(?:http|httpClient|client|session)\.(?:get|post)\s*\(|"
    r"(?<![\w$.])(?:[\w$]+\.)*(?:fetchUrl|fetchPage|fetchWebPage|scrape|webSearch|callTool|call_tool|fetch_url)\s*\(")


def _stderr_js(expr: str) -> bool:
    clean = _strip_js_strings(expr)
    # Boolean tests and lengths do not expose diagnostic content.
    clean = re.sub(r"(?:!\s*)(?:[\w$]+\??\.)+stderr\b", " ", clean)
    clean = re.sub(r"(?:[\w$]+\??\.)+stderr\s*(?:\??\.\w+|\[\w*\])", lambda m: m.group(0) if re.search(r"\.(?:toString|trim|toLowerCase|toUpperCase|slice|substring)$", m.group(0)) else " ", clean)
    clean = re.sub(r"\{[^{}]*\bstderr\s*:\s*[\w$.]+\s*\}", lambda m: m.group(0), clean)
    clean = re.sub(r"((?:[\w$]+\??\.)+stderr)\s*\?[^:\n]*:[^\n;]*", lambda m: m.group(0).split("?", 1)[1], clean)
    return bool(_JS_STDERR.search(clean))


def _js(text: str, mcp: bool, ai: bool, memory: bool) -> list[tuple[str, int]]:
    from remmap.scanners.mcp_bind import _strip_comments
    from remmap.scanners.security_context import close_bracket

    code = _strip_comments(text, ".js")
    variables = _js_vars(code)
    out: list[tuple[str, int]] = []

    def line(pos: int) -> int:
        return code.count("\n", 0, pos) + 1

    if mcp and _PROCESS.search(text) and "stderr" in code:
        for m in re.finditer(r"\breturn\b|\bthrow\s+new\s+(?:ToolError|McpError)\b", code):
            expr = _statement(code, m.end())
            # Callback bodies contain internal event handling; inspect returns above nested callbacks separately.
            if re.search(r"=>|\bfunction\b|\bnew\s+Promise\b", _strip_js_strings(expr)):
                # Only the callback's own return/throw statements can expose its result.
                continue
            if _stderr_js(_js_expand(expr, variables, skip_members=True)):
                out.append(("MCP036", line(m.start())))

    if ai and re.search(r"redirect|maxRedirects|followRedirect", code):
        for m in re.finditer(r"(?<![\w$.])(?:fetch|(?:axios|httpx|http|client|httpClient|session|agent)\.(?:post|put|request|patch)|got\.post|ky\.post)\s*\(", code):
            end = close_bracket(code, m.end() - 1)
            body = code[m.end():end]
            # Expand option objects for fetch(url, options) and axios.post(url, data, config).
            from remmap.scanners.security_context import split_top
            args = split_top(body)
            expanded = []
            for a in args[1:]:
                a = a.strip()
                expanded.append(variables.get(a, a))
            config = ",\n".join(expanded)
            enabled = re.search(
                r"""(?<![\w$])(?:redirect\s*:\s*['"]follow['"]|followRedirects?\s*:\s*true|maxRedirects\s*:\s*[1-9]\d*)""",
                config)
            if not enabled:
                continue
            if m.group(0).startswith("fetch") and not re.search(r"""\bmethod\s*:\s*['"](?:POST|PUT|PATCH)['"]""", config, re.I):
                continue
            cred = False
            for a in expanded:
                for am in re.finditer(r"""(?<![\w$])['"]?(?:body|data|json|form|formData|searchParams|params)['"]?\s*:\s*""", a):
                    payload = _statement(a, am.end())
                    pv = payload.strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", pv):
                        pv = variables.get(pv, pv)
                    pv += "\n" + "\n".join(
                        variables[x] for x in re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)", pv)
                        if x in variables and x != pv
                    )[:4000]
                    if _js_credentials(pv):
                        cred = True
                if not m.group(0).startswith("fetch") and a is expanded[0] and _js_credentials(a):
                    cred = True
            if cred:
                out.append(("MCP037", line(m.start())))

    if memory:
        pattern = re.compile(r"(?<![\w$.])((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\.(add|save|store|write|put|remember|insert|addMemory)\s*\(")
        for m in pattern.finditer(code):
            receiver = m.group(1)
            normal = re.sub(r"([a-z])([A-Z])", r"\1_\2", receiver)
            if not _MEMORY.search(normal):
                continue
            body = code[m.end():close_bracket(code, m.end() - 1)]
            if re.search(r"\b(?:trusted|verified)\s*:\s*false|\b(?:quarantined|untrusted)\s*:\s*true", body):
                continue
            expanded = _js_expand(body, variables)
            # Remove literal URLs only for matching call names; keep the call itself.
            if _JS_WEB.search(expanded) or _JS_WEB.search(_strip_js_strings(expanded)):
                out.append(("MCP038", line(m.start())))
    return out


def _js_credentials(payload: str) -> bool:
    for m in _CRED.finditer(payload):
        tail = payload[m.end():m.end() + 30]
        if re.match(r"""['"]?\s*[:=]\s*(?:['"]\s*['"]|null\b|undefined\b|false\b)""", tail):
            continue
        if re.match(r"""['"]?\s*[:=]""", tail):
            return True
        # Shorthand property: { refresh_token }
        before = payload[:m.start()].rstrip()
        if (before.endswith(("{", ",")) or not before) and re.match(r"\s*[,}]", tail):
            return True
    return False


def relevant(text: str) -> bool:
    low = text.lower()
    return any(k in low for k in ("stderr", "gitcommanderror", "redirect", "memory", "mem0", "ltm"))


def scan_agent_data_boundary(rel: str, text: str, suffix: str) -> list[Finding]:
    if suffix != _PY and suffix not in _JS or not relevant(text):
        return []
    mcp = bool(_MCP.search(text))
    ai = bool(_AI.search(text))
    memory = bool(_MEMORY_CONTEXT.search(text))
    if not (mcp or ai or memory):
        return []
    try:
        hits = _python(text, mcp, ai, memory) if suffix == _PY else _js(text, mcp, ai, memory)
    except (RecursionError, ValueError, MemoryError):
        return []
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    # Collapse nested return/TextContent constructs: one finding per expression is preferred.
    lines = text.splitlines()
    for rule, ln in sorted(set(hits), key=lambda x: (x[1], x[0])):
        if (rule, ln) in seen:
            continue
        if rule == "MCP036" and any(
            f.rule_id == rule and 0 < ln - f.line <= 6
            and lines[f.line - 1].lstrip().startswith("return")
            for f in out[-3:]
        ):
            continue
        seen.add((rule, ln))
        out.append(make_finding(rule, rel, _MESSAGES[rule], line=ln, evidence=rule + ": " + {
            "MCP036": "raw subprocess stderr",
            "MCP037": "credential request follows redirects",
            "MCP038": "external content persisted to memory",
        }[rule]))
    return out


def append_agent_data_boundary(result, target: str | Path) -> None:
    root = Path(target)
    for path in iter_files(root):
        suffix = path.suffix.lower()
        if suffix != _PY and suffix not in _JS:
            continue
        if path.is_symlink() or path.name.endswith((".d.ts", ".min.js")):
            continue
        parts = path.parts if root.is_file() else path.relative_to(root).parts
        if root.is_dir() and (any(p.lower() in _SKIP for p in parts[:-1]) or _TEST_NAME.search(path.name)):
            continue
        if root.is_dir() and "scripts" in parts[:-1] and re.match(r"(?:test|smoke|validate)[-_]", path.name, re.I):
            continue
        text = safe_read_text(path)
        if text and relevant(text):
            result.findings.extend(scan_agent_data_boundary(rel_target(path, root), text, suffix))
