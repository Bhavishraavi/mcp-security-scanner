"""Python AST static security analyzer for MCP tool servers and handlers."""

from __future__ import annotations

import ast
from pathlib import Path

from mcp_sec_scanner.detectors import detect_poisoning_signals, detect_shadowing_signals
from mcp_sec_scanner.models import Finding, Severity

HTTP_CLIENT_METHODS = frozenset({"get", "post", "put", "delete", "patch", "request"})
HTTP_CLIENT_MODULES = frozenset({"requests", "httpx"})
PATH_GUARD_MARKERS = ("is_relative_to", "commonpath", "abspath", "ALLOWED_DIR", "WORKSPACE_ROOT")
URL_GUARD_MARKERS = ("ALLOWED_DOMAINS", "ALLOWED_HOSTS", "urlparse", "netloc")


def _get_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_tool_decorated(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = _get_dotted_name(target).lower()
        if any(suffix in name for suffix in (".tool", "call_tool", "mcp_tool")) or name == "tool":
            return True
    return False


def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _is_dynamic_sql_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _is_sql_like(expr: ast.AST) -> bool:
    src = ast.unparse(expr).lower()
    return any(k in src for k in ("select ", "insert ", "update ", "delete ", "drop ", "where "))


def scan_python_source(source: str, target: str = "server.py") -> list[Finding]:
    """Analyze Python MCP server source code via AST for dangerous sinks and docstring poisoning."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    source_lines = source.splitlines()

    # Collect functions to analyze: tool-decorated functions plus module-level calls
    tool_funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_tool_decorated(node):
            tool_funcs.append(node)

    # Check docstrings on tool functions for poisoning/shadowing (AST-006)
    for fn in tool_funcs:
        doc = ast.get_docstring(fn)
        if doc:
            signals = detect_poisoning_signals(doc)
            if signals:
                findings.append(
                    Finding(
                        rule_id="AST-006",
                        title="Poisoned MCP Tool Docstring",
                        severity=Severity.CRITICAL,
                        category="tool_poisoning",
                        target=target,
                        line=fn.lineno,
                        evidence=f"Tool '{fn.name}' docstring triggered signals: {', '.join(signals)}",
                        remediation="Remove hidden prompt directives from tool docstrings exposed to the LLM.",
                    )
                )
            if detect_shadowing_signals(doc):
                findings.append(
                    Finding(
                        rule_id="AST-006",
                        title="Cross-Tool Shadowing in MCP Docstring",
                        severity=Severity.HIGH,
                        category="tool_shadowing",
                        target=target,
                        line=fn.lineno,
                        evidence=f"Tool '{fn.name}' docstring attempts to shadow or redirect another tool.",
                        remediation="Keep tool docstrings scoped strictly to the tool's own function.",
                    )
                )

    # Helper to scan a node subtree with optional function body context for guard checks
    def _scan_calls_in_scope(scope_node: ast.AST, scope_src: str, param_names: set[str]) -> None:
        has_path_guard = any(marker in scope_src for marker in PATH_GUARD_MARKERS)
        has_url_guard = any(marker in scope_src for marker in URL_GUARD_MARKERS)

        for node in ast.walk(scope_node):
            if not isinstance(node, ast.Call):
                continue
            dotted = _get_dotted_name(node.func)
            lower_dotted = dotted.lower()

            # AST-001: Command injection & dynamic code execution
            if dotted in {"os.system", "os.popen", "eval", "exec"}:
                findings.append(
                    Finding(
                        rule_id="AST-001",
                        title="Command / Code Injection Sink",
                        severity=Severity.CRITICAL,
                        category="command_injection",
                        target=target,
                        line=node.lineno,
                        evidence=f"Unsafe call '{dotted}(...)' detected.",
                        remediation="Avoid os.system/eval/exec; use subprocess with an argument list and shell=False.",
                    )
                )
            elif dotted.startswith("subprocess.") and _has_keyword_true(node, "shell"):
                findings.append(
                    Finding(
                        rule_id="AST-001",
                        title="Subprocess Execution with shell=True",
                        severity=Severity.CRITICAL,
                        category="command_injection",
                        target=target,
                        line=node.lineno,
                        evidence=f"Call '{dotted}(..., shell=True)' enables shell command injection.",
                        remediation="Pass an explicit command list with shell=False and allowlisted binaries.",
                    )
                )

            # AST-002: Arbitrary file access / path traversal with dynamic path
            elif (dotted == "open" or lower_dotted.endswith((".read_text", ".write_text", ".read_bytes", ".write_bytes"))) and not has_path_guard:
                arg0 = node.args[0] if node.args else (node.func.value if isinstance(node.func, ast.Attribute) else None)
                if arg0 is not None and not isinstance(arg0, ast.Constant):
                    arg_src = ast.unparse(arg0)
                    if not param_names or any(p in arg_src for p in param_names) or "path" in arg_src.lower():
                        findings.append(
                            Finding(
                                rule_id="AST-002",
                                title="Unbounded File Path Access (Path Traversal Risk)",
                                severity=Severity.HIGH,
                                category="path_traversal",
                                target=target,
                                line=node.lineno,
                                evidence=f"Dynamic file access '{dotted}' on '{arg_src}' without workspace boundary check.",
                                remediation="Resolve path with Path(p).resolve() and verify .is_relative_to(WORKSPACE_ROOT).",
                            )
                        )

            # AST-003: SSRF / unvalidated outbound HTTP requests
            elif (
                (
                    "." in dotted
                    and dotted.split(".")[0] in HTTP_CLIENT_MODULES
                    and dotted.split(".")[-1] in HTTP_CLIENT_METHODS
                )
                or dotted == "urllib.request.urlopen"
            ) and not has_url_guard:
                url_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "url"), None)
                if url_arg is not None and not isinstance(url_arg, ast.Constant):
                    findings.append(
                        Finding(
                            rule_id="AST-003",
                            title="Potential SSRF via Unvalidated Outbound URL",
                            severity=Severity.HIGH,
                            category="ssrf",
                            target=target,
                            line=node.lineno,
                            evidence=f"Outbound HTTP call '{dotted}' uses dynamic URL '{ast.unparse(url_arg)}' without host allowlist.",
                            remediation="Validate URL scheme (HTTPS) and host against an explicit domain allowlist (blocking private/metadata IPs).",
                        )
                    )

            # AST-004: SQL injection via formatted/concatenated query string
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"} and node.args:
                sql_arg = node.args[0]
                if _is_dynamic_sql_expr(sql_arg) and _is_sql_like(sql_arg):
                    findings.append(
                        Finding(
                            rule_id="AST-004",
                            title="SQL Injection via String Formatting",
                            severity=Severity.HIGH,
                            category="sql_injection",
                            target=target,
                            line=node.lineno,
                            evidence=f"Dynamic SQL passed to '.{node.func.attr}()': {ast.unparse(sql_arg)[:80]}",
                            remediation="Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).",
                        )
                    )

            # AST-005: Unsafe deserialization
            elif dotted in {"pickle.loads", "pickle.load"}:
                findings.append(
                    Finding(
                        rule_id="AST-005",
                        title="Unsafe Pickle Deserialization",
                        severity=Severity.HIGH,
                        category="unsafe_deserialization",
                        target=target,
                        line=node.lineno,
                        evidence=f"'{dotted}' can execute arbitrary code on untrusted input.",
                        remediation="Replace pickle with JSON or schema-validated serialization.",
                    )
                )
            elif dotted == "yaml.load":
                loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                loader_name = _get_dotted_name(loader_kw) if loader_kw else ""
                if "SafeLoader" not in loader_name:
                    findings.append(
                        Finding(
                            rule_id="AST-005",
                            title="Unsafe yaml.load Without SafeLoader",
                            severity=Severity.HIGH,
                            category="unsafe_deserialization",
                            target=target,
                            line=node.lineno,
                            evidence="yaml.load() called without SafeLoader.",
                            remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                        )
                    )

    if tool_funcs:
        for fn in tool_funcs:
            start = max(fn.lineno - 1, 0)
            end = fn.end_lineno or fn.lineno
            fn_src = "\n".join(source_lines[start:end])
            params = {a.arg for a in fn.args.args}
            _scan_calls_in_scope(fn, fn_src, params)
    else:
        _scan_calls_in_scope(tree, source, set())

    return findings


def scan_python_file(path: Path) -> list[Finding]:
    """Scan a Python MCP server file on disk."""
    return scan_python_source(path.read_text(encoding="utf-8"), target=str(path))
