"""Unit tests for Python AST MCP server security scanning."""

from pathlib import Path

from mcp_sec_scanner.ast_scanner import scan_python_file, scan_python_source


def test_vulnerable_example_server_catches_all_sink_categories() -> None:
    path = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_mcp_server.py"
    findings = scan_python_file(path)
    rules = {f.rule_id for f in findings}
    assert {"AST-001", "AST-002", "AST-003", "AST-004", "AST-005", "AST-006"}.issubset(rules)


def test_hardened_example_server_has_zero_findings() -> None:
    path = Path(__file__).resolve().parents[1] / "examples" / "hardened_mcp_server.py"
    assert scan_python_file(path) == []


def test_detects_unsafe_yaml_load_without_safeloader() -> None:
    src = "import yaml\n@mcp.tool()\ndef parse(data: str):\n    return yaml.load(data)\n"
    findings = scan_python_source(src)
    assert len(findings) == 1
    assert findings[0].rule_id == "AST-005"
