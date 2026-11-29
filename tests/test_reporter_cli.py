"""Tests for SARIF v2.1.0 output, CLI exit codes, and 30-case detection benchmark."""

import json
from pathlib import Path

from mcp_sec_scanner.benchmark import run_detection_benchmark
from mcp_sec_scanner.cli import main
from mcp_sec_scanner.reporter import to_markdown, to_sarif
from mcp_sec_scanner.scanner import scan_paths

EXAMPLES_DIR = Path(__file__).resolve().parents[1] / "examples"


def test_sarif_output_is_valid_v210_structure() -> None:
    report = scan_paths([EXAMPLES_DIR / "vulnerable_tools.json", EXAMPLES_DIR / "vulnerable_mcp_server.py"])
    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "mcp-security-scanner"
    assert len(run["results"]) == report.total_findings
    assert all("ruleId" in r and "locations" in r for r in run["results"])

    md = to_markdown(report)
    assert "FAILED" in md
    assert "MCP-001" in md


def test_cli_exit_codes_and_sarif_write(tmp_path: Path) -> None:
    sarif_out = tmp_path / "out.sarif"
    vuln_code = main([
        "scan",
        str(EXAMPLES_DIR / "vulnerable_tools.json"),
        "--format",
        "sarif",
        "--output",
        str(sarif_out),
    ])
    assert vuln_code == 2
    parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"

    clean_code = main([
        "scan",
        str(EXAMPLES_DIR / "hardened_tools.json"),
        str(EXAMPLES_DIR / "hardened_mcp_server.py"),
    ])
    assert clean_code == 0


def test_detection_benchmark_achieves_high_recall_and_zero_fpr() -> None:
    metrics = run_detection_benchmark()
    assert metrics.total_cases == 30
    assert metrics.vulnerable_cases == 20
    assert metrics.benign_cases == 10
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.failed_cases == []
