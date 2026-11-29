"""SARIF v2.1.0 and Markdown formatters for MCP security scan reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_sec_scanner.models import ScanReport, Severity

SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def to_sarif(report: ScanReport) -> dict[str, Any]:
    """Convert ScanReport into a SARIF v2.1.0 dictionary compatible with GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "properties": {"category": finding.category},
            }

        uri = Path(finding.target).as_posix()
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP[finding.severity],
                "message": {"text": f"{finding.evidence} Remediation: {finding.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-security-scanner",
                        "version": "0.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def to_sarif_json(report: ScanReport) -> str:
    return json.dumps(to_sarif(report), indent=2)


def to_markdown(report: ScanReport) -> str:
    """Format a ScanReport as a human-readable Markdown audit summary."""
    status = "PASSED" if report.passed else "FAILED"
    lines = [
        "# MCP Security Scan Report",
        "",
        f"- **Status:** {status}",
        f"- **Risk Score:** {report.risk_score}/100",
        f"- **Targets Scanned:** {len(report.scanned_targets)}",
        f"- **Total Findings:** {report.total_findings} "
        f"(Critical: {report.counts_by_severity.get('critical', 0)}, "
        f"High: {report.counts_by_severity.get('high', 0)}, "
        f"Medium: {report.counts_by_severity.get('medium', 0)}, "
        f"Low: {report.counts_by_severity.get('low', 0)})",
        "",
    ]

    if not report.findings:
        lines.append("No security issues detected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "## Findings",
        "",
        "| Rule | Severity | Target:Line | Title | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ])
    for f in report.findings:
        target_name = Path(f.target).name
        evidence = f.evidence.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | **{f.severity.value.upper()}** | `{target_name}:{f.line}` | {f.title} | {evidence} |")

    return "\n".join(lines) + "\n"
