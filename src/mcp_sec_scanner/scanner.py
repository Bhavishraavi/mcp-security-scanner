"""Unified scanning orchestrator for MCP Python servers, JSON tool manifests, and configs."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from mcp_sec_scanner.ast_scanner import scan_python_file
from mcp_sec_scanner.manifest_scanner import scan_json_file
from mcp_sec_scanner.models import SEVERITY_WEIGHTS, Finding, ScanReport, Severity

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}

IGNORED_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"})


def collect_target_files(paths: Iterable[Path]) -> list[Path]:
    """Expand files and directories into sorted unique .py and .json targets."""
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw_path in paths:
        p = raw_path.resolve()
        if not p.exists():
            continue
        if p.is_file():
            if p.suffix in {".py", ".json"} and p not in seen:
                seen.add(p)
                collected.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in IGNORED_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix in {".py", ".json"} and child not in seen:
                    seen.add(child)
                    collected.append(child)
    return collected


def build_report(
    findings: list[Finding],
    scanned_targets: list[str],
    fail_on: Severity = Severity.HIGH,
) -> ScanReport:
    """Aggregate findings into a ScanReport with risk score and CI pass/fail status."""
    counts: dict[str, int] = {s.value: 0 for s in Severity}
    raw_score = 0
    max_rank = 0

    for f in findings:
        counts[f.severity.value] += 1
        raw_score += SEVERITY_WEIGHTS[f.severity]
        max_rank = max(max_rank, SEVERITY_ORDER[f.severity])

    passed = max_rank < SEVERITY_ORDER[fail_on]
    return ScanReport(
        scanned_targets=scanned_targets,
        total_findings=len(findings),
        risk_score=min(100, raw_score),
        passed=passed,
        counts_by_severity=counts,
        findings=findings,
    )


def scan_paths(paths: Iterable[Path], fail_on: Severity = Severity.HIGH) -> ScanReport:
    """Scan all Python and JSON MCP files found under the given paths."""
    files = collect_target_files(paths)
    findings: list[Finding] = []
    for f in files:
        if f.suffix == ".py":
            findings.extend(scan_python_file(f))
        elif f.suffix == ".json":
            findings.extend(scan_json_file(f))
    return build_report(findings, [str(f) for f in files], fail_on=fail_on)
