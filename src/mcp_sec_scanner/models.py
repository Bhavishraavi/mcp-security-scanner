"""Pydantic models for MCP security findings, scan reports, and benchmark evaluation."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
}


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: str
    target: str
    line: int = 1
    evidence: str
    remediation: str


class ScanReport(BaseModel):
    scanned_targets: list[str] = Field(default_factory=list)
    total_findings: int = 0
    risk_score: int = 0
    passed: bool = True
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)


class BenchmarkMetrics(BaseModel):
    total_cases: int
    vulnerable_cases: int
    benign_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    false_positive_rate: float
    f1_score: float
    failed_cases: list[str] = Field(default_factory=list)
