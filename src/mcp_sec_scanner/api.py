"""FastAPI service for scanning MCP manifests, Python server code, and running detection benchmarks."""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from mcp_sec_scanner.ast_scanner import scan_python_source
from mcp_sec_scanner.benchmark import run_detection_benchmark
from mcp_sec_scanner.manifest_scanner import scan_json_text
from mcp_sec_scanner.models import BenchmarkMetrics, ScanReport, Severity
from mcp_sec_scanner.reporter import to_sarif
from mcp_sec_scanner.scanner import build_report

app = FastAPI(
    title="MCP Security Scanner API",
    version="0.1.0",
    description="Static AST, tool-poisoning, schema, and config scanner for Model Context Protocol (MCP) servers.",
)


class ManifestScanRequest(BaseModel):
    manifest_json: str = Field(..., min_length=2)
    target_name: str = "manifest.json"
    fail_on: Severity = Severity.HIGH
    include_sarif: bool = False


class PythonScanRequest(BaseModel):
    source_code: str = Field(..., min_length=1)
    target_name: str = "server.py"
    fail_on: Severity = Severity.HIGH


class ScanApiResponse(BaseModel):
    report: ScanReport
    sarif: dict | None = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan/manifest", response_model=ScanApiResponse)
def scan_manifest_endpoint(req: ManifestScanRequest) -> ScanApiResponse:
    findings = scan_json_text(req.manifest_json, target=req.target_name)
    report = build_report(findings, [req.target_name], fail_on=req.fail_on)
    return ScanApiResponse(report=report, sarif=to_sarif(report) if req.include_sarif else None)


@app.post("/scan/python", response_model=ScanReport)
def scan_python_endpoint(req: PythonScanRequest) -> ScanReport:
    findings = scan_python_source(req.source_code, target=req.target_name)
    return build_report(findings, [req.target_name], fail_on=req.fail_on)


@app.post("/benchmark", response_model=BenchmarkMetrics)
def benchmark_endpoint() -> BenchmarkMetrics:
    return run_detection_benchmark()
