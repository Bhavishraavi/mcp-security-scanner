"""CLI entry point for scanning MCP servers, manifests, and running the detection benchmark."""

from __future__ import annotations

import argparse
from pathlib import Path

from mcp_sec_scanner.benchmark import format_benchmark_markdown, run_detection_benchmark
from mcp_sec_scanner.models import Severity
from mcp_sec_scanner.reporter import to_markdown, to_sarif_json
from mcp_sec_scanner.scanner import scan_paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-scan", description="MCP Security Scanner CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan Python MCP server files, JSON manifests, or directories.")
    scan_cmd.add_argument("paths", nargs="+", type=Path, help="Files or directories to scan.")
    scan_cmd.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    scan_cmd.add_argument("--output", type=Path, default=None, help="Optional output file path.")
    scan_cmd.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="Minimum severity that causes a non-zero exit code (default: high).",
    )

    bench_cmd = sub.add_parser("benchmark", help="Evaluate scanner precision/recall on labeled MCP test cases.")
    bench_cmd.add_argument("--output", type=Path, default=None, help="Optional Markdown report output path.")

    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_paths(args.paths, fail_on=Severity(args.fail_on))
        if args.format == "sarif":
            rendered = to_sarif_json(report)
        elif args.format == "json":
            rendered = report.model_dump_json(indent=2)
        else:
            rendered = to_markdown(report)

        print(rendered)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")

        return 0 if report.passed else 2

    if args.command == "benchmark":
        metrics = run_detection_benchmark()
        md = format_benchmark_markdown(metrics)
        print(md)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(md, encoding="utf-8")
        return 0 if metrics.recall >= 0.95 and metrics.false_positive_rate == 0.0 else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
