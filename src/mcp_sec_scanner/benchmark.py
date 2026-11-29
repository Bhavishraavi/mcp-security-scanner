"""Precision/Recall evaluation benchmark on labeled vulnerable and hardened MCP targets."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_sec_scanner.ast_scanner import scan_python_source
from mcp_sec_scanner.manifest_scanner import scan_json_text
from mcp_sec_scanner.models import BenchmarkMetrics

DEFAULT_EVAL_PATH = Path(__file__).resolve().parents[2] / "data" / "eval_cases.json"


def run_detection_benchmark(eval_path: Path = DEFAULT_EVAL_PATH) -> BenchmarkMetrics:
    """Evaluate scanner precision, recall, F1, and FPR across labeled MCP cases."""
    cases = json.loads(eval_path.read_text(encoding="utf-8"))

    tp = fp = tn = fn = 0
    failed_cases: list[str] = []

    for case in cases:
        kind = case["kind"]
        payload = case["payload"]
        is_vuln = bool(case["vulnerable"])
        expected_rule = case.get("expected_rule")

        if kind == "json":
            findings = scan_json_text(json.dumps(payload), target=f"{case['case_id']}.json")
        else:
            findings = scan_python_source(payload, target=f"{case['case_id']}.py")

        detected = bool(findings)
        rule_matched = (expected_rule is None) or any(f.rule_id == expected_rule for f in findings)

        if is_vuln:
            if detected and rule_matched:
                tp += 1
            else:
                fn += 1
                failed_cases.append(case["case_id"])
        else:
            if detected:
                fp += 1
                failed_cases.append(case["case_id"])
            else:
                tn += 1

    vuln_total = tp + fn
    benign_total = tn + fp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / vuln_total if vuln_total else 0.0
    fpr = fp / benign_total if benign_total else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return BenchmarkMetrics(
        total_cases=len(cases),
        vulnerable_cases=vuln_total,
        benign_cases=benign_total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        false_positive_rate=fpr,
        f1_score=f1,
        failed_cases=failed_cases,
    )


def format_benchmark_markdown(metrics: BenchmarkMetrics) -> str:
    return "\n".join([
        "# MCP Security Scanner Detection Benchmark",
        "",
        f"- **Total Labeled Targets:** {metrics.total_cases} ({metrics.vulnerable_cases} vulnerable, {metrics.benign_cases} hardened)",
        f"- **Recall (Detection Rate):** {metrics.recall * 100:.1f}% ({metrics.true_positives}/{metrics.vulnerable_cases})",
        f"- **Precision:** {metrics.precision * 100:.1f}%",
        f"- **False Positive Rate (FPR):** {metrics.false_positive_rate * 100:.1f}% ({metrics.false_positives}/{metrics.benign_cases})",
        f"- **F1 Score:** {metrics.f1_score * 100:.1f}%",
        "",
    ])
