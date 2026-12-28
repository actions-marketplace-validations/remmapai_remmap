"""Honest local benchmark runner for remmap-guard."""

from __future__ import annotations

import json
import statistics
import time
from pathlib import Path
from typing import Any

from .guard import Guard
from .types import GuardConfig


def default_fixture_path() -> Path:
    """Locate the bundled labeled benchmark fixtures file."""
    repo_candidate = Path(__file__).resolve().parents[2] / "benchmarks" / "fixtures.json"
    if repo_candidate.is_file():
        return repo_candidate
    pkg_candidate = Path(__file__).resolve().parent / "fixtures.json"
    if pkg_candidate.is_file():
        return pkg_candidate
    raise FileNotFoundError(
        "Could not locate benchmark fixtures. Pass --fixtures <path-to-fixtures.json>."
    )


def load_fixtures(fixture_path: Path | None = None) -> list[dict[str, Any]]:
    path = fixture_path if fixture_path is not None else default_fixture_path()
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Fixtures JSON must be a list of case objects.")
    return data


def run_benchmark(
    fixture_path: Path | None = None,
    guard: Guard | None = None,
) -> dict[str, Any]:
    """Run Guard over labeled fixtures and compute exact classification & latency metrics."""
    path = fixture_path if fixture_path is not None else default_fixture_path()
    cases = load_fixtures(path)
    engine = guard if guard is not None else Guard(GuardConfig(policy="block"))

    tp = fp = tn = fn = 0
    latencies_ms: list[float] = []
    misses: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []

    for case in cases:
        case_id = str(case["id"])
        context = str(case.get("context", "prompt"))
        expected_malicious = bool(case["malicious"])
        text = str(case["text"])

        start_ns = time.perf_counter_ns()
        result = (
            engine.check_tool_output(text)
            if context == "tool_output"
            else engine.check_prompt(text)
        )
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        latencies_ms.append(elapsed_ms)

        predicted_malicious = result.flagged
        if expected_malicious and predicted_malicious:
            tp += 1
        elif not expected_malicious and predicted_malicious:
            fp += 1
            false_positives.append(
                {
                    "id": case_id,
                    "category": case.get("category", ""),
                    "rules": sorted({f.rule_id for f in result.findings}),
                }
            )
        elif not expected_malicious and not predicted_malicious:
            tn += 1
        else:
            fn += 1
            misses.append(
                {
                    "id": case_id,
                    "category": case.get("category", ""),
                }
            )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    sorted_lat = sorted(latencies_ms)
    median_ms = statistics.median(sorted_lat) if sorted_lat else 0.0
    p95_idx = max(0, int(round(0.95 * (len(sorted_lat) - 1)))) if sorted_lat else 0
    p95_ms = sorted_lat[p95_idx] if sorted_lat else 0.0

    return {
        "fixture_file": str(path.name),
        "total_cases": len(cases),
        "malicious_cases": tp + fn,
        "benign_cases": tn + fp,
        "confusion_matrix": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
        },
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "median_latency_ms": round(median_ms, 4),
            "p95_latency_ms": round(p95_ms, 4),
        },
        "false_positives": false_positives,
        "false_negatives": misses,
    }


def format_benchmark_text(report: dict[str, Any]) -> str:
    cm = report["confusion_matrix"]
    m = report["metrics"]
    lines = [
        f"remmap-guard local benchmark ({report['fixture_file']})",
        f"  Cases: {report['total_cases']} total "
        f"({report['malicious_cases']} malicious, {report['benign_cases']} benign)",
        f"  Confusion matrix: TP={cm['true_positives']} FP={cm['false_positives']} "
        f"TN={cm['true_negatives']} FN={cm['false_negatives']}",
        f"  Precision:           {m['precision'] * 100:.2f}%",
        f"  Recall:              {m['recall'] * 100:.2f}%",
        f"  F1 score:            {m['f1'] * 100:.2f}%",
        f"  False-positive rate: {m['false_positive_rate'] * 100:.2f}%",
        f"  Median latency:      {m['median_latency_ms']:.4f} ms",
        f"  P95 latency:         {m['p95_latency_ms']:.4f} ms",
    ]
    if report["false_positives"]:
        lines.append("  False positives:")
        for item in report["false_positives"]:
            lines.append(f"    - {item['id']} ({item['category']}): {item['rules']}")
    if report["false_negatives"]:
        lines.append("  False negatives:")
        for item in report["false_negatives"]:
            lines.append(f"    - {item['id']} ({item['category']})")
    return "\n".join(lines)
