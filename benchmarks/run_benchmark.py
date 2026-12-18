"""Ground-truth benchmark harness computing commit-stamped TP, FP, FN, Precision, Recall, and F1."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel

from cloudguard.scanner import scan_paths


def _git_commit_sha(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip() or "uncommitted"
    except Exception:
        return "uncommitted"


def run_benchmark(benchmarks_dir: Path | None = None) -> dict[str, Any]:
    """Run CloudGuard against vulnerable/ and secure/ fixtures and compare with expected_findings.json."""
    bdir = (benchmarks_dir or Path(__file__).resolve().parent).resolve()
    manifest_path = bdir / "expected_findings.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_entries = manifest.get("expected_findings", [])

    expected_keys: set[tuple[str, str, str]] = {
        (str(e["rule_id"]), str(e["file_path"]), str(e["resource_id"]))
        for e in expected_entries
    }

    scan_targets = [
        d for d in (bdir / "vulnerable", bdir / "secure") if d.exists()
    ]

    observed_keys: set[tuple[str, str, str]] = set()
    files_scanned = 0
    resources_evaluated = 0
    rules_executed = 0
    elapsed_ms = 0.0
    parse_error_count = 0

    if scan_targets:
        for subdir in scan_targets:
            sub_report = scan_paths([subdir])
            files_scanned += sub_report.telemetry.files_scanned
            resources_evaluated += sub_report.telemetry.resources_evaluated
            rules_executed = max(rules_executed, sub_report.telemetry.rules_executed)
            elapsed_ms += sub_report.telemetry.elapsed_ms
            parse_error_count += len(sub_report.parse_errors)
            prefix = subdir.name
            for finding in sub_report.findings:
                observed_keys.add(
                    (finding.rule_id, f"{prefix}/{finding.file_path}", finding.resource_id)
                )
    else:
        report = scan_paths([bdir])
        files_scanned = report.telemetry.files_scanned
        resources_evaluated = report.telemetry.resources_evaluated
        rules_executed = report.telemetry.rules_executed
        elapsed_ms = report.telemetry.elapsed_ms
        parse_error_count = len(report.parse_errors)
        for finding in report.findings:
            observed_keys.add((finding.rule_id, finding.file_path, finding.resource_id))

    tp_set = expected_keys & observed_keys
    fp_set = observed_keys - expected_keys
    fn_set = expected_keys - observed_keys

    tp = len(tp_set)
    fp = len(fp_set)
    fn = len(fn_set)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    rules_covered = sorted({rule_id for rule_id, _, _ in tp_set})

    return {
        "commit": _git_commit_sha(bdir.parent),
        "files_scanned": files_scanned,
        "resources_evaluated": resources_evaluated,
        "rules_executed": rules_executed,
        "rules_covered": len(rules_covered),
        "parse_errors": parse_error_count,
        "elapsed_ms": round(elapsed_ms, 3),
        "expected_count": len(expected_keys),
        "observed_count": len(observed_keys),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positives": [
            {"rule_id": r, "file_path": f, "resource_id": res}
            for r, f, res in sorted(fp_set)
        ],
        "false_negatives": [
            {"rule_id": r, "file_path": f, "resource_id": res}
            for r, f, res in sorted(fn_set)
        ],
    }


def run_cli(
    benchmarks_dir: Path | None = None, output_format: str = "table"
) -> int:
    result = run_benchmark(benchmarks_dir)
    if output_format == "json":
        print(json.dumps(result, indent=2))
    else:
        console = Console()
        console.print(
            Panel(
                f"Commit: [bold]{result['commit']}[/bold]  |  "
                f"Files: [bold]{result['files_scanned']}[/bold]  |  "
                f"Resources: [bold]{result['resources_evaluated']}[/bold]  |  "
                f"Rules covered: [bold]{result['rules_covered']}/{result['rules_executed']}[/bold]  |  "
                f"Elapsed: [bold]{result['elapsed_ms']:.2f} ms[/bold]\n"
                f"Expected: {result['expected_count']}  |  Observed: {result['observed_count']}  |  "
                f"Parse errors: {result['parse_errors']}\n"
                f"TP: [green]{result['tp']}[/green]  |  "
                f"FP: [red]{result['fp']}[/red]  |  "
                f"FN: [yellow]{result['fn']}[/yellow]\n"
                f"Precision: [bold]{result['precision']:.4f}[/bold]  |  "
                f"Recall: [bold]{result['recall']:.4f}[/bold]  |  "
                f"F1: [bold]{result['f1']:.4f}[/bold]",
                title="CloudGuard Ground-Truth Benchmark",
                expand=False,
            )
        )
    return 0 if (result["fp"] == 0 and result["fn"] == 0 and result["parse_errors"] == 0) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CloudGuard ground-truth benchmarks.")
    parser.add_argument("--benchmarks-dir", type=Path, default=None)
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args()
    return run_cli(benchmarks_dir=args.benchmarks_dir, output_format=args.format)


if __name__ == "__main__":
    raise SystemExit(main())
