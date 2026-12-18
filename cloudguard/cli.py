"""Command-line interface for CloudGuard (`scan`, `rules`, `benchmark`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cloudguard import __version__
from cloudguard.reporting import (
    SEVERITY_ORDER,
    compute_baseline_diff,
    print_rules_table,
    print_table,
    render_json,
    render_markdown,
    render_rules_json,
    render_sarif,
    render_table,
)
from cloudguard.scanner import list_all_rules, scan_paths


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudguard",
        description=(
            "CloudGuard — Local-first static security posture scanner for "
            "AWS Terraform and Kubernetes manifests."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"cloudguard {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `cloudguard scan`
    scan_parser = subparsers.add_parser(
        "scan",
        help=(
            "Scan Terraform (.tf, .tf.json, .tfvars, plan JSON), Kubernetes "
            "(.yaml/.yml), or piped stdin ('-')."
        ),
    )
    scan_parser.add_argument(
        "paths",
        nargs="+",
        help="One or more files, directories, or '-' to read rendered manifests from stdin.",
    )
    scan_parser.add_argument(
        "--format",
        choices=("table", "json", "markdown", "sarif"),
        default="table",
        help="Report output format (default: table).",
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Optional output file path. Defaults to stdout.",
    )
    scan_parser.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Replace the built-in YAML rules directory with a custom directory.",
    )
    scan_parser.add_argument(
        "--extra-rules-dir",
        type=Path,
        action="append",
        default=None,
        help="Additional directory of custom YAML rules to layer on top of built-in rules.",
    )
    scan_parser.add_argument(
        "--severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        type=str.upper,
        default=None,
        help="Minimum severity level to evaluate and report.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        type=str.upper,
        default="NONE",
        help="Exit with code 1 if any active finding meets or exceeds this severity (default: NONE).",
    )
    scan_parser.add_argument(
        "--diff-from",
        type=Path,
        default=None,
        help="Compare active findings against a prior JSON scan snapshot.",
    )

    # `cloudguard rules`
    rules_parser = subparsers.add_parser(
        "rules",
        help="List loaded CloudGuard security rules.",
    )
    rules_parser.add_argument(
        "--provider",
        choices=("aws", "kubernetes"),
        default=None,
        help="Filter rules by provider.",
    )
    rules_parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    rules_parser.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Optional custom directory replacing built-in YAML rule files.",
    )
    rules_parser.add_argument(
        "--extra-rules-dir",
        type=Path,
        action="append",
        default=None,
        help="Additional custom YAML rules directory to include.",
    )

    # `cloudguard benchmark`
    bench_parser = subparsers.add_parser(
        "benchmark",
        help="Run the labeled ground-truth benchmark harness.",
    )
    bench_parser.add_argument(
        "--benchmarks-dir",
        type=Path,
        default=None,
        help="Path to the benchmarks directory (defaults to repository benchmarks/).",
    )
    bench_parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    missing = [p for p in args.paths if p != "-" and not Path(p).exists()]
    if missing:
        print(
            f"cloudguard: target path(s) not found: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2

    stdin_text: str | None = None
    if "-" in args.paths:
        stdin_text = sys.stdin.read()

    report = scan_paths(
        args.paths,
        rules_dir=args.rules_dir,
        extra_rules_dirs=args.extra_rules_dir,
        min_severity=args.severity,
        stdin_content=stdin_text,
    )

    if args.diff_from is not None:
        try:
            baseline_data = json.loads(args.diff_from.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"cloudguard: failed to load baseline '{args.diff_from}': {exc}",
                file=sys.stderr,
            )
            return 2
        report.diff = compute_baseline_diff(
            report, baseline_data, baseline_path=str(args.diff_from)
        )

    if args.format == "json":
        rendered = render_json(report)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
    elif args.format == "markdown":
        rendered = render_markdown(report)
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
    elif args.format == "sarif":
        rendered = render_sarif(report)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
    else:
        if args.output:
            args.output.write_text(render_table(report), encoding="utf-8")
        else:
            print_table(report)

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(
            SEVERITY_ORDER.get(f.severity.upper(), 0) >= threshold
            for f in report.findings
        ):
            return 1

    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = list_all_rules(
        rules_dir=args.rules_dir,
        extra_rules_dirs=args.extra_rules_dir,
        provider=args.provider,
    )
    if args.format == "json":
        print(render_rules_json(rules))
    else:
        print_rules_table(rules)
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    bench_dir = (
        args.benchmarks_dir
        or Path(__file__).resolve().parent.parent / "benchmarks"
    )
    runner_path = bench_dir / "run_benchmark.py"
    if not runner_path.is_file():
        print(
            f"cloudguard: benchmark runner not found at {runner_path}",
            file=sys.stderr,
        )
        return 2

    import importlib.util

    spec = importlib.util.spec_from_file_location("cloudguard_benchmark", runner_path)
    if spec is None or spec.loader is None:
        print("cloudguard: unable to load benchmark runner", file=sys.stderr)
        return 2
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return int(module.run_cli(benchmarks_dir=bench_dir, output_format=args.format))


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "benchmark":
        return _cmd_benchmark(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
