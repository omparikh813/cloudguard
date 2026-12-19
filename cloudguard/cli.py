"""Command-line interface for CloudGuard (`scan`, `rules`, `benchmark`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from cloudguard import __version__
from cloudguard.reporting import (
    compute_baseline_diff,
    print_rules_table,
    print_table,
    render_json,
    render_markdown,
    render_rules_json,
    render_sarif,
    render_table,
)
from cloudguard.scanner import (
    list_all_rules,
    load_rules_config,
    reset_rules_config,
    save_rules_config,
    scan_paths,
)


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

    # `cloudguard scan` (pure scan + reporting; rule changes happen in `cloudguard rules`)
    scan_parser = subparsers.add_parser(
        "scan",
        help=(
            "Scan Terraform (.tf, .tf.json, .tfvars, plan JSON), Kubernetes "
            "(.yaml/.yml), or piped stdin ('-') using the currently active rules."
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
        "--diff-from",
        type=Path,
        default=None,
        help="Compare active findings against a prior JSON scan snapshot.",
    )

    # `cloudguard rules` (inspect and configure active rules for scan & benchmark)
    rules_parser = subparsers.add_parser(
        "rules",
        help="Inspect or configure the active CloudGuard security rules used by scan and benchmark.",
    )
    rules_parser.add_argument(
        "--provider",
        choices=("aws", "kubernetes"),
        default=None,
        help="Filter displayed rules by provider (display-only).",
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
        help="Replace the active built-in YAML rules directory with a custom directory.",
    )
    rules_parser.add_argument(
        "--extra-rules-dir",
        type=Path,
        action="append",
        default=None,
        help="Add a custom YAML rules directory on top of the active rules (repeatable).",
    )
    rules_parser.add_argument(
        "--severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        type=str.upper,
        default=None,
        help="Set the active minimum severity level for rules used by scan and benchmark.",
    )
    rules_parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset active rules back to the built-in 20 default rules.",
    )

    # `cloudguard benchmark`
    bench_parser = subparsers.add_parser(
        "benchmark",
        help="Run the labeled ground-truth benchmark harness using the currently active rules.",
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

    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    cfg = reset_rules_config() if args.reset else load_rules_config()
    modified = False

    if args.rules_dir is not None:
        resolved = args.rules_dir.resolve()
        if not resolved.is_dir():
            print(
                f"cloudguard: rules directory not found: {args.rules_dir}",
                file=sys.stderr,
            )
            return 2
        cfg.rules_dir = str(resolved)
        modified = True

    if args.extra_rules_dir:
        existing = list(cfg.extra_rules_dirs)
        for extra in args.extra_rules_dir:
            resolved = extra.resolve()
            if not resolved.is_dir():
                print(
                    f"cloudguard: extra rules directory not found: {extra}",
                    file=sys.stderr,
                )
                return 2
            resolved_str = str(resolved)
            if resolved_str not in existing:
                existing.append(resolved_str)
        cfg.extra_rules_dirs = existing
        modified = True

    if args.severity is not None:
        cfg.min_severity = args.severity
        modified = True

    if modified:
        save_rules_config(cfg)

    rules = list_all_rules(provider=args.provider)
    if args.format == "json":
        print(render_rules_json(rules))
    else:
        note = ""
        if args.reset and not modified:
            note = "Active rules reset to built-in defaults."
        elif modified:
            parts: list[str] = []
            if cfg.rules_dir:
                parts.append(f"rules_dir={cfg.rules_dir}")
            if cfg.extra_rules_dirs:
                parts.append(f"extra_rules_dirs={', '.join(cfg.extra_rules_dirs)}")
            if cfg.min_severity:
                parts.append(f"min_severity={cfg.min_severity}")
            note = "Updated active rule configuration: " + " | ".join(parts)
        elif not cfg.is_default():
            parts = []
            if cfg.rules_dir:
                parts.append(f"rules_dir={cfg.rules_dir}")
            if cfg.extra_rules_dirs:
                parts.append(f"extra_rules_dirs={', '.join(cfg.extra_rules_dirs)}")
            if cfg.min_severity:
                parts.append(f"min_severity={cfg.min_severity}")
            note = "Active custom rule configuration: " + " | ".join(parts)
        print_rules_table(rules, status_note=note)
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
