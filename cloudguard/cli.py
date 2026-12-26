"""Command-line interface for CloudGuard (`scan`, `rules`, `benchmark`)."""

from __future__ import annotations

import argparse
import json
import re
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

FORMAT_EXTENSIONS: dict[str, str] = {
    "table": "txt",
    "json": "json",
    "markdown": "md",
    "sarif": "sarif",
}


def _target_report_stem(paths: list[str]) -> str:
    """Derive a clean filename stem from the scanned file(s)/directory(ies)."""
    parts: list[str] = []
    for raw in paths[:3]:
        if raw == "-":
            parts.append("stdin")
            continue
        p = Path(raw).resolve()
        if p.is_file():
            name = p.name
            if name.lower().endswith(".tf.json"):
                base = name[:-8]
            else:
                base = p.stem
        else:
            base = p.name
        cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", base).strip("_")
        if cleaned:
            parts.append(cleaned)
    return "_".join(parts) if parts else "scan"


def _build_report_path(paths: list[str], fmt: str) -> Path:
    stem = _target_report_stem(paths)
    ext = FORMAT_EXTENSIONS[fmt]
    return Path("reports") / f"{stem}_report.{ext}"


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
        default=None,
        help=(
            "Report output format. When specified, saves to reports/<name>_report.<ext> "
            "by default (unless --no-save is passed). Omit to print a table to the terminal."
        ),
    )
    scan_parser.add_argument(
        "--no-save",
        action="store_true",
        help="Print formatted output directly to the terminal instead of saving to reports/.",
    )
    scan_parser.add_argument(
        "--diff-from",
        type=Path,
        default=None,
        help="Compare active findings against a prior JSON scan snapshot.",
    )

    # `cloudguard rules` (inspect and configure active rules for scan)
    rules_parser = subparsers.add_parser(
        "rules",
        help="Inspect or configure the active CloudGuard security rules used by scan.",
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
        help="Set the active minimum severity level for rules used by scan.",
    )
    rules_parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset active rules back to the built-in 37 default rules.",
    )

    # `cloudguard benchmark`
    bench_parser = subparsers.add_parser(
        "benchmark",
        help="Run the labeled ground-truth benchmark harness against the 37 built-in default rules.",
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

    # Plain `cloudguard scan <paths>` (no --format) prints Rich table directly to terminal.
    # When --format is explicitly specified, save to reports/<name>_report.<ext> unless --no-save.
    save_to_file = args.format is not None and not args.no_save
    fmt = args.format or "table"

    if fmt == "json":
        rendered = render_json(report) + "\n"
    elif fmt == "markdown":
        rendered = render_markdown(report)
    elif fmt == "sarif":
        rendered = render_sarif(report) + "\n"
    else:
        rendered = render_table(report) if save_to_file else ""

    if save_to_file:
        out_path = _build_report_path(args.paths, fmt)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Report saved to {out_path.as_posix()}")
    else:
        if fmt == "table":
            print_table(report)
        else:
            print(rendered, end="")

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
    bench_dir = Path(__file__).resolve().parent.parent / "benchmarks"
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
