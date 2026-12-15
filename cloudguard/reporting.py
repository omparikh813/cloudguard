"""Telemetry, baseline diffing, and report rendering for CloudGuard."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from io import StringIO
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


@dataclass(frozen=True)
class ParseError:
    """Represents a non-fatal parse error encountered during file ingestion."""

    file_path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"file_path": self.file_path, "message": self.message}


@dataclass
class Finding:
    """Represents a single security misconfiguration finding."""

    rule_id: str
    title: str
    description: str
    severity: str
    baseline: str
    provider: str
    resource_type: str
    resource_name: str
    resource_id: str
    file_path: str
    line: int
    remediation: str = ""
    details: str = ""
    suppressed: bool = False
    suppression_reason: str = ""

    @property
    def fingerprint(self) -> str:
        """Deterministic identifier for baseline diffing: rule_id + file_path + resource_id."""
        return f"{self.rule_id}::{self.file_path}::{self.resource_id}"

    def sort_key(self) -> tuple[int, str, int, str, str]:
        return (
            -SEVERITY_ORDER.get(self.severity.upper(), 0),
            self.file_path,
            self.line,
            self.rule_id,
            self.resource_id,
        )

    def to_dict(self) -> dict[str, Any]:
        data = {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "baseline": self.baseline,
            "provider": self.provider,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "resource_id": self.resource_id,
            "file_path": self.file_path,
            "line": self.line,
            "remediation": self.remediation,
            "details": self.details,
        }
        if self.suppressed:
            data["suppressed"] = True
            data["suppression_reason"] = self.suppression_reason
        return data


@dataclass
class ScanTelemetry:
    """Exact deterministic run telemetry recorded for every scan."""

    files_scanned: int
    resources_evaluated: int
    rules_executed: int
    active_findings: dict[str, int]
    suppressed_findings: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "resources_evaluated": self.resources_evaluated,
            "rules_executed": self.rules_executed,
            "active_findings": self.active_findings,
            "suppressed_findings": self.suppressed_findings,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass
class BaselineDiff:
    """Comparison of active findings against a prior JSON scan snapshot."""

    baseline_path: str
    resolved_count: int
    remaining_count: int
    new_count: int
    resolved: list[dict[str, Any]] = field(default_factory=list)
    remaining: list[dict[str, Any]] = field(default_factory=list)
    new: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Complete result of a CloudGuard scan."""

    target_paths: list[str]
    findings: list[Finding]
    suppressed_findings: list[Finding]
    parse_errors: list[ParseError]
    telemetry: ScanTelemetry
    diff: BaselineDiff | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "cloudguard",
            "version": "1.0.0",
            "target_paths": self.target_paths,
            "telemetry": self.telemetry.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
            "parse_errors": [e.to_dict() for e in self.parse_errors],
        }
        if self.diff is not None:
            payload["diff"] = self.diff.to_dict()
        return payload


def summarize_severities(findings: list[Finding]) -> dict[str, int]:
    """Count active findings by severity plus exact total."""
    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "total": 0,
    }
    for finding in findings:
        sev = finding.severity.upper()
        if sev in counts:
            counts[sev] += 1
        counts["total"] += 1
    return counts


def compute_baseline_diff(
    current: ScanReport,
    baseline_payload: dict[str, Any],
    baseline_path: str = "",
) -> BaselineDiff:
    """Compare current active findings against a previous JSON report by deterministic fingerprint."""
    baseline_items = baseline_payload.get("findings", [])
    baseline_map: dict[str, dict[str, Any]] = {}
    for item in baseline_items:
        fp = item.get("fingerprint") or (
            f"{item.get('rule_id', '')}::{item.get('file_path', '')}::{item.get('resource_id', '')}"
        )
        baseline_map[fp] = item

    current_map: dict[str, dict[str, Any]] = {
        f.fingerprint: f.to_dict() for f in current.findings
    }

    resolved_fps = sorted(set(baseline_map) - set(current_map))
    remaining_fps = sorted(set(baseline_map) & set(current_map))
    new_fps = sorted(set(current_map) - set(baseline_map))

    return BaselineDiff(
        baseline_path=baseline_path,
        resolved_count=len(resolved_fps),
        remaining_count=len(remaining_fps),
        new_count=len(new_fps),
        resolved=[baseline_map[fp] for fp in resolved_fps],
        remaining=[current_map[fp] for fp in remaining_fps],
        new=[current_map[fp] for fp in new_fps],
    )


def render_json(report: ScanReport) -> str:
    """Serialize a ScanReport to deterministic pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2)


def render_table(report: ScanReport, width: int = 120) -> str:
    """Render a ScanReport as a rich terminal table with deterministic telemetry."""
    buffer = StringIO()
    console = Console(file=buffer, width=width, force_terminal=False, color_system=None)
    _write_rich_report(console, report)
    return buffer.getvalue()


def print_table(report: ScanReport) -> None:
    """Print a colorized ScanReport directly to stdout using rich."""
    console = Console()
    _write_rich_report(console, report)


def _write_rich_report(console: Console, report: ScanReport) -> None:
    t = report.telemetry
    sev = t.active_findings
    summary = (
        f"Files scanned: [bold]{t.files_scanned}[/bold]  |  "
        f"Resources evaluated: [bold]{t.resources_evaluated}[/bold]  |  "
        f"Rules executed: [bold]{t.rules_executed}[/bold]  |  "
        f"Elapsed: [bold]{t.elapsed_ms:.2f} ms[/bold]\n"
        f"Active findings: [bold]{sev['total']}[/bold] "
        f"(CRITICAL: {sev['CRITICAL']}, HIGH: {sev['HIGH']}, "
        f"MEDIUM: {sev['MEDIUM']}, LOW: {sev['LOW']})  |  "
        f"Suppressed: [bold]{t.suppressed_findings}[/bold]"
    )
    console.print(Panel(summary, title="CloudGuard Security Scan", expand=False))

    if report.findings:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Rule ID", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Baseline", no_wrap=True)
        table.add_column("Resource")
        table.add_column("Location")
        table.add_column("Details")

        for finding in report.findings:
            color = SEVERITY_COLORS.get(finding.severity.upper(), "white")
            location = f"{finding.file_path}:{finding.line}"
            detail_text = finding.details or finding.description
            table.add_row(
                finding.rule_id,
                f"[{color}]{finding.severity}[/{color}]",
                finding.baseline,
                finding.resource_id,
                location,
                detail_text,
            )
        console.print(table)
    else:
        console.print("[green]No active misconfigurations found.[/green]")

    if report.diff is not None:
        d = report.diff
        console.print(
            Panel(
                f"Baseline: {d.baseline_path}\n"
                f"Resolved: [green]{d.resolved_count}[/green]  |  "
                f"Remaining: [yellow]{d.remaining_count}[/yellow]  |  "
                f"New: [red]{d.new_count}[/red]",
                title="Baseline Diff",
                expand=False,
            )
        )

    if report.parse_errors:
        err_table = Table(title="Parse Errors (Skipped Safely)", show_header=True)
        err_table.add_column("File")
        err_table.add_column("Error")
        for err in report.parse_errors:
            err_table.add_row(err.file_path, err.message)
        console.print(err_table)


def render_rules_json(rules: list[dict[str, Any]]) -> str:
    """Serialize rule catalog metadata as JSON."""
    return json.dumps(rules, indent=2)


def print_rules_table(rules: list[dict[str, Any]]) -> None:
    """Print the loaded rule catalog to stdout."""
    console = Console()
    table = Table(title=f"CloudGuard Rule Catalog ({len(rules)} rules)", show_header=True)
    table.add_column("Rule ID", no_wrap=True)
    table.add_column("Engine", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Baseline", no_wrap=True)
    table.add_column("Description")
    for rule in rules:
        sev = str(rule.get("severity", "LOW")).upper()
        color = SEVERITY_COLORS.get(sev, "white")
        table.add_row(
            str(rule["id"]),
            str(rule.get("engine", "yaml")),
            f"[{color}]{sev}[/{color}]",
            str(rule.get("baseline", "")),
            str(rule.get("description", "")),
        )
    console.print(table)
