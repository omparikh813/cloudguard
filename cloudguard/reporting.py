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

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SARIF_SECURITY_SEVERITY: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.5",
    "LOW": "3.0",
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


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(report: ScanReport) -> str:
    """Render a ScanReport as GitHub-Flavored Markdown."""
    t = report.telemetry
    sev = t.active_findings
    lines: list[str] = [
        "# CloudGuard Security Scan Report",
        "",
        "## Scan Telemetry",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Files scanned | {t.files_scanned} |",
        f"| Resources evaluated | {t.resources_evaluated} |",
        f"| Rules executed | {t.rules_executed} |",
        f"| Active findings | {sev['total']} (CRITICAL: {sev['CRITICAL']}, HIGH: {sev['HIGH']}, MEDIUM: {sev['MEDIUM']}, LOW: {sev['LOW']}) |",
        f"| Suppressed findings | {t.suppressed_findings} |",
        f"| Elapsed (ms) | {t.elapsed_ms:.2f} |",
        "",
    ]

    lines.append("## Active Findings")
    lines.append("")
    if report.findings:
        lines.extend(
            [
                "| Rule ID | Severity | Baseline | Resource | Location | Details |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            detail = _md_escape(f.details or f.description)
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {_md_escape(f.baseline)} "
                f"| `{_md_escape(f.resource_id)}` | `{_md_escape(f.file_path)}:{f.line}` | {detail} |"
            )
    else:
        lines.append("No active misconfigurations found.")
    lines.append("")

    if report.suppressed_findings:
        lines.extend(
            [
                "## Suppressed Findings",
                "",
                "| Rule ID | Severity | Resource | Location | Reason |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.suppressed_findings:
            lines.append(
                f"| `{f.rule_id}` | {f.severity} | `{_md_escape(f.resource_id)}` "
                f"| `{_md_escape(f.file_path)}:{f.line}` | {_md_escape(f.suppression_reason)} |"
            )
        lines.append("")

    if report.diff is not None:
        d = report.diff
        lines.extend(
            [
                "## Baseline Remediation Diff",
                "",
                f"- **Baseline:** `{d.baseline_path}`",
                f"- **Resolved:** {d.resolved_count}",
                f"- **Remaining:** {d.remaining_count}",
                f"- **New:** {d.new_count}",
                "",
            ]
        )

    if report.parse_errors:
        lines.extend(
            [
                "## Parse Errors (Skipped Safely)",
                "",
                "| File | Error |",
                "| :--- | :--- |",
            ]
        )
        for err in report.parse_errors:
            lines.append(f"| `{_md_escape(err.file_path)}` | {_md_escape(err.message)} |")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_sarif(report: ScanReport) -> str:
    """Render a ScanReport as SARIF 2.1.0 JSON for GitHub Code Scanning and CI tools."""
    all_findings = list(report.findings) + list(report.suppressed_findings)

    rules_index: dict[str, dict[str, Any]] = {}
    for f in all_findings:
        if f.rule_id in rules_index:
            continue
        sev = f.severity.upper()
        tags = ["security", f.provider]
        if f.baseline:
            tags.append(f.baseline)
        rules_index[f.rule_id] = {
            "id": f.rule_id,
            "name": f.title or f.rule_id,
            "shortDescription": {"text": f.title or f.rule_id},
            "fullDescription": {"text": f.description or f.title},
            "help": {
                "text": f.remediation or f.description,
                "markdown": f"**{f.rule_id} — {f.title}**\n\n{f.description}\n\n**Remediation:** {f.remediation}",
            },
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(sev, "warning")},
            "properties": {
                "tags": tags,
                "precision": "high",
                "security-severity": SARIF_SECURITY_SEVERITY.get(sev, "5.0"),
            },
        }

    results: list[dict[str, Any]] = []
    for f in all_findings:
        sev = f.severity.upper()
        msg_text = f"{f.resource_id}: {f.details or f.description}"
        result_entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(sev, "warning"),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": max(1, int(f.line))},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": f.fingerprint,
            },
            "properties": {
                "severity": sev,
                "baseline": f.baseline,
                "resource_id": f.resource_id,
            },
        }
        if f.suppressed:
            result_entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": f.suppression_reason or "Inline guard:ignore directive",
                }
            ]
        results.append(result_entry)

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CloudGuard",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/omparikh813/cloudguard",
                        "rules": [rules_index[k] for k in sorted(rules_index)],
                    }
                },
                "results": results,
                "properties": {
                    "telemetry": report.telemetry.to_dict(),
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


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

    if report.suppressed_findings:
        sup_table = Table(title="Suppressed Findings (guard:ignore)", show_header=True)
        sup_table.add_column("Rule ID", no_wrap=True)
        sup_table.add_column("Resource")
        sup_table.add_column("Location")
        sup_table.add_column("Reason")
        for f in report.suppressed_findings:
            sup_table.add_row(
                f.rule_id,
                f.resource_id,
                f"{f.file_path}:{f.line}",
                f.suppression_reason,
            )
        console.print(sup_table)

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


def print_rules_table(rules: list[dict[str, Any]], status_note: str = "") -> None:
    """Print the loaded rule catalog to stdout."""
    console = Console()
    if status_note:
        console.print(f"[bold cyan]{status_note}[/bold cyan]")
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
