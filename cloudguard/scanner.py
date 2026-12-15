"""Discovery, HCL2/YAML parsing, resource normalization, and hybrid rule engine."""

from __future__ import annotations

import fnmatch
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import hcl2
import yaml

from cloudguard.checks import PYTHON_RULES, PythonRule
from cloudguard.reporting import (
    SEVERITY_ORDER,
    Finding,
    ParseError,
    ScanReport,
    ScanTelemetry,
    summarize_severities,
)

CLUSTER_SCOPED_K8S_KINDS: frozenset[str] = frozenset(
    {
        "ClusterRole",
        "ClusterRoleBinding",
        "Namespace",
        "Node",
        "PersistentVolume",
        "StorageClass",
        "CustomResourceDefinition",
    }
)

K8S_WORKLOAD_KINDS: frozenset[str] = frozenset(
    {
        "Pod",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
        "ReplicationController",
        "Job",
        "CronJob",
    }
)

_TF_BLOCK_LINE_RE = re.compile(
    r'^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{',
    re.MULTILINE,
)

_JSONENCODE_RE = re.compile(
    r"^\s*(?:\$\{)?\s*jsonencode\((.*)\)\s*\}?\s*$",
    re.DOTALL,
)

_HCL2_OPTIONS = (
    hcl2.SerializationOptions(
        with_comments=False,
        with_meta=False,
        explicit_blocks=False,
        preserve_heredocs=False,
        strip_string_quotes=True,
    )
    if hasattr(hcl2, "SerializationOptions")
    else None
)


@dataclass
class ResourceRecord:
    """Unified schema for normalized Terraform and Kubernetes resources."""

    provider: str
    resource_type: str
    name: str
    file_path: str
    line: int
    attributes: dict[str, Any]
    resource_id: str = ""
    namespace: str | None = None
    container_lines: dict[tuple[str, int], int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.resource_id:
            if self.provider == "kubernetes":
                if self.namespace:
                    self.resource_id = f"{self.resource_type}/{self.namespace}/{self.name}"
                else:
                    self.resource_id = f"{self.resource_type}/{self.name}"
            else:
                self.resource_id = f"{self.resource_type}.{self.name}"


class _LineTrackingLoader(yaml.SafeLoader):
    """PyYAML SafeLoader that attaches 1-indexed start line numbers to mapping nodes."""


def _construct_mapping_with_line(
    loader: _LineTrackingLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[str, Any]:
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


_LineTrackingLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_with_line,
)


def default_rules_dir() -> Path:
    """Return the default bundled rules/ directory path."""
    return Path(__file__).resolve().parent.parent / "rules"


def _loads_hcl2(text: str) -> dict[str, Any]:
    if _HCL2_OPTIONS is not None:
        return hcl2.loads(text, serialization_options=_HCL2_OPTIONS)
    return hcl2.loads(text)


# ---------------------------------------------------------------------------
# .gitignore handling and file discovery
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _GitignoreRule:
    base_dir: Path
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool


class _GitignoreMatcher:
    """Lightweight .gitignore matcher supporting nested .gitignore files."""

    def __init__(self) -> None:
        self._rules: list[_GitignoreRule] = []

    def add_file(self, gitignore_path: Path) -> None:
        if not gitignore_path.is_file():
            return
        try:
            lines = gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return

        base_dir = gitignore_path.parent
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            dir_only = line.endswith("/")
            if dir_only:
                line = line.rstrip("/")
            anchored = line.startswith("/") or "/" in line
            pattern = line.lstrip("/")
            if not pattern:
                continue
            self._rules.append(
                _GitignoreRule(
                    base_dir=base_dir,
                    pattern=pattern,
                    negated=negated,
                    dir_only=dir_only,
                    anchored=anchored,
                )
            )

    def is_ignored(self, path: Path, is_dir: bool) -> bool:
        ignored = False
        for rule in self._rules:
            try:
                rel = path.relative_to(rule.base_dir).as_posix()
            except ValueError:
                continue

            if rule.dir_only and not is_dir:
                # A directory pattern also ignores descendants inside that directory.
                parts = rel.split("/")
                matched = any(
                    fnmatch.fnmatch(part, rule.pattern)
                    or fnmatch.fnmatch("/".join(parts[: idx + 1]), rule.pattern)
                    for idx, part in enumerate(parts[:-1])
                )
            elif rule.anchored:
                matched = fnmatch.fnmatch(rel, rule.pattern)
            else:
                matched = fnmatch.fnmatch(path.name, rule.pattern) or fnmatch.fnmatch(
                    rel, f"**/{rule.pattern}"
                )

            if matched:
                ignored = not rule.negated
        return ignored


def _is_terraform_plan_json(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    return "planned_values" in data and (
        "format_version" in data or "terraform_version" in data
    )


def _display_path(file_path: Path, base_root: Path | None) -> str:
    if base_root is not None:
        try:
            return file_path.resolve().relative_to(base_root.resolve()).as_posix()
        except ValueError:
            pass
    try:
        return file_path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def discover_files(target_paths: list[Path]) -> list[tuple[Path, Path | None]]:
    """Recursively discover candidate IaC and Kubernetes files respecting .gitignore."""
    discovered: list[tuple[Path, Path | None]] = []
    seen: set[Path] = set()

    for raw_target in target_paths:
        target = raw_target.resolve()
        if not target.exists():
            continue

        if target.is_file():
            if target not in seen:
                seen.add(target)
                discovered.append((target, target.parent))
            continue

        matcher = _GitignoreMatcher()
        # Walk deterministically in sorted order
        stack: list[Path] = [target]
        while stack:
            current = stack.pop(0)
            matcher.add_file(current / ".gitignore")
            try:
                entries = sorted(current.iterdir(), key=lambda p: p.name)
            except OSError:
                continue

            subdirs: list[Path] = []
            for entry in entries:
                if entry.name == ".git":
                    continue
                is_dir = entry.is_dir()
                if matcher.is_ignored(entry, is_dir=is_dir):
                    continue
                if is_dir:
                    subdirs.append(entry)
                elif entry.is_file():
                    name_lower = entry.name.lower()
                    if (
                        name_lower.endswith(".tf")
                        or name_lower.endswith(".tf.json")
                        or name_lower.endswith(".tfvars")
                        or name_lower.endswith(".yaml")
                        or name_lower.endswith(".yml")
                        or name_lower.endswith(".json")
                    ):
                        if entry not in seen:
                            seen.add(entry)
                            discovered.append((entry, target))
            stack = subdirs + stack

    discovered.sort(key=lambda pair: _display_path(pair[0], pair[1]))
    return discovered


# ---------------------------------------------------------------------------
# File parsers and ResourceRecord normalizers
# ---------------------------------------------------------------------------


def _find_tf_block_lines(text: str) -> dict[tuple[str, str, str], int]:
    """Map (block_kind, resource_type, resource_name) -> 1-indexed line number."""
    locations: dict[tuple[str, str, str], int] = {}
    for match in _TF_BLOCK_LINE_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        key = (match.group(1), match.group(2), match.group(3))
        locations.setdefault(key, line_no)
    return locations


def _find_json_key_line(text: str, key: str) -> int:
    match = re.search(rf'"{re.escape(key)}"\s*:', text)
    if match:
        return text.count("\n", 0, match.start()) + 1
    return 1


def _parse_tf_blocks(
    parsed: dict[str, Any],
    display_path: str,
    block_lines: dict[tuple[str, str, str], int],
    raw_text: str = "",
) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []

    def _iter_block_entries(section: Any):
        if isinstance(section, list):
            for entry in section:
                if isinstance(entry, dict):
                    for rtype, instances in entry.items():
                        yield rtype, instances
        elif isinstance(section, dict):
            for rtype, instances in section.items():
                yield rtype, instances

    for block_kind, prefix in (("resource", ""), ("data", "data.")):
        for rtype, instances in _iter_block_entries(parsed.get(block_kind)):
            if not isinstance(instances, dict):
                continue
            for rname, attrs in instances.items():
                if not isinstance(attrs, dict):
                    continue
                line = block_lines.get((block_kind, rtype, rname))
                if line is None:
                    line = _find_json_key_line(raw_text, rname) if raw_text else 1
                full_type = f"{prefix}{rtype}"
                records.append(
                    ResourceRecord(
                        provider="aws",
                        resource_type=full_type,
                        name=rname,
                        file_path=display_path,
                        line=line,
                        attributes=attrs,
                        resource_id=f"{full_type}.{rname}",
                    )
                )

    return records


def _parse_terraform_plan(
    data: dict[str, Any], display_path: str, raw_text: str
) -> list[ResourceRecord]:
    records: list[ResourceRecord] = []

    def _walk_module(module: dict[str, Any]) -> None:
        for res in module.get("resources", []) or []:
            if not isinstance(res, dict):
                continue
            rtype = res.get("type")
            rname = res.get("name")
            if not rtype or not rname:
                continue
            mode = res.get("mode", "managed")
            full_type = f"data.{rtype}" if mode == "data" else str(rtype)
            address = str(res.get("address") or f"{full_type}.{rname}")
            values = res.get("values")
            attrs = values if isinstance(values, dict) else {}
            line = _find_json_key_line(raw_text, address)
            records.append(
                ResourceRecord(
                    provider="aws",
                    resource_type=full_type,
                    name=str(rname),
                    file_path=display_path,
                    line=line,
                    attributes=attrs,
                    resource_id=address,
                )
            )
        for child in module.get("child_modules", []) or []:
            if isinstance(child, dict):
                _walk_module(child)

    planned = data.get("planned_values")
    if isinstance(planned, dict) and isinstance(planned.get("root_module"), dict):
        _walk_module(planned["root_module"])

    return records


def _strip_line_markers(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_line_markers(v)
            for k, v in obj.items()
            if k != "__line__"
        }
    if isinstance(obj, list):
        return [_strip_line_markers(item) for item in obj]
    return obj


def _extract_k8s_pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = doc.get("kind", "")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_spec = spec.get("jobTemplate", {})
        if isinstance(job_spec, dict):
            inner_spec = job_spec.get("spec", {})
            if isinstance(inner_spec, dict):
                tpl = inner_spec.get("template", {})
                if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
                    return tpl["spec"]
        return {}
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        return tpl["spec"]
    return {}


def _extract_k8s_container_lines(doc: dict[str, Any]) -> dict[tuple[str, int], int]:
    lines: dict[tuple[str, int], int] = {}
    pod_spec = _extract_k8s_pod_spec(doc)
    for section in ("containers", "initContainers", "ephemeralContainers"):
        items = pod_spec.get(section)
        if not isinstance(items, list):
            continue
        for idx, item in enumerate(items):
            if isinstance(item, dict) and isinstance(item.get("__line__"), int):
                lines[(section, idx)] = item["__line__"]
    return lines


def parse_file(
    file_path: Path, display_path: str
) -> tuple[bool, list[ResourceRecord], list[ParseError]]:
    """Parse a single candidate file.

    Returns (counted_as_scanned, records, parse_errors).
    Non-IaC JSON or non-Kubernetes YAML files return (False, [], []).
    """
    name_lower = file_path.name.lower()
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        return True, [], [ParseError(file_path=display_path, message=str(exc))]

    # Terraform .tf
    if name_lower.endswith(".tf"):
        try:
            parsed = _loads_hcl2(raw_text)
        except Exception as exc:
            return True, [], [ParseError(file_path=display_path, message=f"HCL2 parse error: {exc}")]
        block_lines = _find_tf_block_lines(raw_text)
        records = _parse_tf_blocks(parsed, display_path, block_lines, raw_text)
        return True, records, []

    # Terraform .tfvars
    if name_lower.endswith(".tfvars"):
        try:
            parsed = _loads_hcl2(raw_text)
        except Exception as exc:
            return True, [], [ParseError(file_path=display_path, message=f"TFVars parse error: {exc}")]
        rec = ResourceRecord(
            provider="aws",
            resource_type="terraform_tfvars",
            name=file_path.name,
            file_path=display_path,
            line=1,
            attributes=parsed if isinstance(parsed, dict) else {},
            resource_id=f"tfvars.{file_path.name}",
        )
        return True, [rec], []

    # Terraform .tf.json
    if name_lower.endswith(".tf.json"):
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return True, [], [ParseError(file_path=display_path, message=f"JSON parse error: {exc}")]
        if not isinstance(parsed, dict):
            return True, [], [ParseError(file_path=display_path, message="Top-level .tf.json value must be an object")]
        records = _parse_tf_blocks(parsed, display_path, {}, raw_text)
        return True, records, []

    # Terraform plan JSON (terraform show -json)
    if name_lower.endswith(".json"):
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return False, [], []
        if not _is_terraform_plan_json(parsed):
            return False, [], []
        records = _parse_terraform_plan(parsed, display_path, raw_text)
        return True, records, []

    # Kubernetes multi-document YAML (.yaml / .yml)
    if name_lower.endswith(".yaml") or name_lower.endswith(".yml"):
        try:
            docs = list(yaml.load_all(raw_text, Loader=_LineTrackingLoader))
        except yaml.YAMLError as exc:
            return True, [], [ParseError(file_path=display_path, message=f"YAML parse error: {exc}")]

        records: list[ResourceRecord] = []
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            api_version = doc.get("apiVersion")
            kind = doc.get("kind")
            if not isinstance(api_version, str) or not isinstance(kind, str):
                continue
            if not api_version.strip() or not kind.strip():
                continue

            doc_line = doc.get("__line__", 1)
            container_lines = _extract_k8s_container_lines(doc)
            clean_doc = _strip_line_markers(doc)

            metadata = clean_doc.get("metadata")
            meta_dict = metadata if isinstance(metadata, dict) else {}
            name = str(meta_dict.get("name") or "<unnamed>")
            if kind in CLUSTER_SCOPED_K8S_KINDS:
                namespace = None
            else:
                ns = meta_dict.get("namespace")
                namespace = str(ns) if ns else "default"

            records.append(
                ResourceRecord(
                    provider="kubernetes",
                    resource_type=kind,
                    name=name,
                    file_path=display_path,
                    line=doc_line,
                    attributes=clean_doc,
                    namespace=namespace,
                    container_lines=container_lines,
                )
            )

        if not records:
            return False, [], []
        return True, records, []

    return False, [], []


# ---------------------------------------------------------------------------
# Declarative YAML rule loading and condition evaluation
# ---------------------------------------------------------------------------


def load_yaml_rules(rules_dir: Path | None = None) -> list[dict[str, Any]]:
    """Load declarative YAML rules from rules/*.yml in deterministic order."""
    directory = rules_dir or default_rules_dir()
    if not directory.is_dir():
        return []

    rules: list[dict[str, Any]] = []
    for yml_path in sorted(directory.glob("*.yml")):
        data = yaml.safe_load(yml_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        for rule in data.get("rules", []) or []:
            if isinstance(rule, dict) and "id" in rule:
                rule_copy = dict(rule)
                rule_copy.setdefault("engine", "yaml")
                rules.append(rule_copy)
    return rules


def list_all_rules(
    rules_dir: Path | None = None, provider: str | None = None
) -> list[dict[str, Any]]:
    """Return unified metadata for all YAML and Python rules sorted by rule ID."""
    all_rules: list[dict[str, Any]] = []
    for rule in load_yaml_rules(rules_dir):
        all_rules.append(
            {
                "id": rule["id"],
                "title": rule.get("title", ""),
                "description": rule.get("description", ""),
                "severity": str(rule.get("severity", "LOW")).upper(),
                "baseline": rule.get("baseline", ""),
                "provider": rule.get("provider", ""),
                "engine": "yaml",
                "remediation": rule.get("remediation", ""),
            }
        )
    for py_rule in PYTHON_RULES:
        all_rules.append(py_rule.to_metadata())

    if provider:
        target = provider.strip().lower()
        all_rules = [r for r in all_rules if str(r.get("provider", "")).lower() == target]

    all_rules.sort(key=lambda r: r["id"])
    return all_rules


def _resolve_path(data: Any, dotted_path: str) -> tuple[bool, Any]:
    """Traverse dotted path into nested dicts. Returns (found, value)."""
    current = data
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def evaluate_condition(cond: dict[str, Any], ctx: dict[str, Any]) -> bool:
    """Evaluate a declarative YAML condition tree against a context dict."""
    if "all" in cond:
        return all(evaluate_condition(sub, ctx) for sub in cond["all"])
    if "any" in cond:
        return any(evaluate_condition(sub, ctx) for sub in cond["any"])
    if "not" in cond:
        return not evaluate_condition(cond["not"], ctx)

    path = cond.get("path")
    if not isinstance(path, str):
        return False

    found, value = _resolve_path(ctx, path)

    if "exists" in cond:
        expected = bool(cond["exists"])
        if found != expected:
            return False

    if "equals" in cond:
        expected_val = cond["equals"]
        if (
            not found
            or isinstance(value, bool) != isinstance(expected_val, bool)
            or value != expected_val
        ):
            return False

    if "not_equals" in cond:
        expected_val = cond["not_equals"]
        if (
            found
            and isinstance(value, bool) == isinstance(expected_val, bool)
            and value == expected_val
        ):
            return False

    if "in" in cond:
        if not found or value not in cond["in"]:
            return False

    if "not_in" in cond:
        if found and value in cond["not_in"]:
            return False

    if "contains" in cond:
        needle = cond["contains"]
        if not found:
            return False
        if isinstance(value, (list, tuple, set)):
            if needle not in value:
                return False
        elif isinstance(value, str):
            if str(needle) not in value:
                return False
        else:
            return False

    if "contains_any" in cond:
        needles = cond["contains_any"]
        if not found:
            return False
        if isinstance(value, (list, tuple, set)):
            if not any(n in value for n in needles):
                return False
        elif isinstance(value, str):
            if not any(str(n) in value for n in needles):
                return False
        else:
            return False

    if "not_contains" in cond:
        needle = cond["not_contains"]
        if found:
            if isinstance(value, (list, tuple, set)) and needle in value:
                return False
            if isinstance(value, str) and str(needle) in value:
                return False

    if "matches_regex" in cond:
        if not found or not isinstance(value, str):
            return False
        if re.search(cond["matches_regex"], value) is None:
            return False

    if "is_true" in cond:
        expected = bool(cond["is_true"])
        is_t = found and value is True
        if is_t != expected:
            return False

    return True


def _decode_policy_document(raw: Any) -> dict[str, Any] | None:
    """Decode a Terraform IAM policy attribute (JSON string, jsonencode(...), or dict)."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    # Handle ${jsonencode({...})} or jsonencode({...})
    match = _JSONENCODE_RE.match(text)
    if match:
        inner = match.group(1).strip()
        try:
            parsed = _loads_hcl2(f"_ = {inner}")
            doc = parsed.get("_")
            if isinstance(doc, dict):
                return doc
        except Exception:
            return None

    # Handle literal JSON string or heredoc JSON
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                return doc
        except json.JSONDecodeError:
            return None

    return None


def _normalize_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _extract_iam_statements(record: ResourceRecord) -> list[dict[str, Any]]:
    """Extract normalized IAM statements from Terraform IAM resources and data sources."""
    statements: list[dict[str, Any]] = []

    if record.resource_type == "data.aws_iam_policy_document":
        raw_stmts = record.attributes.get("statement") or []
        if isinstance(raw_stmts, dict):
            raw_stmts = [raw_stmts]
        for stmt in raw_stmts:
            if not isinstance(stmt, dict):
                continue
            statements.append(
                {
                    "Effect": str(stmt.get("effect") or "Allow"),
                    "Action": _normalize_str_list(stmt.get("actions")),
                    "Resource": _normalize_str_list(stmt.get("resources")),
                    "Principal": stmt.get("principals"),
                    "source_field": "statement",
                }
            )
        return statements

    for field_name in ("policy", "assume_role_policy"):
        raw = record.attributes.get(field_name)
        if raw is None:
            continue
        doc = _decode_policy_document(raw)
        if not isinstance(doc, dict):
            continue
        raw_stmts = doc.get("Statement") or doc.get("statement") or []
        if isinstance(raw_stmts, dict):
            raw_stmts = [raw_stmts]
        for stmt in raw_stmts:
            if not isinstance(stmt, dict):
                continue
            statements.append(
                {
                    "Effect": str(stmt.get("Effect") or stmt.get("effect") or "Allow"),
                    "Action": _normalize_str_list(stmt.get("Action") or stmt.get("action")),
                    "Resource": _normalize_str_list(
                        stmt.get("Resource") or stmt.get("resource")
                    ),
                    "Principal": stmt.get("Principal") or stmt.get("principal"),
                    "source_field": field_name,
                }
            )

    return statements


def _extract_k8s_containers(record: ResourceRecord) -> list[tuple[str, int, dict[str, Any]]]:
    """Extract (container_name, line, context_dict) for every container in a K8s workload."""
    pod_spec = _extract_k8s_pod_spec(record.attributes)
    if not pod_spec:
        return []

    pod_sc = pod_spec.get("securityContext")
    pod_sc_dict = pod_sc if isinstance(pod_sc, dict) else {}

    results: list[tuple[str, int, dict[str, Any]]] = []
    for section in ("containers", "initContainers", "ephemeralContainers"):
        items = pod_spec.get(section)
        if not isinstance(items, list):
            continue
        for idx, container in enumerate(items):
            if not isinstance(container, dict):
                continue
            cname = str(container.get("name") or f"{section}-{idx}")
            c_sc = container.get("securityContext")
            c_sc_dict = c_sc if isinstance(c_sc, dict) else {}
            effective_sc = {**pod_sc_dict, **c_sc_dict}
            line = record.container_lines.get((section, idx), record.line)
            ctx = dict(container)
            ctx["name"] = cname
            ctx["securityContext"] = c_sc_dict
            ctx["podSecurityContext"] = pod_sc_dict
            ctx["effectiveSecurityContext"] = effective_sc
            results.append((cname, line, ctx))

    return results


def _evaluate_yaml_rule(
    rule: dict[str, Any], records: list[ResourceRecord]
) -> list[Finding]:
    """Evaluate a single declarative YAML rule against all matching resources."""
    target_types = set(rule.get("resource_types", []))
    target_mode = rule.get("target", "resource")
    condition = rule.get("when", {})
    findings: list[Finding] = []

    for rec in records:
        if target_types and rec.resource_type not in target_types:
            continue

        if target_mode == "containers":
            for cname, line, ctx in _extract_k8s_containers(rec):
                if evaluate_condition(condition, ctx):
                    findings.append(
                        Finding(
                            rule_id=rule["id"],
                            title=rule.get("title", rule["id"]),
                            description=rule.get("description", ""),
                            severity=str(rule.get("severity", "LOW")).upper(),
                            baseline=rule.get("baseline", ""),
                            provider=rec.provider,
                            resource_type=rec.resource_type,
                            resource_name=rec.name,
                            resource_id=f"{rec.resource_id}/container/{cname}",
                            file_path=rec.file_path,
                            line=line,
                            remediation=rule.get("remediation", ""),
                            details=f"Container '{cname}': {rule.get('description', '')}",
                        )
                    )

        elif target_mode == "iam_statements":
            matched_reasons: list[str] = []
            for stmt in _extract_iam_statements(rec):
                if evaluate_condition(condition, stmt):
                    wildcards = []
                    if "*" in stmt.get("Action", []):
                        wildcards.append('Action="*"')
                    if "*" in stmt.get("Resource", []):
                        wildcards.append('Resource="*"')
                    field_src = stmt.get("source_field", "policy")
                    matched_reasons.append(
                        f"{field_src} allows {', '.join(wildcards) or 'wildcard permissions'}"
                    )
            if matched_reasons:
                unique_reasons = list(dict.fromkeys(matched_reasons))
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule.get("title", rule["id"]),
                        description=rule.get("description", ""),
                        severity=str(rule.get("severity", "LOW")).upper(),
                        baseline=rule.get("baseline", ""),
                        provider=rec.provider,
                        resource_type=rec.resource_type,
                        resource_name=rec.name,
                        resource_id=rec.resource_id,
                        file_path=rec.file_path,
                        line=rec.line,
                        remediation=rule.get("remediation", ""),
                        details="; ".join(unique_reasons),
                    )
                )

        else:  # target_mode == "resource"
            if evaluate_condition(condition, rec.attributes):
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule.get("title", rule["id"]),
                        description=rule.get("description", ""),
                        severity=str(rule.get("severity", "LOW")).upper(),
                        baseline=rule.get("baseline", ""),
                        provider=rec.provider,
                        resource_type=rec.resource_type,
                        resource_name=rec.name,
                        resource_id=rec.resource_id,
                        file_path=rec.file_path,
                        line=rec.line,
                        remediation=rule.get("remediation", ""),
                        details=rule.get("description", ""),
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Main scan pipeline
# ---------------------------------------------------------------------------


def scan_paths(
    target_paths: list[Path | str],
    *,
    rules_dir: Path | None = None,
    rule_ids: set[str] | None = None,
    min_severity: str | None = None,
) -> ScanReport:
    """Execute the full CloudGuard scan pipeline and return a deterministic ScanReport."""
    start = time.perf_counter()

    resolved_targets = [Path(p) for p in target_paths]
    candidates = discover_files(resolved_targets)

    files_scanned = 0
    records: list[ResourceRecord] = []
    parse_errors: list[ParseError] = []

    for file_path, base_root in candidates:
        disp = _display_path(file_path, base_root)
        counted, file_records, file_errors = parse_file(file_path, disp)
        if counted:
            files_scanned += 1
        records.extend(file_records)
        parse_errors.extend(file_errors)

    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 0) if min_severity else 0

    yaml_rules = load_yaml_rules(rules_dir)
    active_yaml_rules = [
        r
        for r in yaml_rules
        if (rule_ids is None or r["id"] in rule_ids)
        and SEVERITY_ORDER.get(str(r.get("severity", "LOW")).upper(), 0) >= min_rank
    ]
    active_python_rules: list[PythonRule] = [
        r
        for r in PYTHON_RULES
        if (rule_ids is None or r.id in rule_ids)
        and SEVERITY_ORDER.get(r.severity.upper(), 0) >= min_rank
    ]

    raw_findings: list[Finding] = []
    for y_rule in active_yaml_rules:
        raw_findings.extend(_evaluate_yaml_rule(y_rule, records))
    for p_rule in active_python_rules:
        raw_findings.extend(p_rule.fn(records))

    # Deduplicate deterministically by fingerprint and sort
    deduped: dict[str, Finding] = {}
    for finding in raw_findings:
        deduped.setdefault(finding.fingerprint, finding)

    active_findings = sorted(deduped.values(), key=lambda f: f.sort_key())
    suppressed_findings: list[Finding] = []

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    telemetry = ScanTelemetry(
        files_scanned=files_scanned,
        resources_evaluated=len(records),
        rules_executed=len(active_yaml_rules) + len(active_python_rules),
        active_findings=summarize_severities(active_findings),
        suppressed_findings=len(suppressed_findings),
        elapsed_ms=elapsed_ms,
    )

    return ScanReport(
        target_paths=[str(p) for p in resolved_targets],
        findings=active_findings,
        suppressed_findings=suppressed_findings,
        parse_errors=parse_errors,
        telemetry=telemetry,
    )
