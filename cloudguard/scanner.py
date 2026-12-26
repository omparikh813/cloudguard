"""Discovery, HCL2/YAML parsing, cross-file Terraform resolution, suppressions, and rule engine."""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import hcl2
import yaml

from cloudguard.checks import (
    PYTHON_RULES,
    PythonRule,
    _extract_s3_bucket_ref,
    build_resource_resolver,
    expand_foreach_entries,
    record_key,
)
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
_TF_VAR_LINE_RE = re.compile(r'^\s*variable\s+"([^"]+)"\s*\{', re.MULTILINE)
_TF_LOCALS_LINE_RE = re.compile(r"^\s*locals\s*\{", re.MULTILINE)

_JSONENCODE_RE = re.compile(
    r"^\s*(?:\$\{)?\s*jsonencode\((.*)\)\s*\}?\s*$",
    re.DOTALL,
)

_PURE_VAR_REF_RE = re.compile(r"^\s*(?:\$\{)?\s*(var|local)\.([a-zA-Z0-9_-]+)\s*\}?\s*$")
_INLINE_VAR_REF_RE = re.compile(r"\$\{\s*(var|local)\.([a-zA-Z0-9_-]+)\s*\}")
_IAM_DOC_JSON_REF_RE = re.compile(
    r"^\s*(?:\$\{)?\s*data\.aws_iam_policy_document\.([a-zA-Z0-9_-]+)\.json\s*\}?\s*$"
)
_TOSET_RE = re.compile(r"^\s*(?:\$\{)?\s*toset\((.*)\)\s*\}?\s*$", re.DOTALL)
_TF_MODULE_META_KEYS: frozenset[str] = frozenset(
    {"source", "version", "count", "for_each", "providers", "depends_on"}
)
_SECRET_VALUE_LINE_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})"),
)

_SUPPRESSION_RE = re.compile(
    r'(?:#|//)\s*guard:ignore=([A-Za-z0-9_,\-\*]+)(?:\s+reason=(?:"([^"]*)"|\'([^\']*)\'|(\S+)))?',
    re.IGNORECASE,
)

# Non-secret Terraform attribute keys that contain words like "secret", "key", or "token"
_SAFE_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "http_tokens",
        "kms_key_id",
        "kms_key_arn",
        "key_name",
        "key_pair",
        "key_id",
        "key_arn",
        "secret_id",
        "secret_arn",
        "secret_name",
        "secret_version_id",
        "password_length",
        "manage_master_user_password",
        "master_user_secret_kms_key_id",
        "iam_database_authentication_enabled",
        "token_validity_units",
        "access_token_validity",
        "refresh_token_validity",
        "id_token_validity",
        "kms_master_key_id",
        "sse_algorithm",
        "parameter_group_name",
        "secret_string_wo_version",
        "creation_token",
        "idempotency_token",
        "client_token",
        "hash_key",
        "range_key",
        "sort_key",
        "partition_key",
    }
)

_TF_REFERENCE_PREFIXES: tuple[str, ...] = (
    "${",
    "var.",
    "local.",
    "each.",
    "data.",
    "module.",
    "aws_",
    "random_",
    "arn:aws:",
    "arn:aws-us-gov:",
    "arn:aws-cn:",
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
    raw_attributes: dict[str, Any] | None = None
    module_dir: str = ""

    def __post_init__(self) -> None:
        if not self.resource_id:
            if self.provider == "kubernetes":
                if self.namespace:
                    self.resource_id = f"{self.resource_type}/{self.namespace}/{self.name}"
                else:
                    self.resource_id = f"{self.resource_type}/{self.name}"
            else:
                self.resource_id = f"{self.resource_type}.{self.name}"
        if self.raw_attributes is None:
            self.raw_attributes = copy.deepcopy(self.attributes)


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


def rules_config_path() -> Path:
    """Return the path to the persisted active rules configuration file."""
    override = os.environ.get("CLOUDGUARD_CONFIG")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".cloudguard" / "rules_config.json"


@dataclass
class RulesConfig:
    """Persisted active rule configuration managed via `cloudguard rules`."""

    rules_dir: str | None = None
    extra_rules_dirs: list[str] = field(default_factory=list)
    min_severity: str | None = None

    def is_default(self) -> bool:
        return (
            self.rules_dir is None
            and not self.extra_rules_dirs
            and self.min_severity is None
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rules_dir": self.rules_dir,
            "extra_rules_dirs": list(self.extra_rules_dirs),
            "min_severity": self.min_severity,
        }


def load_rules_config() -> RulesConfig:
    """Load the persisted active rules configuration (or built-in defaults)."""
    cfg_path = rules_config_path()
    if not cfg_path.is_file():
        return RulesConfig()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return RulesConfig()
    if not isinstance(data, dict):
        return RulesConfig()

    rules_dir = data.get("rules_dir")
    extra = data.get("extra_rules_dirs")
    min_sev = data.get("min_severity")
    return RulesConfig(
        rules_dir=str(rules_dir) if isinstance(rules_dir, str) and rules_dir else None,
        extra_rules_dirs=[str(p) for p in extra] if isinstance(extra, list) else [],
        min_severity=str(min_sev).upper() if isinstance(min_sev, str) and min_sev else None,
    )


def save_rules_config(config: RulesConfig) -> Path:
    """Persist the active rules configuration to disk."""
    cfg_path = rules_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(config.to_dict(), indent=2) + "\n", encoding="utf-8")
    return cfg_path


def reset_rules_config() -> RulesConfig:
    """Reset the active rules configuration back to built-in defaults."""
    cfg_path = rules_config_path()
    try:
        if cfg_path.exists():
            cfg_path.unlink()
    except OSError:
        pass
    return RulesConfig()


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
        if str(raw_target) == "-":
            continue
        target = raw_target.resolve()
        if not target.exists():
            continue

        if target.is_file():
            if target not in seen:
                seen.add(target)
                discovered.append((target, target.parent))
            continue

        matcher = _GitignoreMatcher()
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
# Inline suppression parsing
# ---------------------------------------------------------------------------


def _parse_file_suppressions(raw_text: str) -> tuple[list[str], dict[int, list[tuple[set[str], str]]]]:
    """Return (lines, line_num -> list[(rule_ids_set, reason)]) for a source file."""
    lines = raw_text.splitlines()
    directives: dict[int, list[tuple[set[str], str]]] = {}
    for idx, line in enumerate(lines, start=1):
        matches = list(_SUPPRESSION_RE.finditer(line))
        if not matches:
            continue
        for match in matches:
            raw_ids = match.group(1)
            rule_set = {
                token.strip().upper()
                for token in raw_ids.split(",")
                if token.strip()
            }
            reason = (
                match.group(2)
                if match.group(2) is not None
                else match.group(3)
                if match.group(3) is not None
                else match.group(4)
                if match.group(4) is not None
                else ""
            )
            directives.setdefault(idx, []).append((rule_set, reason.strip()))
    return lines, directives


def _find_suppression_for_line(
    rule_id: str,
    target_line: int,
    lines: list[str],
    directives: dict[int, list[tuple[set[str], str]]],
) -> str | None:
    """Check inline directive on target_line or contiguous comment lines immediately above it."""
    target_upper = rule_id.upper()

    def _match_line(line_no: int) -> str | None:
        for rule_set, reason in directives.get(line_no, []):
            if target_upper in rule_set or "ALL" in rule_set or "*" in rule_set:
                return reason or "Suppressed via inline guard:ignore directive"
        return None

    # 1. Check inline on the resource/container line itself
    hit = _match_line(target_line)
    if hit is not None:
        return hit

    # 2. Walk upward through contiguous comment lines directly above target_line
    cur = target_line - 1
    while cur >= 1:
        stripped = lines[cur - 1].strip()
        if not stripped:
            # Allow a single blank line only if we haven't left a comment block? No: keep strict adjacency
            break
        if stripped.startswith("#") or stripped.startswith("//"):
            hit = _match_line(cur)
            if hit is not None:
                return hit
            cur -= 1
        else:
            break

    return None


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


def _find_tf_var_lines(text: str) -> dict[str, int]:
    locations: dict[str, int] = {}
    for match in _TF_VAR_LINE_RE.finditer(text):
        locations.setdefault(match.group(1), text.count("\n", 0, match.start()) + 1)
    return locations


def _find_tf_locals_line(text: str) -> int:
    match = _TF_LOCALS_LINE_RE.search(text)
    if match:
        return text.count("\n", 0, match.start()) + 1
    return 1


def _find_json_key_line(text: str, key: str) -> int:
    match = re.search(rf'"{re.escape(key)}"\s*:', text)
    if match:
        return text.count("\n", 0, match.start()) + 1
    return 1


def _extract_tf_symbols(
    parsed: dict[str, Any],
    display_path: str,
    raw_text: str,
    module_dir: str,
) -> tuple[dict[str, Any], dict[str, Any], list[ResourceRecord]]:
    """Extract (variables_defaults, locals_map, secret_source_records) from parsed HCL2/tf.json."""
    var_defaults: dict[str, Any] = {}
    locals_map: dict[str, Any] = {}
    aux_records: list[ResourceRecord] = []

    var_lines = _find_tf_var_lines(raw_text) if raw_text else {}

    def _iter_entries(section: Any):
        if isinstance(section, list):
            for entry in section:
                if isinstance(entry, dict):
                    for k, v in entry.items():
                        yield k, v
        elif isinstance(section, dict):
            for k, v in section.items():
                yield k, v

    for vname, vbody in _iter_entries(parsed.get("variable")):
        if isinstance(vbody, dict) and "default" in vbody:
            var_defaults[vname] = vbody["default"]
            aux_records.append(
                ResourceRecord(
                    provider="aws",
                    resource_type="terraform_variable",
                    name=vname,
                    file_path=display_path,
                    line=var_lines.get(vname, 1),
                    attributes={vname: vbody["default"]},
                    resource_id=f"variable.{vname}",
                    module_dir=module_dir,
                )
            )

    locals_section = parsed.get("locals")
    locals_line = _find_tf_locals_line(raw_text) if raw_text else 1
    merged_locals: dict[str, Any] = {}
    if isinstance(locals_section, list):
        for entry in locals_section:
            if isinstance(entry, dict):
                merged_locals.update(entry)
    elif isinstance(locals_section, dict):
        merged_locals.update(locals_section)

    if merged_locals:
        locals_map.update(merged_locals)
        aux_records.append(
            ResourceRecord(
                provider="aws",
                resource_type="terraform_locals",
                name="locals",
                file_path=display_path,
                line=locals_line,
                attributes=merged_locals,
                resource_id="locals",
                module_dir=module_dir,
            )
        )

    return var_defaults, locals_map, aux_records


def _parse_tf_blocks(
    parsed: dict[str, Any],
    display_path: str,
    block_lines: dict[tuple[str, str, str], int],
    raw_text: str = "",
    module_dir: str = "",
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
                        module_dir=module_dir,
                    )
                )

    return records


def _parse_terraform_plan(
    data: dict[str, Any], display_path: str, raw_text: str, module_dir: str = ""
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
                    module_dir=module_dir,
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


def _parse_k8s_yaml_text(
    raw_text: str, display_path: str
) -> tuple[list[ResourceRecord], list[ParseError]]:
    try:
        docs = list(yaml.load_all(raw_text, Loader=_LineTrackingLoader))
    except yaml.YAMLError as exc:
        return [], [ParseError(file_path=display_path, message=f"YAML parse error: {exc}")]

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
    return records, []


@dataclass
class _ParsedFileResult:
    counted: bool
    records: list[ResourceRecord] = field(default_factory=list)
    aux_secret_records: list[ResourceRecord] = field(default_factory=list)
    parse_errors: list[ParseError] = field(default_factory=list)
    var_defaults: dict[str, Any] = field(default_factory=dict)
    tfvars_values: dict[str, Any] = field(default_factory=dict)
    locals_values: dict[str, Any] = field(default_factory=dict)
    module_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    module_dir: str = ""
    raw_text: str = ""


def _extract_tf_module_calls(
    parsed: dict[str, Any], module_dir: str
) -> list[tuple[str, dict[str, Any]]]:
    """Extract local Terraform module calls as (resolved_target_dir, input_vars) tuples."""
    if not module_dir or module_dir == "<stdin>":
        return []
    raw_modules = parsed.get("module")
    if not raw_modules:
        return []

    entries: list[dict[str, Any]] = []
    if isinstance(raw_modules, list):
        for item in raw_modules:
            if isinstance(item, dict):
                entries.extend(v for v in item.values() if isinstance(v, dict))
    elif isinstance(raw_modules, dict):
        entries.extend(v for v in raw_modules.values() if isinstance(v, dict))

    calls: list[tuple[str, dict[str, Any]]] = []
    base = Path(module_dir)
    for mod_body in entries:
        source = mod_body.get("source")
        if not isinstance(source, str):
            continue
        src_clean = source.strip().strip('"').strip("'")
        if not (src_clean.startswith("./") or src_clean.startswith("../")):
            continue
        target_dir = str((base / src_clean).resolve())
        inputs = {
            k: v for k, v in mod_body.items() if k not in _TF_MODULE_META_KEYS
        }
        if inputs:
            calls.append((target_dir, inputs))
    return calls


def _parse_file_detailed(file_path: Path, display_path: str) -> _ParsedFileResult:
    name_lower = file_path.name.lower()
    module_dir = str(file_path.parent.resolve())
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        return _ParsedFileResult(
            counted=True,
            parse_errors=[ParseError(file_path=display_path, message=str(exc))],
            module_dir=module_dir,
        )

    # Terraform .tf
    if name_lower.endswith(".tf"):
        try:
            parsed = _loads_hcl2(raw_text)
        except Exception as exc:
            return _ParsedFileResult(
                counted=True,
                parse_errors=[ParseError(file_path=display_path, message=f"HCL2 parse error: {exc}")],
                module_dir=module_dir,
                raw_text=raw_text,
            )
        block_lines = _find_tf_block_lines(raw_text)
        records = _parse_tf_blocks(parsed, display_path, block_lines, raw_text, module_dir)
        var_defaults, locals_map, aux_records = _extract_tf_symbols(
            parsed, display_path, raw_text, module_dir
        )
        module_calls = _extract_tf_module_calls(parsed, module_dir)
        return _ParsedFileResult(
            counted=True,
            records=records,
            aux_secret_records=aux_records,
            var_defaults=var_defaults,
            locals_values=locals_map,
            module_calls=module_calls,
            module_dir=module_dir,
            raw_text=raw_text,
        )

    # Terraform .tfvars
    if name_lower.endswith(".tfvars"):
        try:
            parsed = _loads_hcl2(raw_text)
        except Exception as exc:
            return _ParsedFileResult(
                counted=True,
                parse_errors=[ParseError(file_path=display_path, message=f"TFVars parse error: {exc}")],
                module_dir=module_dir,
                raw_text=raw_text,
            )
        attrs = parsed if isinstance(parsed, dict) else {}
        rec = ResourceRecord(
            provider="aws",
            resource_type="terraform_tfvars",
            name=file_path.name,
            file_path=display_path,
            line=1,
            attributes=attrs,
            resource_id=f"tfvars.{file_path.name}",
            module_dir=module_dir,
        )
        return _ParsedFileResult(
            counted=True,
            records=[rec],
            tfvars_values=dict(attrs),
            module_dir=module_dir,
            raw_text=raw_text,
        )

    # Terraform .tf.json
    if name_lower.endswith(".tf.json"):
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return _ParsedFileResult(
                counted=True,
                parse_errors=[ParseError(file_path=display_path, message=f"JSON parse error: {exc}")],
                module_dir=module_dir,
                raw_text=raw_text,
            )
        if not isinstance(parsed, dict):
            return _ParsedFileResult(
                counted=True,
                parse_errors=[
                    ParseError(
                        file_path=display_path,
                        message="Top-level .tf.json value must be an object",
                    )
                ],
                module_dir=module_dir,
                raw_text=raw_text,
            )
        records = _parse_tf_blocks(parsed, display_path, {}, raw_text, module_dir)
        var_defaults, locals_map, aux_records = _extract_tf_symbols(
            parsed, display_path, raw_text, module_dir
        )
        module_calls = _extract_tf_module_calls(parsed, module_dir)
        return _ParsedFileResult(
            counted=True,
            records=records,
            aux_secret_records=aux_records,
            var_defaults=var_defaults,
            locals_values=locals_map,
            module_calls=module_calls,
            module_dir=module_dir,
            raw_text=raw_text,
        )

    # Terraform plan JSON (terraform show -json)
    if name_lower.endswith(".json"):
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return _ParsedFileResult(counted=False)
        if not _is_terraform_plan_json(parsed):
            return _ParsedFileResult(counted=False)
        records = _parse_terraform_plan(parsed, display_path, raw_text, module_dir)
        return _ParsedFileResult(
            counted=True,
            records=records,
            module_dir=module_dir,
            raw_text=raw_text,
        )

    # Kubernetes multi-document YAML (.yaml / .yml)
    if name_lower.endswith(".yaml") or name_lower.endswith(".yml"):
        records, errors = _parse_k8s_yaml_text(raw_text, display_path)
        if errors:
            return _ParsedFileResult(
                counted=True, parse_errors=errors, module_dir=module_dir, raw_text=raw_text
            )
        if not records:
            return _ParsedFileResult(counted=False)
        return _ParsedFileResult(
            counted=True, records=records, module_dir=module_dir, raw_text=raw_text
        )

    return _ParsedFileResult(counted=False)


def parse_file(
    file_path: Path, display_path: str
) -> tuple[bool, list[ResourceRecord], list[ParseError]]:
    """Parse a single candidate file (public helper)."""
    res = _parse_file_detailed(file_path, display_path)
    return res.counted, res.records, res.parse_errors


def _parse_stdin_content(raw_text: str, display_path: str = "<stdin>") -> _ParsedFileResult:
    """Auto-detect and parse stdin stream (Helm/Kustomize YAML, Terraform plan JSON, or HCL2)."""
    stripped = raw_text.lstrip()
    if not stripped:
        return _ParsedFileResult(counted=True, raw_text=raw_text)

    # 1. JSON (Terraform plan JSON or .tf.json)
    if stripped.startswith("{"):
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                if _is_terraform_plan_json(parsed):
                    return _ParsedFileResult(
                        counted=True,
                        records=_parse_terraform_plan(parsed, display_path, raw_text, "<stdin>"),
                        module_dir="<stdin>",
                        raw_text=raw_text,
                    )
                if "resource" in parsed or "data" in parsed:
                    records = _parse_tf_blocks(parsed, display_path, {}, raw_text, "<stdin>")
                    vdef, lmap, aux = _extract_tf_symbols(parsed, display_path, raw_text, "<stdin>")
                    return _ParsedFileResult(
                        counted=True,
                        records=records,
                        aux_secret_records=aux,
                        var_defaults=vdef,
                        locals_values=lmap,
                        module_dir="<stdin>",
                        raw_text=raw_text,
                    )
        except json.JSONDecodeError:
            pass

    # 2. Multi-document Kubernetes YAML (e.g., `helm template . | cloudguard scan -`)
    k8s_records, k8s_errors = _parse_k8s_yaml_text(raw_text, display_path)
    if k8s_records:
        return _ParsedFileResult(
            counted=True, records=k8s_records, module_dir="<stdin>", raw_text=raw_text
        )

    # 3. Terraform HCL2 fallback
    try:
        parsed_hcl = _loads_hcl2(raw_text)
        block_lines = _find_tf_block_lines(raw_text)
        tf_records = _parse_tf_blocks(parsed_hcl, display_path, block_lines, raw_text, "<stdin>")
        vdef, lmap, aux = _extract_tf_symbols(parsed_hcl, display_path, raw_text, "<stdin>")
        if tf_records or aux:
            return _ParsedFileResult(
                counted=True,
                records=tf_records,
                aux_secret_records=aux,
                var_defaults=vdef,
                locals_values=lmap,
                module_dir="<stdin>",
                raw_text=raw_text,
            )
    except Exception as hcl_exc:
        if k8s_errors:
            return _ParsedFileResult(
                counted=True, parse_errors=k8s_errors, module_dir="<stdin>", raw_text=raw_text
            )
        return _ParsedFileResult(
            counted=True,
            parse_errors=[ParseError(file_path=display_path, message=f"Stdin parse error: {hcl_exc}")],
            module_dir="<stdin>",
            raw_text=raw_text,
        )

    if k8s_errors:
        return _ParsedFileResult(
            counted=True, parse_errors=k8s_errors, module_dir="<stdin>", raw_text=raw_text
        )
    return _ParsedFileResult(counted=True, module_dir="<stdin>", raw_text=raw_text)


# ---------------------------------------------------------------------------
# Cross-file Terraform variable/locals resolution & S3 SSE enrichment
# ---------------------------------------------------------------------------


def _resolve_tf_value(value: Any, variables: dict[str, Any], locals_map: dict[str, Any]) -> Any:
    """Recursively resolve var.* and local.* references within Terraform attribute structures."""
    if isinstance(value, dict):
        return {k: _resolve_tf_value(v, variables, locals_map) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_tf_value(item, variables, locals_map) for item in value]
    if not isinstance(value, str):
        return value

    # Exact reference (preserves bool/int/list/dict types!)
    pure_match = _PURE_VAR_REF_RE.match(value)
    if pure_match:
        scope, name = pure_match.group(1), pure_match.group(2)
        if scope == "var" and name in variables:
            return copy.deepcopy(variables[name])
        if scope == "local" and name in locals_map:
            return copy.deepcopy(locals_map[name])
        return value

    # Embedded string interpolation like "arn:aws:s3:::${var.bucket_name}/*"
    def _sub_inline(match: re.Match[str]) -> str:
        scope, name = match.group(1), match.group(2)
        if scope == "var" and name in variables and not isinstance(variables[name], (dict, list)):
            return str(variables[name])
        if scope == "local" and name in locals_map and not isinstance(locals_map[name], (dict, list)):
            return str(locals_map[name])
        return match.group(0)

    if "${" in value:
        return _INLINE_VAR_REF_RE.sub(_sub_inline, value)
    return value


def _resolve_locals_map(
    module_vars: dict[str, dict[str, Any]],
    module_locals: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    resolved_locals: dict[str, dict[str, Any]] = {}
    for mod_dir, lmap in module_locals.items():
        vmap = module_vars.get(mod_dir, {})
        cur = copy.deepcopy(lmap)
        for _ in range(2):
            cur = {k: _resolve_tf_value(v, vmap, cur) for k, v in cur.items()}
        resolved_locals[mod_dir] = cur
    return resolved_locals


def _propagate_module_inputs(
    module_calls: list[tuple[str, str, dict[str, Any]]],
    module_vars: dict[str, dict[str, Any]],
    module_locals: dict[str, dict[str, Any]],
) -> None:
    """Propagate local module { source = './...' } input arguments into target module vars."""
    if not module_calls:
        return
    # Up to 2 passes to support nested local modules (root -> child -> grandchild)
    for _ in range(2):
        resolved_locals = _resolve_locals_map(module_vars, module_locals)
        for caller_dir, target_dir, raw_inputs in module_calls:
            caller_vars = module_vars.get(caller_dir, {})
            caller_locals = resolved_locals.get(caller_dir, {})
            resolved_inputs = _resolve_tf_value(raw_inputs, caller_vars, caller_locals)
            if isinstance(resolved_inputs, dict):
                module_vars.setdefault(target_dir, {}).update(resolved_inputs)


def _substitute_dynamic_iterator(
    obj: Any, iterator: str, iter_key: Any, iter_val: Any
) -> Any:
    """Substitute `${<iterator>.value}`, `${<iterator>.key}`, and `${<iterator>.value.<attr>}`."""
    if isinstance(obj, dict):
        return {
            k: _substitute_dynamic_iterator(v, iterator, iter_key, iter_val)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            _substitute_dynamic_iterator(item, iterator, iter_key, iter_val)
            for item in obj
        ]
    if not isinstance(obj, str):
        return obj

    pure_re = re.compile(
        rf"^\s*(?:\$\{{)?\s*{re.escape(iterator)}\.(key|value)(?:\.([a-zA-Z0-9_-]+))?\s*\}}?\s*$"
    )
    m = pure_re.match(obj)
    if m:
        kind, attr = m.group(1), m.group(2)
        base = iter_key if kind == "key" else iter_val
        if attr is not None:
            if isinstance(base, dict) and attr in base:
                return copy.deepcopy(base[attr])
            return obj
        return copy.deepcopy(base)

    inline_re = re.compile(
        rf"\$\{{\s*{re.escape(iterator)}\.(key|value)(?:\.([a-zA-Z0-9_-]+))?\s*\}}"
    )

    def _sub(match: re.Match[str]) -> str:
        kind, attr = match.group(1), match.group(2)
        base = iter_key if kind == "key" else iter_val
        if attr is not None:
            if isinstance(base, dict) and attr in base:
                return str(base[attr])
            return match.group(0)
        return str(base)

    if "${" in obj:
        return inline_re.sub(_sub, obj)
    return obj


def _parse_for_each_iterable(raw_for_each: Any) -> list[tuple[Any, Any]]:
    val = raw_for_each
    if isinstance(val, str):
        m = _TOSET_RE.match(val)
        if m:
            try:
                val = _loads_hcl2(f"_ = {m.group(1).strip()}").get("_")
            except Exception:
                val = raw_for_each
    if isinstance(val, list):
        return [(item, item) for item in val]
    if isinstance(val, dict):
        return list(val.items())
    return [(None, None)]


def _expand_dynamic_blocks(attrs: dict[str, Any]) -> dict[str, Any]:
    """Expand HCL2 `dynamic "<label>"` blocks into standard nested block lists."""
    raw_dynamic = attrs.get("dynamic")
    if not raw_dynamic:
        return attrs

    dyn_entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw_dynamic, list):
        for entry in raw_dynamic:
            if isinstance(entry, dict):
                for label, body in entry.items():
                    if isinstance(body, dict):
                        dyn_entries.append((str(label), body))
    elif isinstance(raw_dynamic, dict):
        for label, body in raw_dynamic.items():
            if isinstance(body, dict):
                dyn_entries.append((str(label), body))

    if not dyn_entries:
        return attrs

    updated = dict(attrs)
    for label, dyn_body in dyn_entries:
        iterator = str(dyn_body.get("iterator") or label)
        raw_content = dyn_body.get("content")
        if isinstance(raw_content, dict):
            content_blocks = [raw_content]
        elif isinstance(raw_content, list):
            content_blocks = [c for c in raw_content if isinstance(c, dict)]
        else:
            continue

        pairs = _parse_for_each_iterable(dyn_body.get("for_each"))
        expanded: list[dict[str, Any]] = []
        for iter_key, iter_val in pairs:
            for cblock in content_blocks:
                expanded.append(
                    _substitute_dynamic_iterator(cblock, iterator, iter_key, iter_val)
                )

        if expanded:
            existing = updated.get(label)
            if existing is None:
                updated[label] = expanded
            elif isinstance(existing, list):
                updated[label] = existing + expanded
            else:
                updated[label] = [existing] + expanded

    return updated


def _apply_terraform_resolution(
    records: list[ResourceRecord],
    module_vars: dict[str, dict[str, Any]],
    module_locals: dict[str, dict[str, Any]],
) -> None:
    """Resolve var.* / local.* across Terraform files and expand dynamic blocks."""
    resolved_locals = _resolve_locals_map(module_vars, module_locals)

    for rec in records:
        if rec.provider != "aws" or rec.resource_type == "terraform_tfvars":
            continue
        vmap = module_vars.get(rec.module_dir, {})
        lmap = resolved_locals.get(rec.module_dir, {})
        if vmap or lmap:
            rec.attributes = _resolve_tf_value(rec.attributes, vmap, lmap)
        if isinstance(rec.attributes, dict) and "dynamic" in rec.attributes:
            rec.attributes = _expand_dynamic_blocks(rec.attributes)


def _iam_doc_record_to_policy_dict(doc_rec: ResourceRecord) -> dict[str, Any]:
    """Convert a data.aws_iam_policy_document record into a standard IAM policy dict."""
    raw_stmts = doc_rec.attributes.get("statement") or []
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]
    statements: list[dict[str, Any]] = []
    for stmt in raw_stmts:
        if not isinstance(stmt, dict):
            continue
        statements.append(
            {
                "Effect": str(stmt.get("effect") or "Allow"),
                "Action": _normalize_str_list(stmt.get("actions")),
                "Resource": _normalize_str_list(stmt.get("resources")),
                "Principal": stmt.get("principals"),
                "Condition": stmt.get("condition"),
            }
        )
    return {"Version": "2012-10-17", "Statement": statements}


def _enrich_terraform_records(records: list[ResourceRecord]) -> None:
    """Attach cross-resource enrichments: S3 SSE status and data.aws_iam_policy_document links."""
    # 1. Resolve `policy = data.aws_iam_policy_document.<name>.json` on IAM resources
    iam_docs_by_file_name: dict[tuple[str, str], ResourceRecord] = {}
    iam_docs_by_mod_name: dict[tuple[str, str], ResourceRecord] = {}
    iam_docs_by_name: dict[str, ResourceRecord] = {}
    for rec in records:
        if rec.resource_type == "data.aws_iam_policy_document":
            iam_docs_by_file_name[(rec.file_path, rec.name)] = rec
            iam_docs_by_mod_name.setdefault((rec.module_dir, rec.name), rec)
            iam_docs_by_name.setdefault(rec.name, rec)

    if iam_docs_by_name:
        iam_types = {
            "aws_iam_policy",
            "aws_iam_role",
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_group_policy",
            "aws_s3_bucket_policy",
            "aws_sqs_queue_policy",
            "aws_sns_topic_policy",
        }
        for rec in records:
            if rec.resource_type not in iam_types:
                continue
            for field_name in ("policy", "assume_role_policy"):
                raw_val = rec.attributes.get(field_name)
                if not isinstance(raw_val, str):
                    continue
                match = _IAM_DOC_JSON_REF_RE.match(raw_val)
                if not match:
                    continue
                doc_name = match.group(1)
                target_doc = (
                    iam_docs_by_file_name.get((rec.file_path, doc_name))
                    or iam_docs_by_mod_name.get((rec.module_dir, doc_name))
                    or iam_docs_by_name.get(doc_name)
                )
                if target_doc is not None:
                    rec.attributes[field_name] = _iam_doc_record_to_policy_dict(target_doc)

    # 2. Link S3 server-side encryption configurations across resources/files (including for_each)
    buckets = [r for r in records if r.resource_type == "aws_s3_bucket"]
    if buckets:
        sse_resources = [
            r
            for r in records
            if r.resource_type == "aws_s3_bucket_server_side_encryption_configuration"
        ]
        resolve_bucket = build_resource_resolver(buckets, "bucket")

        encrypted_buckets: set[tuple[str, str]] = set()
        for sse in sse_resources:
            for entry in expand_foreach_entries(sse):
                ref_name, literal = _extract_s3_bucket_ref(entry.get("bucket"))
                target = resolve_bucket(sse, ref_name, literal)
                if target is not None and entry.get("rule"):
                    encrypted_buckets.add(record_key(target))

        for bucket in buckets:
            inline_sse = bucket.attributes.get("server_side_encryption_configuration")
            has_sse = bool(inline_sse) or (record_key(bucket) in encrypted_buckets)
            bucket.attributes["_has_server_side_encryption"] = has_sse

    # 3. Inspect EC2 root_block_device and ebs_block_device encryption across all blocks
    for rec in records:
        if rec.resource_type != "aws_instance":
            continue
        has_unencrypted = False
        for blk_key in ("root_block_device", "ebs_block_device"):
            raw_blocks = rec.attributes.get(blk_key)
            if raw_blocks is None:
                continue
            blocks = raw_blocks if isinstance(raw_blocks, list) else [raw_blocks]
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                enc = blk.get("encrypted")
                is_enc = enc is True or (
                    isinstance(enc, str) and enc.strip().lower() == "true"
                )
                if not is_enc:
                    has_unencrypted = True
                    break
            if has_unencrypted:
                break
        rec.attributes["_has_unencrypted_block_device"] = has_unencrypted


# ---------------------------------------------------------------------------
# Declarative YAML rule loading and condition evaluation
# ---------------------------------------------------------------------------


def load_yaml_rules(
    rules_dir: Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Load declarative YAML rules from rules/*.yml plus optional extra rule directories."""
    dirs: list[Path] = [rules_dir or default_rules_dir()]
    if extra_rules_dirs:
        dirs.extend(extra_rules_dirs)

    rules_by_id: dict[str, dict[str, Any]] = {}
    for directory in dirs:
        if not directory.is_dir():
            continue
        for yml_path in sorted(directory.glob("*.yml")):
            data = yaml.safe_load(yml_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            for rule in data.get("rules", []) or []:
                if isinstance(rule, dict) and "id" in rule:
                    rule_copy = dict(rule)
                    rule_copy.setdefault("engine", "yaml")
                    rules_by_id[str(rule_copy["id"])] = rule_copy
    return sorted(rules_by_id.values(), key=lambda r: str(r["id"]))


def _resolve_active_rule_settings(
    rules_dir: Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    min_severity: str | None = None,
) -> tuple[Path | None, list[Path], str | None]:
    """Resolve effective rule settings by falling back to persisted RulesConfig."""
    cfg = load_rules_config()
    eff_rules_dir = rules_dir if rules_dir is not None else (
        Path(cfg.rules_dir) if cfg.rules_dir else None
    )
    eff_extra_dirs = (
        list(extra_rules_dirs)
        if extra_rules_dirs is not None
        else [Path(p) for p in cfg.extra_rules_dirs]
    )
    eff_min_sev = min_severity if min_severity is not None else cfg.min_severity
    return eff_rules_dir, eff_extra_dirs, eff_min_sev


def list_all_rules(
    rules_dir: Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    provider: str | None = None,
    min_severity: str | None = None,
    use_saved_config: bool = True,
) -> list[dict[str, Any]]:
    """Return unified metadata for all active YAML and Python rules sorted by rule ID."""
    if use_saved_config:
        eff_rules_dir, eff_extra_dirs, eff_min_sev = _resolve_active_rule_settings(
            rules_dir, extra_rules_dirs, min_severity
        )
    else:
        eff_rules_dir = rules_dir
        eff_extra_dirs = list(extra_rules_dirs) if extra_rules_dirs is not None else []
        eff_min_sev = min_severity
    min_rank = SEVERITY_ORDER.get(eff_min_sev.upper(), 0) if eff_min_sev else 0

    all_rules: list[dict[str, Any]] = []
    for rule in load_yaml_rules(eff_rules_dir, eff_extra_dirs):
        sev = str(rule.get("severity", "LOW")).upper()
        if SEVERITY_ORDER.get(sev, 0) < min_rank:
            continue
        all_rules.append(
            {
                "id": rule["id"],
                "title": rule.get("title", ""),
                "description": rule.get("description", ""),
                "severity": sev,
                "baseline": rule.get("baseline", ""),
                "provider": rule.get("provider", ""),
                "engine": "yaml",
                "remediation": rule.get("remediation", ""),
            }
        )
    for py_rule in PYTHON_RULES:
        if SEVERITY_ORDER.get(py_rule.severity.upper(), 0) < min_rank:
            continue
        all_rules.append(py_rule.to_metadata())

    if provider:
        target = provider.strip().lower()
        all_rules = [r for r in all_rules if str(r.get("provider", "")).lower() == target]

    all_rules.sort(key=lambda r: r["id"])
    return all_rules


def _resolve_path(data: Any, dotted_path: str) -> tuple[bool, Any]:
    """Traverse dotted path into nested dicts (and single-element HCL2 block lists)."""
    current = data
    for part in dotted_path.split("."):
        if isinstance(current, list) and current and isinstance(current[0], dict):
            current = current[0]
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
        actual_exists = found and value is not None and value != ""
        if actual_exists != expected:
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

    if "not_contains_ci" in cond:
        needle_low = str(cond["not_contains_ci"]).lower()
        if found:
            if isinstance(value, (list, tuple, set)) and any(
                str(item).lower() == needle_low for item in value
            ):
                return False
            if isinstance(value, str) and needle_low in value.lower():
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

    if "lte" in cond:
        if not found or isinstance(value, bool):
            return False
        try:
            num_val = float(value)
            limit = float(cond["lte"])
        except (TypeError, ValueError):
            return False
        if num_val > limit:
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


def _has_wildcard_principal(principal: Any) -> bool:
    """Return True if an IAM Principal grants access to '*' or {'AWS': '*'}."""
    if principal is None:
        return False
    if isinstance(principal, str):
        return principal.strip() == "*"
    if isinstance(principal, list):
        return any(_has_wildcard_principal(item) for item in principal)
    if isinstance(principal, dict):
        # data.aws_iam_policy_document `principals` block shape: {type = "...", identifiers = [...]}
        if "identifiers" in principal:
            ptype = str(principal.get("type") or "").strip().upper()
            if ptype in {"", "*", "AWS"}:
                return any(
                    item.strip() == "*"
                    for item in _normalize_str_list(principal.get("identifiers"))
                )
            return False
        for key, val in principal.items():
            if str(key).strip().upper() in {"AWS", "*"}:
                if any(item.strip() == "*" for item in _normalize_str_list(val)):
                    return True
    return False


def _has_iam_condition(raw_cond: Any) -> bool:
    """Return True if an IAM statement includes a non-empty Condition block."""
    if isinstance(raw_cond, dict):
        return len(raw_cond) > 0
    if isinstance(raw_cond, list):
        return any(isinstance(c, dict) and len(c) > 0 for c in raw_cond)
    return False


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
            principal = stmt.get("principals")
            condition = stmt.get("condition")
            statements.append(
                {
                    "Effect": str(stmt.get("effect") or "Allow"),
                    "Action": _normalize_str_list(stmt.get("actions")),
                    "Resource": _normalize_str_list(stmt.get("resources")),
                    "Principal": principal,
                    "is_wildcard_principal": _has_wildcard_principal(principal),
                    "has_condition": _has_iam_condition(condition),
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
            principal = stmt.get("Principal") or stmt.get("principal")
            condition = stmt.get("Condition") or stmt.get("condition")
            statements.append(
                {
                    "Effect": str(stmt.get("Effect") or stmt.get("effect") or "Allow"),
                    "Action": _normalize_str_list(stmt.get("Action") or stmt.get("action")),
                    "Resource": _normalize_str_list(
                        stmt.get("Resource") or stmt.get("resource")
                    ),
                    "Principal": principal,
                    "is_wildcard_principal": _has_wildcard_principal(principal),
                    "has_condition": _has_iam_condition(condition),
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


def _extract_k8s_hostpath_volumes(record: ResourceRecord) -> list[dict[str, Any]]:
    pod_spec = _extract_k8s_pod_spec(record.attributes)
    if not pod_spec:
        return []
    volumes = pod_spec.get("volumes")
    if not isinstance(volumes, list):
        return []
    out: list[dict[str, Any]] = []
    for vol in volumes:
        if not isinstance(vol, dict):
            continue
        hp = vol.get("hostPath")
        if isinstance(hp, dict) and isinstance(hp.get("path"), str):
            out.append({"name": str(vol.get("name") or ""), "path": hp["path"].strip()})
    return out


def _extract_rbac_rules(record: ResourceRecord) -> list[dict[str, Any]]:
    raw_rules = record.attributes.get("rules")
    if not isinstance(raw_rules, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_rules:
        if not isinstance(entry, dict):
            continue
        verbs = _normalize_str_list(entry.get("verbs"))
        resources = _normalize_str_list(entry.get("resources"))
        api_groups = _normalize_str_list(entry.get("apiGroups"))
        resource_names = _normalize_str_list(entry.get("resourceNames"))
        out.append(
            {
                "verbs": verbs,
                "resources": resources,
                "apiGroups": api_groups,
                "resourceNames": resource_names,
                "has_resource_names": len(resource_names) > 0,
            }
        )
    return out


def _is_terraform_reference_string(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if any(stripped.startswith(prefix) for prefix in _TF_REFERENCE_PREFIXES):
        return True
    # Also treat file() / templatefile() / aws_secretsmanager interpolations as references
    if "${" in stripped and "}" in stripped:
        return True
    return False


def _extract_secret_candidates(record: ResourceRecord) -> list[dict[str, Any]]:
    """Flatten raw Terraform string attributes into secret-inspection candidates."""
    raw = record.raw_attributes if record.raw_attributes is not None else record.attributes
    candidates: list[dict[str, Any]] = []

    def _walk(obj: Any, key_path: str, leaf_key: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).startswith("_"):
                    continue
                next_path = f"{key_path}.{k}" if key_path else str(k)
                _walk(v, next_path, str(k))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{key_path}[{idx}]", leaf_key)
        elif isinstance(obj, str):
            text = obj.strip()
            if len(text) < 4:
                return
            if _is_terraform_reference_string(text):
                return
            is_safe_key = leaf_key.lower() in _SAFE_SECRET_KEYS
            candidates.append(
                {
                    "key": leaf_key,
                    "key_path": key_path,
                    "value": text,
                    "is_safe_key": is_safe_key,
                }
            )

    _walk(raw, "", "")
    return candidates


def _find_block_end_index(lines: list[str], start_idx: int) -> int:
    """Estimate the 0-indexed exclusive end line of an HCL/JSON block starting at start_idx."""
    depth = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        # Ignore full-line comments
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for ch in line:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1
    return len(lines)


def _find_exact_secret_line(
    rec: ResourceRecord,
    matched_cands: list[dict[str, Any]],
    file_lines: list[str] | None,
) -> int:
    """Locate the exact 1-indexed line number of the first matched secret literal."""
    if not file_lines or not matched_cands:
        return rec.line

    start_idx = max(0, rec.line - 1)
    if rec.resource_type == "terraform_tfvars":
        end_idx = len(file_lines)
    else:
        end_idx = _find_block_end_index(file_lines, start_idx)

    # 1. Exact value-pattern match (handles multiline heredocs like user_data)
    for cand in matched_cands:
        val = str(cand.get("value", ""))
        for pat in _SECRET_VALUE_LINE_RES:
            m = pat.search(val)
            if m:
                token = m.group(0)
                for idx in range(start_idx, end_idx):
                    if token in file_lines[idx]:
                        return idx + 1

    # 2. Exact single-line secret literal or key assignment match
    for cand in matched_cands:
        val = str(cand.get("value", ""))
        key = str(cand.get("key", ""))
        if val and "\n" not in val:
            for idx in range(start_idx, end_idx):
                if val in file_lines[idx]:
                    return idx + 1
        if key:
            key_re = re.compile(rf'(?:^|[\s"{{]){re.escape(key)}["]?\s*[:=]')
            for idx in range(start_idx, end_idx):
                if key_re.search(file_lines[idx]):
                    return idx + 1

    return rec.line


def _evaluate_yaml_rule(
    rule: dict[str, Any],
    records: list[ResourceRecord],
    aux_secret_records: list[ResourceRecord] | None = None,
    file_lines_map: dict[str, list[str]] | None = None,
) -> list[tuple[Finding, int]]:
    """Evaluate a declarative YAML rule, returning (Finding, parent_record_line) tuples."""
    target_types = set(rule.get("resource_types", []))
    target_mode = rule.get("target", "resource")
    condition = rule.get("when", {})
    results: list[tuple[Finding, int]] = []

    eval_records = list(records)
    if target_mode == "secret_literals" and aux_secret_records:
        eval_records.extend(aux_secret_records)

    for rec in eval_records:
        if target_types and rec.resource_type not in target_types:
            continue
        if target_mode == "secret_literals" and rec.provider != "aws":
            continue

        if target_mode == "containers":
            for cname, line, ctx in _extract_k8s_containers(rec):
                if evaluate_condition(condition, ctx):
                    results.append(
                        (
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
                            ),
                            rec.line,
                        )
                    )

        elif target_mode == "pod_spec":
            pod_spec = _extract_k8s_pod_spec(rec.attributes)
            if pod_spec and evaluate_condition(condition, pod_spec):
                enabled = [
                    flag
                    for flag in ("hostNetwork", "hostPID", "hostIPC")
                    if pod_spec.get(flag) is True
                ]
                detail = (
                    f"Pod enables {', '.join(enabled)}"
                    if enabled
                    else rule.get("description", "")
                )
                results.append(
                    (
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
                            details=detail,
                        ),
                        rec.line,
                    )
                )

        elif target_mode == "volumes":
            bad_paths: list[str] = []
            for vol in _extract_k8s_hostpath_volumes(rec):
                if evaluate_condition(condition, vol):
                    bad_paths.append(vol["path"])
            if bad_paths:
                unique_paths = list(dict.fromkeys(bad_paths))
                results.append(
                    (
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
                            details=f"Sensitive hostPath volume(s): {', '.join(unique_paths)}",
                        ),
                        rec.line,
                    )
                )

        elif target_mode == "rbac_rules":
            reasons: list[str] = []
            for rbac_rule in _extract_rbac_rules(rec):
                if evaluate_condition(condition, rbac_rule):
                    parts: list[str] = []
                    if "*" in rbac_rule.get("verbs", []):
                        parts.append('verbs=["*"]')
                    if "*" in rbac_rule.get("resources", []):
                        parts.append('resources=["*"]')
                    if "secrets" in rbac_rule.get("resources", []) and not rbac_rule.get(
                        "has_resource_names"
                    ):
                        parts.append("broad secrets read access")
                    reasons.append(", ".join(parts) or "overly permissive RBAC rule")
            if reasons:
                unique_reasons = list(dict.fromkeys(reasons))
                results.append(
                    (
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
                            details=f"Grants {'; '.join(unique_reasons)}",
                        ),
                        rec.line,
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
                    if stmt.get("is_wildcard_principal") and not stmt.get("has_condition"):
                        wildcards.append('Principal="*" without Condition')
                    field_src = stmt.get("source_field", "policy")
                    matched_reasons.append(
                        f"{field_src} allows {', '.join(wildcards) or 'wildcard permissions'}"
                    )
            if matched_reasons:
                unique_reasons = list(dict.fromkeys(matched_reasons))
                results.append(
                    (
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
                        ),
                        rec.line,
                    )
                )

        elif target_mode == "secret_literals":
            matched_keys: list[str] = []
            matched_cands: list[dict[str, Any]] = []
            for cand in _extract_secret_candidates(rec):
                if evaluate_condition(condition, cand):
                    matched_keys.append(cand["key_path"] or cand["key"])
                    matched_cands.append(cand)
            if matched_keys:
                unique_keys = list(dict.fromkeys(matched_keys))
                secret_line = _find_exact_secret_line(
                    rec,
                    matched_cands,
                    file_lines_map.get(rec.file_path) if file_lines_map else None,
                )
                results.append(
                    (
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
                            line=secret_line,
                            remediation=rule.get("remediation", ""),
                            details=f"Hardcoded secret literal in attribute(s): {', '.join(unique_keys)}",
                        ),
                        rec.line,
                    )
                )

        else:  # target_mode == "resource"
            ctx = dict(rec.attributes)
            ctx["_resource_type"] = rec.resource_type
            if evaluate_condition(condition, ctx):
                results.append(
                    (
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
                        ),
                        rec.line,
                    )
                )

    return results


# ---------------------------------------------------------------------------
# Main scan pipeline
# ---------------------------------------------------------------------------


def scan_paths(
    target_paths: list[Path | str],
    *,
    rules_dir: Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    rule_ids: set[str] | None = None,
    min_severity: str | None = None,
    stdin_content: str | None = None,
    use_saved_config: bool = True,
) -> ScanReport:
    """Execute the full CloudGuard scan pipeline and return a deterministic ScanReport."""
    start = time.perf_counter()

    use_stdin = stdin_content is not None or any(str(p) == "-" for p in target_paths)
    fs_targets = [Path(p) for p in target_paths if str(p) != "-"]
    candidates = discover_files(fs_targets)

    files_scanned = 0
    records: list[ResourceRecord] = []
    aux_secret_records: list[ResourceRecord] = []
    parse_errors: list[ParseError] = []

    module_var_defaults: dict[str, dict[str, Any]] = {}
    module_tfvars: dict[str, dict[str, Any]] = {}
    module_locals: dict[str, dict[str, Any]] = {}
    module_calls: list[tuple[str, str, dict[str, Any]]] = []

    file_suppressions: dict[str, tuple[list[str], dict[int, list[tuple[set[str], str]]]]] = {}

    def _ingest_result(disp: str, res: _ParsedFileResult) -> None:
        nonlocal files_scanned
        if res.counted:
            files_scanned += 1
        records.extend(res.records)
        aux_secret_records.extend(res.aux_secret_records)
        parse_errors.extend(res.parse_errors)
        if res.var_defaults:
            module_var_defaults.setdefault(res.module_dir, {}).update(res.var_defaults)
        if res.tfvars_values:
            module_tfvars.setdefault(res.module_dir, {}).update(res.tfvars_values)
        if res.locals_values:
            module_locals.setdefault(res.module_dir, {}).update(res.locals_values)
        if res.module_calls:
            for target_dir, inputs in res.module_calls:
                module_calls.append((res.module_dir, target_dir, inputs))
        if res.raw_text:
            file_suppressions[disp] = _parse_file_suppressions(res.raw_text)

    for file_path, base_root in candidates:
        disp = _display_path(file_path, base_root)
        res = _parse_file_detailed(file_path, disp)
        _ingest_result(disp, res)

    if use_stdin and stdin_content is not None:
        stdin_res = _parse_stdin_content(stdin_content, display_path="<stdin>")
        _ingest_result("<stdin>", stdin_res)

    # Merge Terraform variable defaults with .tfvars overrides (.tfvars wins)
    merged_module_vars: dict[str, dict[str, Any]] = {}
    for mod_dir in set(module_var_defaults) | set(module_tfvars):
        merged = dict(module_var_defaults.get(mod_dir, {}))
        merged.update(module_tfvars.get(mod_dir, {}))
        merged_module_vars[mod_dir] = merged

    # Propagate local module { source = "./..." } inputs into child module variables
    _propagate_module_inputs(module_calls, merged_module_vars, module_locals)

    # Resolve cross-file var.* / local.*, expand dynamic blocks, and enrich cross-resource links
    _apply_terraform_resolution(records, merged_module_vars, module_locals)
    _enrich_terraform_records(records)

    if use_saved_config:
        eff_rules_dir, eff_extra_dirs, eff_min_sev = _resolve_active_rule_settings(
            rules_dir, extra_rules_dirs, min_severity
        )
    else:
        eff_rules_dir = rules_dir
        eff_extra_dirs = list(extra_rules_dirs) if extra_rules_dirs is not None else []
        eff_min_sev = min_severity
    min_rank = SEVERITY_ORDER.get(eff_min_sev.upper(), 0) if eff_min_sev else 0

    yaml_rules = load_yaml_rules(eff_rules_dir, eff_extra_dirs)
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

    file_lines_map = {disp: lines for disp, (lines, _) in file_suppressions.items()}

    raw_findings: list[tuple[Finding, int]] = []
    for y_rule in active_yaml_rules:
        raw_findings.extend(
            _evaluate_yaml_rule(y_rule, records, aux_secret_records, file_lines_map)
        )
    for p_rule in active_python_rules:
        for finding in p_rule.fn(records):
            raw_findings.append((finding, finding.line))

    # Deduplicate deterministically by fingerprint
    deduped: dict[str, tuple[Finding, int]] = {}
    for finding, parent_line in raw_findings:
        deduped.setdefault(finding.fingerprint, (finding, parent_line))

    active_findings: list[Finding] = []
    suppressed_findings: list[Finding] = []

    for finding, parent_line in deduped.values():
        sup_reason: str | None = None
        sup_info = file_suppressions.get(finding.file_path)
        if sup_info is not None:
            lines, directives = sup_info
            sup_reason = _find_suppression_for_line(
                finding.rule_id, finding.line, lines, directives
            )
            if sup_reason is None and parent_line != finding.line:
                sup_reason = _find_suppression_for_line(
                    finding.rule_id, parent_line, lines, directives
                )

        if sup_reason is not None:
            finding.suppressed = True
            finding.suppression_reason = sup_reason
            suppressed_findings.append(finding)
        else:
            active_findings.append(finding)

    active_findings.sort(key=lambda f: f.sort_key())
    suppressed_findings.sort(key=lambda f: f.sort_key())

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
        target_paths=[str(p) for p in target_paths],
        findings=active_findings,
        suppressed_findings=suppressed_findings,
        parse_errors=parse_errors,
        telemetry=telemetry,
    )
