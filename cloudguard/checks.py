"""Cross-resource Python security checks for CloudGuard."""

from __future__ import annotations

import copy
import fnmatch
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

import hcl2

from cloudguard.reporting import Finding

if TYPE_CHECKING:
    from cloudguard.scanner import ResourceRecord

PUBLIC_S3_ACLS: frozenset[str] = frozenset(
    {
        "public-read",
        "public-read-write",
        "authenticated-read",
        "website",
    }
)

S3_PUBLIC_ACCESS_BLOCK_FLAGS: tuple[str, ...] = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)

SENSITIVE_PORTS: tuple[int, ...] = (
    22,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    6379,
    9200,
    11211,
    27017,
)
PUBLIC_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})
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

_TF_REF_RE = re.compile(
    r"^(?:\$\{)?(?P<rtype>[a-zA-Z0-9_]+)\.(?P<rname>[a-zA-Z0-9_-]+)(?:\.[a-zA-Z0-9_]+)?\}?$"
)

_JSONENCODE_RE = re.compile(
    r"^\s*(?:\$\{)?\s*jsonencode\((.*)\)\s*\}?\s*$",
    re.DOTALL,
)

_TOSET_RE = re.compile(
    r"^\s*(?:\$\{)?\s*toset\((.*)\)\s*\}?\s*$",
    re.DOTALL,
)

_PURE_EACH_RE = re.compile(
    r"^\s*(?:\$\{)?\s*each\.(key|value)(?:\.([a-zA-Z0-9_-]+))?\s*\}?\s*$"
)
_INLINE_EACH_RE = re.compile(
    r"\$\{\s*each\.(key|value)(?:\.([a-zA-Z0-9_-]+))?\s*\}"
)

_STRONG_ELB_TLS_RE = re.compile(
    r"(?:TLS[-_]?1[-_.]?[23]|TLS13[-_]?1[-_.]?[23]|FS[-_]?1[-_.]?2)\b",
    re.IGNORECASE,
)
_WEAK_ELB_TLS_RE = re.compile(
    r"(?:TLS13[-_]?1[-_.]?[01]|TLS[-_]?1[-_.]?[01]|FS[-_]?1[-_.]?[01])\b",
    re.IGNORECASE,
)
_WEAK_CLOUDFRONT_TLS_RE = re.compile(
    r"^(?:SSLv?3|TLSv1(?:_2016|\.1(?:_2016)?)?)$",
    re.IGNORECASE,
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


@dataclass(frozen=True)
class PythonRule:
    """Metadata and callable for a Python-based cross-resource security rule."""

    id: str
    title: str
    description: str
    severity: str
    baseline: str
    provider: str
    remediation: str
    fn: Callable[[list[ResourceRecord]], list[Finding]]

    def to_metadata(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "baseline": self.baseline,
            "provider": self.provider,
            "engine": "python",
            "remediation": self.remediation,
        }


def _extract_s3_bucket_ref(raw_value: Any) -> tuple[str | None, str | None]:
    """Return (terraform_resource_name, literal_bucket_name) from a bucket reference attribute."""
    if not isinstance(raw_value, str):
        return None, None
    cleaned = raw_value.strip().strip('"').strip("'")
    match = _TF_REF_RE.match(cleaned)
    if match and match.group("rtype") == "aws_s3_bucket":
        return match.group("rname"), None
    return None, cleaned


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return False


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _parse_static_foreach(raw_for_each: Any) -> list[tuple[Any, Any]] | None:
    """Parse a static Terraform for_each map, list, or toset([...]) into (key, value) pairs."""
    if raw_for_each is None:
        return None
    val = raw_for_each
    if isinstance(val, str):
        match = _TOSET_RE.match(val)
        if not match:
            return None
        inner = match.group(1).strip()
        try:
            loaded = (
                hcl2.loads(f"_ = {inner}", serialization_options=_HCL2_OPTIONS)
                if _HCL2_OPTIONS is not None
                else hcl2.loads(f"_ = {inner}")
            )
            val = loaded.get("_")
        except Exception:
            return None
    if isinstance(val, dict):
        return list(val.items())
    if isinstance(val, list):
        return [(item, item) for item in val]
    return None


def _substitute_each(obj: Any, each_key: Any, each_val: Any) -> Any:
    """Substitute each.key, each.value, and each.value.<attr> inside an attribute tree."""
    if isinstance(obj, dict):
        return {
            k: (v if k == "for_each" else _substitute_each(v, each_key, each_val))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_substitute_each(item, each_key, each_val) for item in obj]
    if not isinstance(obj, str):
        return obj

    pure = _PURE_EACH_RE.match(obj)
    if pure:
        kind, attr = pure.group(1), pure.group(2)
        base = each_key if kind == "key" else each_val
        if attr is not None:
            if isinstance(base, dict) and attr in base:
                return copy.deepcopy(base[attr])
            return obj
        return copy.deepcopy(base)

    if "${" in obj:
        def _replace(match: re.Match[str]) -> str:
            kind, attr = match.group(1), match.group(2)
            base = each_key if kind == "key" else each_val
            if attr is not None:
                if isinstance(base, dict) and attr in base:
                    return str(base[attr])
                return match.group(0)
            return str(base)

        return _INLINE_EACH_RE.sub(_replace, obj)

    return obj


def expand_foreach_entries(rec: ResourceRecord) -> list[dict[str, Any]]:
    """Expand a resource with a static for_each into per-instance attribute dicts."""
    pairs = _parse_static_foreach(rec.attributes.get("for_each"))
    if pairs is None:
        return [rec.attributes]
    return [_substitute_each(rec.attributes, k, v) for k, v in pairs]


def record_key(rec: ResourceRecord) -> tuple[str, str]:
    """Unique identifier for a resource record scoped to its file."""
    return (rec.file_path, rec.resource_id)


def build_resource_resolver(
    targets: list[ResourceRecord],
    literal_attr: str,
) -> Callable[[ResourceRecord, str | None, str | None], ResourceRecord | None]:
    """Build a scoped resolver preferring same file, then same module_dir, then global."""
    by_file_name: dict[tuple[str, str], ResourceRecord] = {}
    by_mod_name: dict[tuple[str, str], ResourceRecord] = {}
    by_name: dict[str, ResourceRecord] = {}
    by_file_lit: dict[tuple[str, str], ResourceRecord] = {}
    by_mod_lit: dict[tuple[str, str], ResourceRecord] = {}
    by_lit: dict[str, ResourceRecord] = {}

    for rec in targets:
        by_file_name[(rec.file_path, rec.name)] = rec
        by_mod_name.setdefault((rec.module_dir, rec.name), rec)
        by_name.setdefault(rec.name, rec)
        lit = rec.attributes.get(literal_attr)
        if isinstance(lit, str) and lit:
            by_file_lit[(rec.file_path, lit)] = rec
            by_mod_lit.setdefault((rec.module_dir, lit), rec)
            by_lit.setdefault(lit, rec)

    def _resolve(
        src: ResourceRecord,
        ref_name: str | None,
        literal: str | None,
    ) -> ResourceRecord | None:
        if ref_name:
            hit = (
                by_file_name.get((src.file_path, ref_name))
                or by_mod_name.get((src.module_dir, ref_name))
                or by_name.get(ref_name)
            )
            if hit is not None:
                return hit
        if literal:
            return (
                by_file_lit.get((src.file_path, literal))
                or by_mod_lit.get((src.module_dir, literal))
                or by_lit.get(literal)
            )
        return None

    return _resolve


def check_s3_public_access(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-001: S3 bucket permits public ACLs or lacks a full aws_s3_bucket_public_access_block."""
    rule = _RULE_MAP["TF-AWS-001"]
    buckets = [r for r in records if r.resource_type == "aws_s3_bucket"]
    acl_resources = [r for r in records if r.resource_type == "aws_s3_bucket_acl"]
    pab_resources = [
        r for r in records if r.resource_type == "aws_s3_bucket_public_access_block"
    ]

    resolve_bucket = build_resource_resolver(buckets, "bucket")

    # Associate aws_s3_bucket_public_access_block and aws_s3_bucket_acl with buckets
    pab_by_bucket: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for pab in pab_resources:
        for entry in expand_foreach_entries(pab):
            ref_name, literal = _extract_s3_bucket_ref(entry.get("bucket"))
            target = resolve_bucket(pab, ref_name, literal)
            if target is not None:
                pab_by_bucket.setdefault(record_key(target), []).append(entry)

    acl_by_bucket: dict[tuple[str, str], list[tuple[ResourceRecord, dict[str, Any]]]] = {}
    orphan_public_acls: list[tuple[ResourceRecord, str]] = []
    for acl_rec in acl_resources:
        for entry in expand_foreach_entries(acl_rec):
            ref_name, literal = _extract_s3_bucket_ref(entry.get("bucket"))
            target = resolve_bucket(acl_rec, ref_name, literal)
            if target is not None:
                acl_by_bucket.setdefault(record_key(target), []).append(
                    (acl_rec, entry)
                )
            else:
                acl_val = str(entry.get("acl", "")).strip().lower()
                if acl_val in PUBLIC_S3_ACLS:
                    orphan_public_acls.append((acl_rec, acl_val))

    findings: list[Finding] = []

    for bucket in buckets:
        bkey = record_key(bucket)
        reasons: list[str] = []

        # 1. Check inline acl attribute on aws_s3_bucket
        inline_acl = str(bucket.attributes.get("acl", "")).strip().lower()
        if inline_acl in PUBLIC_S3_ACLS:
            reasons.append(f"sets public inline acl='{inline_acl}'")

        # 2. Check linked aws_s3_bucket_acl resources
        for acl_rec, acl_attrs in acl_by_bucket.get(bkey, []):
            ext_acl = str(acl_attrs.get("acl", "")).strip().lower()
            if ext_acl in PUBLIC_S3_ACLS:
                reasons.append(
                    f"linked {acl_rec.resource_id} sets public acl='{ext_acl}'"
                )

        # 3. Check linked aws_s3_bucket_public_access_block
        linked_pabs = pab_by_bucket.get(bkey, [])
        if not linked_pabs:
            reasons.append("lacks an associated aws_s3_bucket_public_access_block")
        else:
            has_full_block = False
            missing_report: list[str] = []
            for pab_attrs in linked_pabs:
                missing = [
                    flag
                    for flag in S3_PUBLIC_ACCESS_BLOCK_FLAGS
                    if not _as_bool(pab_attrs.get(flag))
                ]
                if not missing:
                    has_full_block = True
                    break
                missing_report = missing
            if not has_full_block:
                reasons.append(
                    "incomplete aws_s3_bucket_public_access_block "
                    f"(not enabled: {', '.join(missing_report)})"
                )

        if reasons:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=bucket.resource_type,
                    resource_name=bucket.name,
                    resource_id=bucket.resource_id,
                    file_path=bucket.file_path,
                    line=bucket.line,
                    remediation=rule.remediation,
                    details="; ".join(reasons),
                )
            )

    seen_orphan_ids: set[str] = set()
    for acl_rec, ext_acl in orphan_public_acls:
        if acl_rec.resource_id in seen_orphan_ids:
            continue
        seen_orphan_ids.add(acl_rec.resource_id)
        findings.append(
            Finding(
                rule_id=rule.id,
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                baseline=rule.baseline,
                provider=rule.provider,
                resource_type=acl_rec.resource_type,
                resource_name=acl_rec.name,
                resource_id=acl_rec.resource_id,
                file_path=acl_rec.file_path,
                line=acl_rec.line,
                remediation=rule.remediation,
                details=f"sets public acl='{ext_acl}'",
            )
        )

    return findings


def _parse_port(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _exposed_sensitive_ports(
    from_port: Any, to_port: Any, protocol: Any
) -> list[int]:
    proto = str(protocol).strip().lower() if protocol is not None else ""
    if proto in {"-1", "all"}:
        return list(SENSITIVE_PORTS)

    start = _parse_port(from_port)
    end = _parse_port(to_port)
    if start is None or end is None:
        return []
    low, high = (start, end) if start <= end else (end, start)
    return [port for port in SENSITIVE_PORTS if low <= port <= high]


def _public_cidrs_in_rule(rule_block: dict[str, Any]) -> list[str]:
    cidrs: list[str] = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        for item in _as_list(rule_block.get(key)):
            if isinstance(item, str) and item.strip() in PUBLIC_CIDRS:
                cidrs.append(item.strip())
    for key in ("cidr_ipv4", "cidr_ipv6"):
        val = rule_block.get(key)
        if isinstance(val, str) and val.strip() in PUBLIC_CIDRS:
            cidrs.append(val.strip())
    return sorted(set(cidrs))


def check_security_group_open_ports(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-003: Security group exposes 0.0.0.0/0 or ::/0 on sensitive ports."""
    rule = _RULE_MAP["TF-AWS-003"]
    findings: list[Finding] = []

    for rec in records:
        if rec.resource_type == "aws_security_group":
            exposed_ports: set[int] = set()
            exposed_cidrs: set[str] = set()
            for block in _as_list(rec.attributes.get("ingress")):
                if not isinstance(block, dict):
                    continue
                pub_cidrs = _public_cidrs_in_rule(block)
                if not pub_cidrs:
                    continue
                ports = _exposed_sensitive_ports(
                    block.get("from_port"),
                    block.get("to_port"),
                    block.get("protocol"),
                )
                if ports:
                    exposed_ports.update(ports)
                    exposed_cidrs.update(pub_cidrs)

            if exposed_ports:
                ports_str = ", ".join(str(p) for p in sorted(exposed_ports))
                cidrs_str = ", ".join(sorted(exposed_cidrs))
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        baseline=rule.baseline,
                        provider=rule.provider,
                        resource_type=rec.resource_type,
                        resource_name=rec.name,
                        resource_id=rec.resource_id,
                        file_path=rec.file_path,
                        line=rec.line,
                        remediation=rule.remediation,
                        details=f"Ingress exposes sensitive port(s) [{ports_str}] to {cidrs_str}",
                    )
                )

        elif rec.resource_type == "aws_security_group_rule":
            rule_type = str(rec.attributes.get("type", "")).strip().lower()
            if rule_type != "ingress":
                continue
            pub_cidrs = _public_cidrs_in_rule(rec.attributes)
            if not pub_cidrs:
                continue
            ports = _exposed_sensitive_ports(
                rec.attributes.get("from_port"),
                rec.attributes.get("to_port"),
                rec.attributes.get("protocol"),
            )
            if ports:
                ports_str = ", ".join(str(p) for p in sorted(ports))
                cidrs_str = ", ".join(pub_cidrs)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        baseline=rule.baseline,
                        provider=rule.provider,
                        resource_type=rec.resource_type,
                        resource_name=rec.name,
                        resource_id=rec.resource_id,
                        file_path=rec.file_path,
                        line=rec.line,
                        remediation=rule.remediation,
                        details=f"Ingress rule exposes sensitive port(s) [{ports_str}] to {cidrs_str}",
                    )
                )

        elif rec.resource_type == "aws_vpc_security_group_ingress_rule":
            pub_cidrs = _public_cidrs_in_rule(rec.attributes)
            if not pub_cidrs:
                continue
            ports = _exposed_sensitive_ports(
                rec.attributes.get("from_port"),
                rec.attributes.get("to_port"),
                rec.attributes.get("ip_protocol"),
            )
            if ports:
                ports_str = ", ".join(str(p) for p in sorted(ports))
                cidrs_str = ", ".join(pub_cidrs)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        baseline=rule.baseline,
                        provider=rule.provider,
                        resource_type=rec.resource_type,
                        resource_name=rec.name,
                        resource_id=rec.resource_id,
                        file_path=rec.file_path,
                        line=rec.line,
                        remediation=rule.remediation,
                        details=f"VPC ingress rule exposes sensitive port(s) [{ports_str}] to {cidrs_str}",
                    )
                )

    return findings


def _is_restricting_network_policy(rec: ResourceRecord) -> bool:
    """Return True if a NetworkPolicy restricts ingress and/or egress traffic."""
    spec = rec.attributes.get("spec")
    if not isinstance(spec, dict):
        return False

    policy_types = [str(pt) for pt in _as_list(spec.get("policyTypes"))]
    has_ingress_key = "ingress" in spec
    has_egress_key = "egress" in spec
    ingress_rules = spec.get("ingress")
    egress_rules = spec.get("egress")

    # Detect wide-open allow-all ingress-only policies like `ingress: [{}]`
    allow_all_ingress = (
        isinstance(ingress_rules, list)
        and len(ingress_rules) == 1
        and isinstance(ingress_rules[0], dict)
        and len(ingress_rules[0]) == 0
    )
    allow_all_egress = (
        isinstance(egress_rules, list)
        and len(egress_rules) == 1
        and isinstance(egress_rules[0], dict)
        and len(egress_rules[0]) == 0
    )

    restricts_ingress = (
        ("Ingress" in policy_types or has_ingress_key) and not allow_all_ingress
    )
    restricts_egress = (
        ("Egress" in policy_types or has_egress_key) and not allow_all_egress
    )

    # A default-deny NetworkPolicy with empty spec.podSelector and policyTypes/empty rules restricts traffic.
    if restricts_ingress or restricts_egress:
        return True
    if "podSelector" in spec and not has_ingress_key and not has_egress_key and not policy_types:
        # In Kubernetes, a NetworkPolicy with no ingress/egress/policyTypes defaults to Ingress deny-all.
        return True
    return False


def _extract_workload_pod_labels(rec: ResourceRecord) -> dict[str, str]:
    """Return the pod template labels (or Pod metadata labels) for a Kubernetes workload."""
    attrs = rec.attributes
    kind = rec.resource_type
    raw_labels: Any = None

    if kind == "Pod":
        meta = attrs.get("metadata")
        if isinstance(meta, dict):
            raw_labels = meta.get("labels")
    elif kind == "CronJob":
        spec = attrs.get("spec")
        if isinstance(spec, dict):
            jt = spec.get("jobTemplate")
            if isinstance(jt, dict) and isinstance(jt.get("spec"), dict):
                tpl = jt["spec"].get("template")
                if isinstance(tpl, dict) and isinstance(tpl.get("metadata"), dict):
                    raw_labels = tpl["metadata"].get("labels")
    else:
        spec = attrs.get("spec")
        if isinstance(spec, dict):
            tpl = spec.get("template")
            if isinstance(tpl, dict) and isinstance(tpl.get("metadata"), dict):
                raw_labels = tpl["metadata"].get("labels")

    if not isinstance(raw_labels, dict):
        return {}
    return {str(k): str(v) for k, v in raw_labels.items()}


def _pod_selector_matches(pod_selector: Any, pod_labels: dict[str, str]) -> bool:
    """Evaluate a Kubernetes LabelSelector (matchLabels + matchExpressions) against pod labels."""
    if not isinstance(pod_selector, dict) or not pod_selector:
        # Empty podSelector ({}) selects all pods in the namespace.
        return True

    match_labels = pod_selector.get("matchLabels")
    if isinstance(match_labels, dict):
        for key, expected in match_labels.items():
            if pod_labels.get(str(key)) != str(expected):
                return False

    match_expressions = pod_selector.get("matchExpressions")
    if isinstance(match_expressions, list):
        for expr in match_expressions:
            if not isinstance(expr, dict):
                continue
            key = str(expr.get("key", ""))
            operator = str(expr.get("operator", ""))
            values = {str(v) for v in _as_list(expr.get("values"))}
            present = key in pod_labels
            actual = pod_labels.get(key)

            if operator == "In":
                if not present or actual not in values:
                    return False
            elif operator == "NotIn":
                if present and actual in values:
                    return False
            elif operator == "Exists":
                if not present:
                    return False
            elif operator == "DoesNotExist":
                if present:
                    return False

    return True


def check_k8s_network_policy(records: list[ResourceRecord]) -> list[Finding]:
    """K8S-010: Workload lacks an associated restricting NetworkPolicy matching its pod labels."""
    rule = _RULE_MAP["K8S-010"]
    workloads = [
        r
        for r in records
        if r.provider == "kubernetes" and r.resource_type in K8S_WORKLOAD_KINDS
    ]
    if not workloads:
        return []

    policies_by_ns: dict[str, list[ResourceRecord]] = {}
    for rec in records:
        if rec.provider == "kubernetes" and rec.resource_type == "NetworkPolicy":
            if _is_restricting_network_policy(rec):
                ns = rec.namespace or "default"
                policies_by_ns.setdefault(ns, []).append(rec)

    findings: list[Finding] = []
    for workload in workloads:
        ns = workload.namespace or "default"
        ns_policies = policies_by_ns.get(ns, [])
        pod_labels = _extract_workload_pod_labels(workload)

        covered = any(
            _pod_selector_matches(
                (pol.attributes.get("spec") or {}).get("podSelector"),
                pod_labels,
            )
            for pol in ns_policies
        )

        if not covered:
            if not ns_policies:
                detail = (
                    f"Namespace '{ns}' has no restricting NetworkPolicy "
                    f"covering workload {workload.resource_id}"
                )
            else:
                detail = (
                    f"No restricting NetworkPolicy in namespace '{ns}' selects "
                    f"workload {workload.resource_id} (pod labels: {pod_labels or '{}'})"
                )
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=workload.resource_type,
                    resource_name=workload.name,
                    resource_id=workload.resource_id,
                    file_path=workload.file_path,
                    line=workload.line,
                    remediation=rule.remediation,
                    details=detail,
                )
            )
    return findings


def _decode_json_list(raw: Any) -> list[dict[str, Any]]:
    """Decode an HCL2 jsonencode([...]), JSON string/heredoc, or list of dicts."""
    parsed: Any = None
    if isinstance(raw, list):
        parsed = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        match = _JSONENCODE_RE.match(text)
        if match:
            inner = match.group(1).strip()
            try:
                loaded = (
                    hcl2.loads(f"_ = {inner}", serialization_options=_HCL2_OPTIONS)
                    if _HCL2_OPTIONS is not None
                    else hcl2.loads(f"_ = {inner}")
                )
                parsed = loaded.get("_")
            except Exception:
                return []
        elif text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def check_eks_public_endpoint(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-011: EKS cluster exposes public API endpoint to 0.0.0.0/0 or ::/0."""
    rule = _RULE_MAP["TF-AWS-011"]
    findings: list[Finding] = []

    for rec in records:
        if rec.resource_type != "aws_eks_cluster":
            continue
        vpc_configs = [b for b in _as_list(rec.attributes.get("vpc_config")) if isinstance(b, dict)]
        vpc_cfg = vpc_configs[0] if vpc_configs else {}

        # AWS EKS defaults endpoint_public_access to true when omitted
        if "endpoint_public_access" not in vpc_cfg or vpc_cfg.get("endpoint_public_access") is None:
            public_enabled = True
        else:
            public_enabled = _as_bool(vpc_cfg.get("endpoint_public_access"))

        if not public_enabled:
            continue

        raw_cidrs = vpc_cfg.get("public_access_cidrs")
        cidrs = [str(c).strip() for c in _as_list(raw_cidrs) if isinstance(c, str) and c.strip()]

        # AWS EKS defaults public_access_cidrs to ["0.0.0.0/0"] when omitted/empty
        if not cidrs:
            reason = "public API endpoint enabled with unrestricted default CIDRs (0.0.0.0/0)"
        else:
            exposed = sorted(c for c in cidrs if c in PUBLIC_CIDRS)
            if not exposed:
                continue
            reason = f"public API endpoint allows unrestricted CIDR(s): {', '.join(exposed)}"

        findings.append(
            Finding(
                rule_id=rule.id,
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                baseline=rule.baseline,
                provider=rule.provider,
                resource_type=rec.resource_type,
                resource_name=rec.name,
                resource_id=rec.resource_id,
                file_path=rec.file_path,
                line=rec.line,
                remediation=rule.remediation,
                details=reason,
            )
        )

    return findings


def check_ecs_privileged_container(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-012: ECS task definition runs a container with privileged = true."""
    rule = _RULE_MAP["TF-AWS-012"]
    findings: list[Finding] = []

    for rec in records:
        if rec.resource_type != "aws_ecs_task_definition":
            continue
        containers = _decode_json_list(rec.attributes.get("container_definitions"))
        privileged_names: list[str] = []
        for idx, container in enumerate(containers):
            if _as_bool(container.get("privileged")):
                privileged_names.append(str(container.get("name") or f"container-{idx}"))

        if privileged_names:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=rec.resource_type,
                    resource_name=rec.name,
                    resource_id=rec.resource_id,
                    file_path=rec.file_path,
                    line=rec.line,
                    remediation=rule.remediation,
                    details=f"Privileged ECS container(s) in container_definitions: {', '.join(privileged_names)}",
                )
            )

    return findings


def check_alb_http_listener(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-013: ALB listener uses plain HTTP without redirecting to HTTPS."""
    rule = _RULE_MAP["TF-AWS-013"]
    findings: list[Finding] = []

    for rec in records:
        if rec.resource_type not in {"aws_lb_listener", "aws_alb_listener"}:
            continue
        protocol = str(rec.attributes.get("protocol", "")).strip().upper()
        if protocol != "HTTP":
            continue

        has_https_redirect = False
        for action in _as_list(rec.attributes.get("default_action")):
            if not isinstance(action, dict):
                continue
            if str(action.get("type", "")).strip().lower() != "redirect":
                continue
            for redir in _as_list(action.get("redirect")):
                if (
                    isinstance(redir, dict)
                    and str(redir.get("protocol", "")).strip().upper() == "HTTPS"
                ):
                    has_https_redirect = True
                    break
            if has_https_redirect:
                break

        if not has_https_redirect:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=rec.resource_type,
                    resource_name=rec.name,
                    resource_id=rec.resource_id,
                    file_path=rec.file_path,
                    line=rec.line,
                    remediation=rule.remediation,
                    details="HTTP listener lacks a default_action redirecting traffic to HTTPS",
                )
            )

    return findings


def _extract_vpc_ref(raw_value: Any) -> tuple[str | None, str | None]:
    """Return (terraform_vpc_name, literal_vpc_id) from a vpc_id attribute."""
    if not isinstance(raw_value, str):
        return None, None
    cleaned = raw_value.strip().strip('"').strip("'")
    match = _TF_REF_RE.match(cleaned)
    if match and match.group("rtype") == "aws_vpc":
        return match.group("rname"), None
    return None, cleaned


def check_vpc_flow_logs(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-016: AWS VPC lacks an associated aws_flow_log resource."""
    rule = _RULE_MAP["TF-AWS-016"]
    vpcs = [r for r in records if r.resource_type == "aws_vpc"]
    if not vpcs:
        return []

    flow_logs = [r for r in records if r.resource_type == "aws_flow_log"]
    resolve_vpc = build_resource_resolver(vpcs, "id")

    covered_vpcs: set[tuple[str, str]] = set()
    for fl in flow_logs:
        for entry in expand_foreach_entries(fl):
            ref_name, literal = _extract_vpc_ref(entry.get("vpc_id"))
            target = resolve_vpc(fl, ref_name, literal)
            if target is not None:
                covered_vpcs.add(record_key(target))

    findings: list[Finding] = []
    for vpc in vpcs:
        if record_key(vpc) not in covered_vpcs:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=vpc.resource_type,
                    resource_name=vpc.name,
                    resource_id=vpc.resource_id,
                    file_path=vpc.file_path,
                    line=vpc.line,
                    remediation=rule.remediation,
                    details="VPC has no associated aws_flow_log resource",
                )
            )
    return findings


def check_s3_versioning_and_logging(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-017: S3 bucket lacks enabled versioning or access logging."""
    rule = _RULE_MAP["TF-AWS-017"]
    buckets = [r for r in records if r.resource_type == "aws_s3_bucket"]
    if not buckets:
        return []

    ver_resources = [r for r in records if r.resource_type == "aws_s3_bucket_versioning"]
    log_resources = [r for r in records if r.resource_type == "aws_s3_bucket_logging"]
    resolve_bucket = build_resource_resolver(buckets, "bucket")

    versioned_buckets: set[tuple[str, str]] = set()
    for vrec in ver_resources:
        for entry in expand_foreach_entries(vrec):
            ref_name, literal = _extract_s3_bucket_ref(entry.get("bucket"))
            target = resolve_bucket(vrec, ref_name, literal)
            if target is None:
                continue
            for cfg in _as_list(entry.get("versioning_configuration")):
                if (
                    isinstance(cfg, dict)
                    and str(cfg.get("status", "")).strip().lower() == "enabled"
                ):
                    versioned_buckets.add(record_key(target))
                    break

    logged_buckets: set[tuple[str, str]] = set()
    for lrec in log_resources:
        for entry in expand_foreach_entries(lrec):
            ref_name, literal = _extract_s3_bucket_ref(entry.get("bucket"))
            target = resolve_bucket(lrec, ref_name, literal)
            if target is None:
                continue
            tb = entry.get("target_bucket")
            if isinstance(tb, str) and tb.strip():
                logged_buckets.add(record_key(target))

    findings: list[Finding] = []
    for bucket in buckets:
        bkey = record_key(bucket)
        has_inline_ver = any(
            isinstance(v, dict) and _as_bool(v.get("enabled"))
            for v in _as_list(bucket.attributes.get("versioning"))
        )
        has_inline_log = any(
            isinstance(lg, dict)
            and isinstance(lg.get("target_bucket"), str)
            and lg["target_bucket"].strip() != ""
            for lg in _as_list(bucket.attributes.get("logging"))
        )

        has_versioning = has_inline_ver or (bkey in versioned_buckets)
        has_logging = has_inline_log or (bkey in logged_buckets)

        missing: list[str] = []
        if not has_versioning:
            missing.append("missing enabled versioning")
        if not has_logging:
            missing.append("missing access logging")

        if missing:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=bucket.resource_type,
                    resource_name=bucket.name,
                    resource_id=bucket.resource_id,
                    file_path=bucket.file_path,
                    line=bucket.line,
                    remediation=rule.remediation,
                    details="; ".join(missing),
                )
            )

    return findings


def check_cloudfront_http_allowed(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-020: CloudFront distribution allows unencrypted HTTP viewer requests."""
    rule = _RULE_MAP["TF-AWS-020"]
    findings: list[Finding] = []

    for rec in records:
        if rec.resource_type != "aws_cloudfront_distribution":
            continue
        insecure_behaviors: list[str] = []

        for block in _as_list(rec.attributes.get("default_cache_behavior")):
            if not isinstance(block, dict):
                continue
            policy = str(block.get("viewer_protocol_policy", "")).strip().lower()
            if policy == "allow-all":
                insecure_behaviors.append("default_cache_behavior")

        for idx, block in enumerate(_as_list(rec.attributes.get("ordered_cache_behavior"))):
            if not isinstance(block, dict):
                continue
            policy = str(block.get("viewer_protocol_policy", "")).strip().lower()
            if policy == "allow-all":
                pattern = block.get("path_pattern")
                label = (
                    f"ordered_cache_behavior[{pattern}]"
                    if isinstance(pattern, str) and pattern
                    else f"ordered_cache_behavior[{idx}]"
                )
                insecure_behaviors.append(label)

        if insecure_behaviors:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=rec.resource_type,
                    resource_name=rec.name,
                    resource_id=rec.resource_id,
                    file_path=rec.file_path,
                    line=rec.line,
                    remediation=rule.remediation,
                    details=(
                        "viewer_protocol_policy = \"allow-all\" in: "
                        + ", ".join(insecure_behaviors)
                    ),
                )
            )

    return findings


def _is_strong_elb_ssl_policy(policy: str) -> bool:
    """Return True if an AWS ELB/ALB/NLB ssl_policy enforces TLS 1.2 or higher."""
    cleaned = policy.strip()
    if not cleaned:
        return False
    if _WEAK_ELB_TLS_RE.search(cleaned):
        return False
    return _STRONG_ELB_TLS_RE.search(cleaned) is not None


def check_weak_tls_policy(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-021: TLS/HTTPS endpoint permits outdated TLS 1.0 or TLS 1.1 protocols."""
    rule = _RULE_MAP["TF-AWS-021"]
    findings: list[Finding] = []

    for rec in records:
        reason: str | None = None

        if rec.resource_type in {"aws_lb_listener", "aws_alb_listener"}:
            protocol = str(rec.attributes.get("protocol", "")).strip().upper()
            if protocol not in {"HTTPS", "TLS"}:
                continue
            raw_policy = rec.attributes.get("ssl_policy")
            policy = str(raw_policy).strip() if isinstance(raw_policy, str) else ""
            if not policy:
                reason = (
                    f"{protocol} listener omits ssl_policy "
                    "(defaults to ELBSecurityPolicy-2016-08 allowing TLS 1.0/1.1)"
                )
            elif not _is_strong_elb_ssl_policy(policy):
                reason = f"listener ssl_policy '{policy}' allows TLS 1.0 or TLS 1.1"

        elif rec.resource_type == "aws_api_gateway_domain_name":
            raw_policy = rec.attributes.get("security_policy")
            policy = str(raw_policy).strip().upper() if isinstance(raw_policy, str) else ""
            if not policy:
                reason = (
                    "API Gateway domain omits security_policy "
                    "(defaults to TLS_1_0)"
                )
            elif policy == "TLS_1_0":
                reason = "API Gateway domain sets security_policy = 'TLS_1_0'"

        elif rec.resource_type == "aws_cloudfront_distribution":
            for cert in _as_list(rec.attributes.get("viewer_certificate")):
                if not isinstance(cert, dict):
                    continue
                raw_min = cert.get("minimum_protocol_version")
                if isinstance(raw_min, str) and raw_min.strip():
                    if _WEAK_CLOUDFRONT_TLS_RE.match(raw_min.strip()):
                        reason = (
                            "CloudFront viewer_certificate sets outdated "
                            f"minimum_protocol_version = '{raw_min.strip()}'"
                        )
                        break

        elif rec.resource_type in {"aws_opensearch_domain", "aws_elasticsearch_domain"}:
            for opts in _as_list(rec.attributes.get("domain_endpoint_options")):
                if not isinstance(opts, dict):
                    continue
                raw_policy = opts.get("tls_security_policy")
                if isinstance(raw_policy, str) and "TLS-1-0" in raw_policy.upper():
                    reason = (
                        "domain_endpoint_options sets outdated "
                        f"tls_security_policy = '{raw_policy.strip()}'"
                    )
                    break

        if reason:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    baseline=rule.baseline,
                    provider=rule.provider,
                    resource_type=rec.resource_type,
                    resource_name=rec.name,
                    resource_id=rec.resource_id,
                    file_path=rec.file_path,
                    line=rec.line,
                    remediation=rule.remediation,
                    details=reason,
                )
            )

    return findings


def _registry_scan_patterns(records: list[ResourceRecord]) -> list[str]:
    """Collect active repository filter patterns from aws_ecr_registry_scanning_configuration."""
    patterns: list[str] = []
    for rec in records:
        if rec.resource_type != "aws_ecr_registry_scanning_configuration":
            continue
        for rule_block in _as_list(rec.attributes.get("rule")):
            if not isinstance(rule_block, dict):
                continue
            freq = str(rule_block.get("scan_frequency", "")).strip().upper()
            if freq not in {"SCAN_ON_PUSH", "CONTINUOUS_SCAN"}:
                continue
            for rfilter in _as_list(rule_block.get("repository_filter")):
                if not isinstance(rfilter, dict):
                    continue
                pat = rfilter.get("filter")
                if isinstance(pat, str) and pat.strip():
                    patterns.append(pat.strip())
    return patterns


def check_ecr_scan_on_push(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-024: ECR repository disables scan_on_push without registry-level scanning."""
    rule = _RULE_MAP["TF-AWS-024"]
    repos = [r for r in records if r.resource_type == "aws_ecr_repository"]
    if not repos:
        return []

    registry_patterns = _registry_scan_patterns(records)
    findings: list[Finding] = []

    for repo in repos:
        has_repo_scan = any(
            isinstance(cfg, dict) and _as_bool(cfg.get("scan_on_push"))
            for cfg in _as_list(repo.attributes.get("image_scanning_configuration"))
        )
        if has_repo_scan:
            continue

        repo_name = str(repo.attributes.get("name") or repo.name)
        covered_by_registry = any(
            pat == "*" or fnmatch.fnmatch(repo_name, pat) for pat in registry_patterns
        )
        if covered_by_registry:
            continue

        findings.append(
            Finding(
                rule_id=rule.id,
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                baseline=rule.baseline,
                provider=rule.provider,
                resource_type=repo.resource_type,
                resource_name=repo.name,
                resource_id=repo.resource_id,
                file_path=repo.file_path,
                line=repo.line,
                remediation=rule.remediation,
                details=(
                    "image_scanning_configuration.scan_on_push is disabled or omitted "
                    "and no aws_ecr_registry_scanning_configuration rule covers this repository"
                ),
            )
        )

    return findings


PYTHON_RULES: list[PythonRule] = [
    PythonRule(
        id="TF-AWS-001",
        title="S3 Bucket Permits Public Access",
        description=(
            "S3 bucket permits public ACLs or lacks a full "
            "aws_s3_bucket_public_access_block"
        ),
        severity="CRITICAL",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Remove public ACLs and attach an aws_s3_bucket_public_access_block "
            "with block_public_acls, block_public_policy, ignore_public_acls, "
            "and restrict_public_buckets all set to true."
        ),
        fn=check_s3_public_access,
    ),
    PythonRule(
        id="TF-AWS-003",
        title="Security Group Exposes Sensitive Ports to Public Internet",
        description=(
            "Security group exposes 0.0.0.0/0 or ::/0 on sensitive administrative "
            "or database ports (22, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017)"
        ),
        severity="HIGH",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Restrict ingress CIDRs on administrative and database ports to "
            "trusted internal IP ranges or security group references."
        ),
        fn=check_security_group_open_ports,
    ),
    PythonRule(
        id="TF-AWS-011",
        title="EKS Cluster Public API Endpoint Unrestricted",
        description=(
            "EKS cluster enables public API endpoint access with unrestricted "
            "0.0.0.0/0 or ::/0 CIDRs (explicit or by default)"
        ),
        severity="HIGH",
        baseline="CIS EKS",
        provider="aws",
        remediation=(
            "Set vpc_config.endpoint_public_access = false for private-only API "
            "access or restrict vpc_config.public_access_cidrs to trusted IP ranges."
        ),
        fn=check_eks_public_endpoint,
    ),
    PythonRule(
        id="TF-AWS-012",
        title="ECS Task Definition Runs Privileged Container",
        description=(
            "ECS task definition sets privileged: true in container_definitions"
        ),
        severity="CRITICAL",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Set privileged to false (or omit it) in every container inside "
            "aws_ecs_task_definition.container_definitions."
        ),
        fn=check_ecs_privileged_container,
    ),
    PythonRule(
        id="TF-AWS-013",
        title="Load Balancer Listener Uses Plain HTTP Without HTTPS Redirect",
        description=(
            "ALB listener accepts plain HTTP traffic without redirecting to HTTPS"
        ),
        severity="MEDIUM",
        baseline="AWS Guide",
        provider="aws",
        remediation=(
            "Use protocol = \"HTTPS\" with a TLS certificate or configure the HTTP "
            "listener default_action to redirect all traffic to HTTPS."
        ),
        fn=check_alb_http_listener,
    ),
    PythonRule(
        id="TF-AWS-016",
        title="VPC Lacks Flow Logs",
        description="AWS VPC does not have an associated aws_flow_log resource",
        severity="MEDIUM",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Attach an aws_flow_log resource referencing the VPC to capture "
            "network traffic metadata for auditing and incident response."
        ),
        fn=check_vpc_flow_logs,
    ),
    PythonRule(
        id="TF-AWS-017",
        title="S3 Bucket Missing Versioning or Access Logging",
        description="S3 bucket lacks enabled versioning or server access logging",
        severity="MEDIUM",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Enable versioning (aws_s3_bucket_versioning with status = \"Enabled\") "
            "and access logging (aws_s3_bucket_logging with target_bucket) on S3 buckets."
        ),
        fn=check_s3_versioning_and_logging,
    ),
    PythonRule(
        id="TF-AWS-020",
        title="CloudFront Distribution Allows Unencrypted HTTP Traffic",
        description=(
            "CloudFront distribution sets viewer_protocol_policy = \"allow-all\" "
            "on its default or an ordered cache behavior"
        ),
        severity="MEDIUM",
        baseline="AWS Guide",
        provider="aws",
        remediation=(
            "Set viewer_protocol_policy to \"redirect-to-https\" or \"https-only\" "
            "in default_cache_behavior and every ordered_cache_behavior block."
        ),
        fn=check_cloudfront_http_allowed,
    ),
    PythonRule(
        id="TF-AWS-021",
        title="Outdated or Weak TLS/SSL Security Policy",
        description=(
            "HTTPS/TLS load balancer listener, API Gateway domain, CloudFront distribution, "
            "or OpenSearch domain allows outdated TLS 1.0 or TLS 1.1 protocols"
        ),
        severity="HIGH",
        baseline="CIS AWS",
        provider="aws",
        remediation=(
            "Configure a TLS 1.2+ security policy (such as ELBSecurityPolicy-TLS13-1-2-2021-06 "
            "for ALB/NLB, TLS_1_2 for API Gateway, or TLSv1.2_2021 for CloudFront)."
        ),
        fn=check_weak_tls_policy,
    ),
    PythonRule(
        id="TF-AWS-024",
        title="ECR Repository Image Scanning Disabled",
        description=(
            "ECR repository disables or omits scan_on_push without a covering "
            "aws_ecr_registry_scanning_configuration rule"
        ),
        severity="MEDIUM",
        baseline="AWS Guide",
        provider="aws",
        remediation=(
            "Set image_scanning_configuration.scan_on_push = true on aws_ecr_repository "
            "or enable registry-level scanning via aws_ecr_registry_scanning_configuration."
        ),
        fn=check_ecr_scan_on_push,
    ),
    PythonRule(
        id="K8S-010",
        title="Workload Namespace Lacks Restricting NetworkPolicy",
        description="Workload namespace lacks an associated restricting NetworkPolicy",
        severity="MEDIUM",
        baseline="NSA/CISA",
        provider="kubernetes",
        remediation=(
            "Define a restricting NetworkPolicy in the workload's namespace "
            "to enforce default-deny ingress/egress and allow only explicit traffic flows."
        ),
        fn=check_k8s_network_policy,
    ),
]

_RULE_MAP: dict[str, PythonRule] = {r.id: r for r in PYTHON_RULES}
