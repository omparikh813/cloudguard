"""Cross-resource Python security checks for CloudGuard."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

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

SENSITIVE_PORTS: tuple[int, ...] = (22, 3389, 3306, 5432, 6379, 27017)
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


def check_s3_public_access(records: list[ResourceRecord]) -> list[Finding]:
    """TF-AWS-001: S3 bucket permits public ACLs or lacks a full aws_s3_bucket_public_access_block."""
    rule = _RULE_MAP["TF-AWS-001"]
    buckets = [r for r in records if r.resource_type == "aws_s3_bucket"]
    acl_resources = [r for r in records if r.resource_type == "aws_s3_bucket_acl"]
    pab_resources = [
        r for r in records if r.resource_type == "aws_s3_bucket_public_access_block"
    ]

    # Map bucket name / literal bucket value to aws_s3_bucket records
    bucket_by_name: dict[str, ResourceRecord] = {b.name: b for b in buckets}
    bucket_by_literal: dict[str, ResourceRecord] = {}
    for b in buckets:
        literal = b.attributes.get("bucket")
        if isinstance(literal, str) and literal:
            bucket_by_literal[literal] = b

    def _resolve_bucket(attr_value: Any) -> ResourceRecord | None:
        ref_name, literal = _extract_s3_bucket_ref(attr_value)
        if ref_name and ref_name in bucket_by_name:
            return bucket_by_name[ref_name]
        if literal and literal in bucket_by_literal:
            return bucket_by_literal[literal]
        return None

    # Associate aws_s3_bucket_public_access_block and aws_s3_bucket_acl with buckets
    pab_by_bucket_id: dict[str, list[ResourceRecord]] = {}
    for pab in pab_resources:
        target = _resolve_bucket(pab.attributes.get("bucket"))
        if target is not None:
            pab_by_bucket_id.setdefault(target.resource_id, []).append(pab)

    acl_by_bucket_id: dict[str, list[ResourceRecord]] = {}
    orphan_public_acls: list[ResourceRecord] = []
    for acl_rec in acl_resources:
        target = _resolve_bucket(acl_rec.attributes.get("bucket"))
        if target is not None:
            acl_by_bucket_id.setdefault(target.resource_id, []).append(acl_rec)
        else:
            acl_val = str(acl_rec.attributes.get("acl", "")).strip().lower()
            if acl_val in PUBLIC_S3_ACLS:
                orphan_public_acls.append(acl_rec)

    findings: list[Finding] = []

    for bucket in buckets:
        reasons: list[str] = []

        # 1. Check inline acl attribute on aws_s3_bucket
        inline_acl = str(bucket.attributes.get("acl", "")).strip().lower()
        if inline_acl in PUBLIC_S3_ACLS:
            reasons.append(f"sets public inline acl='{inline_acl}'")

        # 2. Check linked aws_s3_bucket_acl resources
        for acl_rec in acl_by_bucket_id.get(bucket.resource_id, []):
            ext_acl = str(acl_rec.attributes.get("acl", "")).strip().lower()
            if ext_acl in PUBLIC_S3_ACLS:
                reasons.append(
                    f"linked {acl_rec.resource_id} sets public acl='{ext_acl}'"
                )

        # 3. Check linked aws_s3_bucket_public_access_block
        linked_pabs = pab_by_bucket_id.get(bucket.resource_id, [])
        if not linked_pabs:
            reasons.append("lacks an associated aws_s3_bucket_public_access_block")
        else:
            has_full_block = False
            missing_report: list[str] = []
            for pab in linked_pabs:
                missing = [
                    flag
                    for flag in S3_PUBLIC_ACCESS_BLOCK_FLAGS
                    if not _as_bool(pab.attributes.get(flag))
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

    for acl_rec in orphan_public_acls:
        ext_acl = str(acl_rec.attributes.get("acl", "")).strip().lower()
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
            "Security group exposes 0.0.0.0/0 or ::/0 on sensitive ports "
            "(22, 3389, 3306, 5432, 6379, 27017)"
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
