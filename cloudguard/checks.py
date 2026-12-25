"""Cross-resource Python security checks for CloudGuard."""

from __future__ import annotations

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
    vpc_by_name: dict[str, ResourceRecord] = {v.name: v for v in vpcs}
    vpc_by_id: dict[str, ResourceRecord] = {}
    for v in vpcs:
        vid = v.attributes.get("id")
        if isinstance(vid, str) and vid:
            vpc_by_id[vid] = v

    covered_vpc_ids: set[str] = set()
    for fl in flow_logs:
        ref_name, literal = _extract_vpc_ref(fl.attributes.get("vpc_id"))
        if ref_name and ref_name in vpc_by_name:
            covered_vpc_ids.add(vpc_by_name[ref_name].resource_id)
        elif literal and literal in vpc_by_id:
            covered_vpc_ids.add(vpc_by_id[literal].resource_id)

    findings: list[Finding] = []
    for vpc in vpcs:
        if vpc.resource_id not in covered_vpc_ids:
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

    bucket_by_name: dict[str, ResourceRecord] = {b.name: b for b in buckets}
    bucket_by_literal: dict[str, ResourceRecord] = {}
    for b in buckets:
        lit = b.attributes.get("bucket")
        if isinstance(lit, str) and lit:
            bucket_by_literal[lit] = b

    def _resolve_bucket(attr_value: Any) -> ResourceRecord | None:
        ref_name, literal = _extract_s3_bucket_ref(attr_value)
        if ref_name and ref_name in bucket_by_name:
            return bucket_by_name[ref_name]
        if literal and literal in bucket_by_literal:
            return bucket_by_literal[literal]
        return None

    versioned_bucket_ids: set[str] = set()
    for vrec in ver_resources:
        target = _resolve_bucket(vrec.attributes.get("bucket"))
        if target is None:
            continue
        for cfg in _as_list(vrec.attributes.get("versioning_configuration")):
            if (
                isinstance(cfg, dict)
                and str(cfg.get("status", "")).strip().lower() == "enabled"
            ):
                versioned_bucket_ids.add(target.resource_id)
                break

    logged_bucket_ids: set[str] = set()
    for lrec in log_resources:
        target = _resolve_bucket(lrec.attributes.get("bucket"))
        if target is None:
            continue
        tb = lrec.attributes.get("target_bucket")
        if isinstance(tb, str) and tb.strip():
            logged_bucket_ids.add(target.resource_id)

    findings: list[Finding] = []
    for bucket in buckets:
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

        has_versioning = has_inline_ver or (bucket.resource_id in versioned_bucket_ids)
        has_logging = has_inline_log or (bucket.resource_id in logged_bucket_ids)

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
