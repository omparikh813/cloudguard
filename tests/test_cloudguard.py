"""Unit tests for CloudGuard: parsing, cross-file TF resolution, all 28 rules, suppressions, formats, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cloudguard.cli import main as cli_main
from cloudguard.reporting import (
    compute_baseline_diff,
    render_json,
    render_markdown,
    render_sarif,
    render_table,
)
from cloudguard.scanner import list_all_rules, scan_paths


@pytest.fixture(autouse=True)
def _isolated_rules_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate persisted CloudGuard rule configuration per test."""
    monkeypatch.setenv("CLOUDGUARD_CONFIG", str(tmp_path / "rules_config.json"))


# ---------------------------------------------------------------------------
# Rule Catalog Completeness (37 Rules)
# ---------------------------------------------------------------------------


def test_full_37_rule_catalog_loaded() -> None:
    rules = list_all_rules()
    expected_ids = {f"TF-AWS-{i:03d}" for i in range(1, 27)} | {
        f"K8S-{i:03d}" for i in range(1, 12)
    }
    assert len(rules) == 37
    assert {r["id"] for r in rules} == expected_ids

    by_id = {r["id"]: r for r in rules}
    for py_id in (
        "TF-AWS-001",
        "TF-AWS-003",
        "TF-AWS-011",
        "TF-AWS-012",
        "TF-AWS-013",
        "TF-AWS-016",
        "TF-AWS-017",
        "TF-AWS-020",
        "TF-AWS-021",
        "TF-AWS-024",
        "K8S-010",
    ):
        assert by_id[py_id]["engine"] == "python"
    assert sum(1 for r in rules if r["engine"] == "yaml") == 26


# ---------------------------------------------------------------------------
# Discovery, .gitignore, and Safe Parsing
# ---------------------------------------------------------------------------


def test_gitignore_is_respected(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\n*.ignored.tf\n", encoding="utf-8")

    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "bad.tf").write_text(
        'resource "aws_s3_bucket" "ignored" {\n  bucket = "ignored"\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "skip.ignored.tf").write_text(
        'resource "aws_s3_bucket" "skip" {\n  bucket = "skip"\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "active.tf").write_text(
        'resource "aws_s3_bucket" "active" {\n  bucket = "active"\n}\n',
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    assert report.telemetry.files_scanned == 1
    assert report.telemetry.resources_evaluated == 1
    assert {f.resource_id for f in report.findings} == {"aws_s3_bucket.active"}


def test_parse_errors_are_logged_without_aborting(tmp_path: Path) -> None:
    (tmp_path / "broken.tf").write_text('resource "aws_s3_bucket" "bad" { unclosed\n', encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("apiVersion: v1\nkind: [unclosed\n", encoding="utf-8")
    (tmp_path / "valid.tf").write_text(
        'resource "aws_s3_bucket" "ok" {\n  bucket = "demo"\n}\n',
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    assert report.telemetry.files_scanned == 3
    assert len(report.parse_errors) == 2
    assert {e.file_path for e in report.parse_errors} == {"broken.tf", "broken.yaml"}
    assert "TF-AWS-001" in {f.rule_id for f in report.findings}


def test_non_k8s_yaml_and_non_plan_json_are_ignored(tmp_path: Path) -> None:
    (tmp_path / "ci.yml").write_text("name: CI\non: [push]\njobs: {}\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"name": "demo", "version": "1.0.0"}', encoding="utf-8")

    report = scan_paths([tmp_path])
    assert report.telemetry.files_scanned == 0
    assert report.telemetry.resources_evaluated == 0
    assert report.findings == []
    assert report.parse_errors == []


def test_tf_json_and_terraform_plan_json_parsing(tmp_path: Path) -> None:
    tf_json = {
        "resource": {
            "aws_security_group": {
                "json_sg": {
                    "name": "json-sg",
                    "ingress": [
                        {
                            "from_port": 22,
                            "to_port": 22,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ],
                }
            }
        }
    }
    (tmp_path / "sg.tf.json").write_text(json.dumps(tf_json), encoding="utf-8")

    plan_json = {
        "format_version": "1.2",
        "terraform_version": "1.8.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.plan_bucket",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "plan_bucket",
                        "values": {"bucket": "plan-bucket-demo"},
                    }
                ]
            }
        },
    }
    (tmp_path / "plan.json").write_text(json.dumps(plan_json), encoding="utf-8")

    report = scan_paths([tmp_path])
    assert report.telemetry.files_scanned == 2
    assert report.telemetry.resources_evaluated == 2
    assert ("TF-AWS-003", "aws_security_group.json_sg") in {
        (f.rule_id, f.resource_id) for f in report.findings
    }
    assert ("TF-AWS-001", "aws_s3_bucket.plan_bucket") in {
        (f.rule_id, f.resource_id) for f in report.findings
    }


# ---------------------------------------------------------------------------
# AWS Terraform Rules (TF-AWS-001 through TF-AWS-009)
# ---------------------------------------------------------------------------


def test_tf_aws_001_and_005_s3_and_kms(tmp_path: Path) -> None:
    (tmp_path / "s3.tf").write_text(
        """
resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "insecure-bucket"
  acl    = "public-read"
}

resource "aws_s3_bucket" "partial_pab_bucket" {
  bucket = "partial-pab-bucket"
}

resource "aws_s3_bucket_public_access_block" "partial_pab" {
  bucket                  = aws_s3_bucket.partial_pab_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "secure_bucket" {
  bucket = "secure-bucket"
}

resource "aws_s3_bucket_public_access_block" "secure_pab" {
  bucket                  = aws_s3_bucket.secure_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_sse" {
  bucket = aws_s3_bucket.secure_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_kms_key" "no_rotation" {
  description         = "unrotated key"
  enable_key_rotation = false
}

resource "aws_kms_key" "rotated" {
  description         = "rotated key"
  enable_key_rotation = true
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf001 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-001"}
    tf005 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-005"}
    assert tf001 == {"aws_s3_bucket.insecure_bucket", "aws_s3_bucket.partial_pab_bucket"}
    assert tf005 == {
        "aws_s3_bucket.insecure_bucket",
        "aws_s3_bucket.partial_pab_bucket",
        "aws_kms_key.no_rotation",
    }


def test_tf_aws_002_iam_wildcards_and_least_privilege(tmp_path: Path) -> None:
    (tmp_path / "iam.tf").write_text(
        """
resource "aws_iam_policy" "wildcard_jsonencode" {
  name = "wildcard-jsonencode"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:s3:::example/*"
    }]
  })
}

resource "aws_iam_policy" "wildcard_heredoc" {
  name = "wildcard-heredoc"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:GetObject"],
    "Resource": "*"
  }]
}
EOF
}

data "aws_iam_policy_document" "wildcard_doc" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "deny_guardrail" {
  name = "deny-guardrail"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "scoped_role" {
  name = "scoped-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "scoped_policy" {
  name = "scoped-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "arn:aws:s3:::my-bucket/prefix/*"
    }]
  })
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf002 = [f for f in report.findings if f.rule_id == "TF-AWS-002"]
    assert {f.resource_id for f in tf002} == {
        "aws_iam_policy.wildcard_jsonencode",
        "aws_iam_policy.wildcard_heredoc",
        "data.aws_iam_policy_document.wildcard_doc",
    }


def test_tf_aws_003_security_group_sensitive_ports(tmp_path: Path) -> None:
    (tmp_path / "sg.tf").write_text(
        """
resource "aws_security_group" "open_ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "open_ipv6_range" {
  name = "open-ipv6-range"
  ingress {
    from_port        = 3300
    to_port          = 3400
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_security_group_rule" "open_postgres" {
  type              = "ingress"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.safe_web.id
}

resource "aws_security_group" "safe_web" {
  name = "safe-web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf003 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-003"}
    assert tf003 == {
        "aws_security_group.open_ssh",
        "aws_security_group.open_ipv6_range",
        "aws_security_group_rule.open_postgres",
    }


def test_tf_aws_004_006_007_008_009(tmp_path: Path) -> None:
    (tmp_path / "infra.tf").write_text(
        """
resource "aws_ebs_volume" "unencrypted_ebs" {
  availability_zone = "us-west-2a"
  size              = 20
  encrypted         = false
}

resource "aws_ebs_volume" "encrypted_ebs" {
  availability_zone = "us-west-2a"
  size              = 20
  encrypted         = true
}

resource "aws_db_instance" "exposed_db" {
  identifier          = "exposed-db"
  engine              = "postgres"
  storage_encrypted   = false
  publicly_accessible = true
  password            = "HardcodedPass123!"
}

resource "aws_db_instance" "secure_db" {
  identifier          = "secure-db"
  engine              = "postgres"
  storage_encrypted   = true
  publicly_accessible = false
  kms_key_id          = "arn:aws:kms:us-west-2:123456789012:key/demo"
}

resource "aws_rds_cluster" "unencrypted_cluster" {
  cluster_identifier = "aurora-bad"
}

resource "aws_redshift_cluster" "public_redshift" {
  cluster_identifier  = "rs-public"
  publicly_accessible = true
}

resource "aws_cloudtrail" "weak_trail" {
  name                       = "weak"
  s3_bucket_name             = "audit-logs"
  is_multi_region_trail      = false
  enable_log_file_validation = true
}

resource "aws_cloudtrail" "strong_trail" {
  name                       = "strong"
  s3_bucket_name             = "audit-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_instance" "no_imdsv2" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_instance" "with_imdsv2" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_launch_template" "missing_imdsv2_lt" {
  name_prefix = "lt-"
  image_id    = "ami-12345678"
}
""",
        encoding="utf-8",
    )
    (tmp_path / "secrets.tfvars").write_text(
        'aws_access_key = "AKIAIOSFODNN7EXAMPLE"\napi_token = "tok_live_987654321"\n',
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-004"] == {
        "aws_ebs_volume.unencrypted_ebs",
        "aws_db_instance.exposed_db",
        "aws_rds_cluster.unencrypted_cluster",
        "aws_redshift_cluster.public_redshift",
    }
    assert by_rule["TF-AWS-006"] == {"aws_cloudtrail.weak_trail"}
    assert by_rule["TF-AWS-007"] == {
        "aws_db_instance.exposed_db",
        "aws_redshift_cluster.public_redshift",
    }
    assert by_rule["TF-AWS-008"] == {
        "aws_instance.no_imdsv2",
        "aws_launch_template.missing_imdsv2_lt",
    }
    assert by_rule["TF-AWS-009"] == {
        "aws_db_instance.exposed_db",
        "tfvars.secrets.tfvars",
    }


# ---------------------------------------------------------------------------
# Cross-File Terraform Variable, Locals & .tfvars Resolution
# ---------------------------------------------------------------------------


def test_cross_file_terraform_vars_locals_and_tfvars_resolution(tmp_path: Path) -> None:
    (tmp_path / "variables.tf").write_text(
        """
variable "enable_encryption" {
  type    = bool
  default = false
}

variable "ssh_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

locals {
  imds_mode = "required"
}
""",
        encoding="utf-8",
    )
    # .tfvars overrides defaults to secure values
    (tmp_path / "terraform.tfvars").write_text(
        'enable_encryption = true\nssh_cidrs = ["10.0.0.0/8"]\n',
        encoding="utf-8",
    )
    (tmp_path / "main.tf").write_text(
        """
resource "aws_ebs_volume" "vol" {
  availability_zone = "us-west-2a"
  size              = 20
  encrypted         = var.enable_encryption
}

resource "aws_security_group" "sg" {
  name = "resolved-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.ssh_cidrs
  }
}

resource "aws_instance" "ec2" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = local.imds_mode
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    # All three resources are hardened via .tfvars + locals -> zero findings!
    assert report.findings == []


# ---------------------------------------------------------------------------
# Kubernetes Rules (K8S-001 through K8S-011)
# ---------------------------------------------------------------------------


def test_all_k8s_rules_vulnerable_vs_hardened(tmp_path: Path) -> None:
    (tmp_path / "vulnerable.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-web
  namespace: exposed-ns
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: host-etc
          hostPath:
            path: /etc/kubernetes
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overprivileged-role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
""",
        encoding="utf-8",
    )

    (tmp_path / "hardened.yaml").write_text(
        """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: secure-ns
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-api
  namespace: secure-ns
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: api
          image: ghcr.io/acme/api:1.4.2
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: scoped-secret-reader
  namespace: secure-ns
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["app-db-creds"]
    verbs: ["get"]
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    triggered_rules = {f.rule_id for f in report.findings}
    expected_k8s = {f"K8S-{i:03d}" for i in range(1, 12)}
    assert triggered_rules == expected_k8s

    # Zero findings should come from hardened.yaml!
    assert all(f.file_path == "vulnerable.yaml" for f in report.findings)


# ---------------------------------------------------------------------------
# Piped Stdin Mode (`cloudguard scan -` for Helm / Kustomize)
# ---------------------------------------------------------------------------


def test_stdin_piped_k8s_manifest_scanning() -> None:
    rendered_helm = """apiVersion: v1
kind: Pod
metadata:
  name: piped-pod
  namespace: helm-ns
spec:
  containers:
    - name: web
      image: nginx
      securityContext:
        privileged: true
"""
    report = scan_paths(["-"], stdin_content=rendered_helm)
    assert report.telemetry.files_scanned == 1
    assert report.telemetry.resources_evaluated == 1
    rule_ids = {f.rule_id for f in report.findings}
    assert {"K8S-001", "K8S-002", "K8S-010", "K8S-011"}.issubset(rule_ids)
    assert all(f.file_path == "<stdin>" for f in report.findings)


# ---------------------------------------------------------------------------
# Inline Suppression Tracking (# guard:ignore=<RULE_ID> reason="...")
# ---------------------------------------------------------------------------


def test_inline_guard_ignore_suppressions(tmp_path: Path) -> None:
    (tmp_path / "suppressed.tf").write_text(
        """
# guard:ignore=TF-AWS-001,TF-AWS-005,TF-AWS-017 reason="Public static assets CDN bucket"
resource "aws_s3_bucket" "public_assets" {
  bucket = "public-assets"
  acl    = "public-read"
}

resource "aws_ebs_volume" "active_unencrypted" {
  availability_zone = "us-west-2a"
  size              = 10
  encrypted         = false
}
""",
        encoding="utf-8",
    )

    (tmp_path / "suppressed.yaml").write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: debug-agent
  namespace: ops
spec:
  containers:
    # guard:ignore=K8S-001 reason="Kernel probe requires privileged mode"
    - name: agent
      image: ghcr.io/acme/agent:1.0.0
      securityContext:
        privileged: true
        runAsNonRoot: true
        runAsUser: 1000
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests: {cpu: "50m", memory: "64Mi"}
        limits: {cpu: "100m", memory: "128Mi"}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ops-deny
  namespace: ops
spec:
  podSelector: {}
  policyTypes: ["Ingress"]
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    assert [f.rule_id for f in report.findings] == ["TF-AWS-004"]
    assert report.telemetry.active_findings["total"] == 1
    assert report.telemetry.suppressed_findings == 4
    assert {f.rule_id for f in report.suppressed_findings} == {
        "TF-AWS-001",
        "TF-AWS-005",
        "TF-AWS-017",
        "K8S-001",
    }
    reasons = {f.rule_id: f.suppression_reason for f in report.suppressed_findings}
    assert reasons["TF-AWS-001"] == "Public static assets CDN bucket"
    assert reasons["K8S-001"] == "Kernel probe requires privileged mode"

    # cloudguard scan always exits 0 on completed scans
    assert cli_main(["scan", str(tmp_path), "--format", "json", "--no-save"]) == 0


# ---------------------------------------------------------------------------
# Report Formats (Table, JSON, Markdown, SARIF 2.1.0), Extra Rules & Diffs
# ---------------------------------------------------------------------------


def test_markdown_sarif_extra_rules_diff_and_cli(tmp_path: Path, capsys) -> None:
    target = tmp_path / "infra.tf"
    target.write_text(
        """
# guard:ignore=TF-AWS-005 reason="Demo waiver"
resource "aws_s3_bucket" "b1" {
  bucket = "b1"
  acl    = "public-read"
}

resource "aws_security_group" "sg1" {
  name = "sg1"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    assert report.telemetry.rules_executed == 37
    assert report.telemetry.active_findings["total"] == 3
    assert report.telemetry.suppressed_findings == 1

    # Table & JSON
    assert "TF-AWS-001" in render_table(report)
    baseline_json = json.loads(render_json(report))
    assert len(baseline_json["suppressed_findings"]) == 1

    # Markdown
    md = render_markdown(report)
    assert "# CloudGuard Security Scan Report" in md
    assert "`TF-AWS-001`" in md
    assert "## Suppressed Findings" in md
    assert "Demo waiver" in md

    # SARIF 2.1.0
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CloudGuard"
    assert len(run["results"]) == 4  # 3 active + 1 suppressed
    sup_results = [r for r in run["results"] if "suppressions" in r]
    assert len(sup_results) == 1
    assert sup_results[0]["ruleId"] == "TF-AWS-005"
    assert sup_results[0]["suppressions"][0]["justification"] == "Demo waiver"

    # Baseline diff after fixing SG
    target.write_text(
        """
# guard:ignore=TF-AWS-005 reason="Demo waiver"
resource "aws_s3_bucket" "b1" {
  bucket = "b1"
  acl    = "public-read"
}

resource "aws_security_group" "sg1" {
  name = "sg1"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        encoding="utf-8",
    )
    after = scan_paths([tmp_path])
    diff = compute_baseline_diff(after, baseline_json, "baseline.json")
    assert diff.resolved_count == 1
    assert diff.remaining_count == 2
    assert diff.new_count == 0

    # Extra custom organization rule layering
    org_rules = tmp_path / "org_rules"
    org_rules.mkdir()
    (org_rules / "corp.yml").write_text(
        """rules:
  - id: CORP-001
    title: Require CostCenter Tag on S3
    description: S3 bucket must define tags.CostCenter
    severity: LOW
    baseline: Corp Policy
    provider: aws
    target: resource
    resource_types:
      - aws_s3_bucket
    when:
      path: tags.CostCenter
      exists: false
""",
        encoding="utf-8",
    )
    org_report = scan_paths([target], extra_rules_dirs=[org_rules])
    assert org_report.telemetry.rules_executed == 38
    assert "CORP-001" in {f.rule_id for f in org_report.findings}

    # CLI output checks (--no-save prints directly to terminal)
    assert cli_main(["rules", "--format", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 37

    assert cli_main(["scan", str(target), "--format", "markdown", "--no-save"]) == 0
    assert "# CloudGuard Security Scan Report" in capsys.readouterr().out

    assert cli_main(["scan", str(target), "--format", "sarif", "--no-save"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"

    # End-to-end CLI --diff-from check
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(baseline_json), encoding="utf-8")
    assert (
        cli_main(
            [
                "scan",
                str(tmp_path),
                "--diff-from",
                str(baseline_file),
                "--format",
                "json",
                "--no-save",
            ]
        )
        == 0
    )
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["diff"]["resolved_count"] == 1
    assert diff_out["diff"]["remaining_count"] == 2
    assert diff_out["diff"]["new_count"] == 0


def test_scan_format_auto_saves_to_reports_and_no_save_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    infra_dir = tmp_path / "my_infra"
    infra_dir.mkdir()
    sample_file = infra_dir / "main.tf"
    sample_file.write_text(
        'resource "aws_s3_bucket" "demo" {\n  bucket = "demo"\n}\n',
        encoding="utf-8",
    )

    # 1. Plain `cloudguard scan` (no --format) prints to terminal and does NOT create reports/
    assert cli_main(["scan", str(sample_file)]) == 0
    out_plain = capsys.readouterr().out
    assert "TF-AWS-001" in out_plain
    assert not (tmp_path / "reports").exists()

    # 2. Specifying --format auto-saves to reports/<target>_report.<ext>
    assert cli_main(["scan", str(infra_dir), "--format", "json"]) == 0
    assert "Report saved to reports/my_infra_report.json" in capsys.readouterr().out
    saved_json = json.loads((tmp_path / "reports" / "my_infra_report.json").read_text(encoding="utf-8"))
    assert saved_json["telemetry"]["active_findings"]["total"] >= 1

    assert cli_main(["scan", str(sample_file), "--format", "markdown"]) == 0
    assert "Report saved to reports/main_report.md" in capsys.readouterr().out
    assert "# CloudGuard Security Scan Report" in (
        tmp_path / "reports" / "main_report.md"
    ).read_text(encoding="utf-8")

    assert cli_main(["scan", str(sample_file), "--format", "sarif"]) == 0
    assert "Report saved to reports/main_report.sarif" in capsys.readouterr().out
    assert (
        json.loads((tmp_path / "reports" / "main_report.sarif").read_text(encoding="utf-8"))["version"]
        == "2.1.0"
    )

    assert cli_main(["scan", str(sample_file), "--format", "table"]) == 0
    assert "Report saved to reports/main_report.txt" in capsys.readouterr().out
    assert "TF-AWS-001" in (tmp_path / "reports" / "main_report.txt").read_text(encoding="utf-8")

    # 3. --no-save prints to stdout without creating a new report file
    (tmp_path / "reports" / "main_report.json").unlink(missing_ok=True)
    assert cli_main(["scan", str(sample_file), "--format", "json", "--no-save"]) == 0
    stdout_json = json.loads(capsys.readouterr().out)
    assert stdout_json["telemetry"]["files_scanned"] == 1
    assert not (tmp_path / "reports" / "main_report.json").exists()

    # 4. Removed -o / --output flags are rejected
    for removed in ("-o", "--output"):
        with pytest.raises(SystemExit) as exc_info:
            cli_main(["scan", str(sample_file), "--format", "json", removed, "out.json"])
        assert exc_info.value.code == 2


def test_ground_truth_benchmark_suite_passes(capsys) -> None:
    assert cli_main(["benchmark", "--format", "json"]) == 0
    bench = json.loads(capsys.readouterr().out)
    assert bench["rule_set"] == "built-in-default-37"
    assert bench["files_scanned"] == 93
    assert bench["resources_evaluated"] == 351
    assert bench["rules_executed"] == 37
    assert bench["rules_covered"] == 37
    assert bench["parse_errors"] == 0
    assert bench["expected_count"] == 332
    assert bench["observed_count"] == 333
    assert bench["tp"] == 331
    assert bench["fp"] == 2
    assert bench["fn"] == 1
    assert bench["precision"] == 0.994
    assert bench["recall"] == 0.997
    assert bench["f1"] == 0.9955


def test_rules_config_persists_to_scan_isolated_from_benchmark_and_resets(
    tmp_path: Path, capsys
) -> None:
    sample_tf = tmp_path / "bucket.tf"
    sample_tf.write_text(
        'resource "aws_s3_bucket" "demo" {\n  bucket = "demo"\n}\n',
        encoding="utf-8",
    )
    org_rules = tmp_path / "org_rules"
    org_rules.mkdir()
    (org_rules / "corp.yml").write_text(
        """rules:
  - id: CORP-001
    title: Require CostCenter Tag on S3
    description: S3 bucket must define tags.CostCenter
    severity: LOW
    baseline: Corp Policy
    provider: aws
    target: resource
    resource_types:
      - aws_s3_bucket
    when:
      path: tags.CostCenter
      exists: false
""",
        encoding="utf-8",
    )

    # 1. Configure extra rules via `cloudguard rules`
    assert cli_main(["rules", "--extra-rules-dir", str(org_rules), "--format", "json"]) == 0
    rules_after_add = json.loads(capsys.readouterr().out)
    assert len(rules_after_add) == 38
    assert any(r["id"] == "CORP-001" for r in rules_after_add)

    # 2. `cloudguard scan` automatically uses the configured 38 rules
    assert cli_main(["scan", str(sample_tf), "--format", "json", "--no-save"]) == 0
    scan_custom = json.loads(capsys.readouterr().out)
    assert scan_custom["telemetry"]["rules_executed"] == 38
    assert "CORP-001" in {f["rule_id"] for f in scan_custom["findings"]}

    # 3. Restrict active severity to CRITICAL via `cloudguard rules --severity`
    assert cli_main(["rules", "--severity", "CRITICAL", "--format", "json"]) == 0
    crit_rules = json.loads(capsys.readouterr().out)
    assert all(r["severity"] == "CRITICAL" for r in crit_rules)

    assert cli_main(["scan", str(sample_tf), "--format", "json", "--no-save"]) == 0
    scan_crit = json.loads(capsys.readouterr().out)
    assert scan_crit["telemetry"]["rules_executed"] == len(crit_rules)
    assert {f["rule_id"] for f in scan_crit["findings"]} == {"TF-AWS-001"}

    # Benchmark stays pinned to all 37 built-in default rules regardless of `cloudguard rules`
    assert cli_main(["benchmark", "--format", "json"]) == 0
    bench_pinned = json.loads(capsys.readouterr().out)
    assert bench_pinned["rules_executed"] == 37
    assert bench_pinned["tp"] == 331

    # 4. Reset rules back to built-in 37 defaults
    assert cli_main(["rules", "--reset", "--format", "json"]) == 0
    reset_rules = json.loads(capsys.readouterr().out)
    assert len(reset_rules) == 37

    assert cli_main(["scan", str(sample_tf), "--format", "json", "--no-save"]) == 0
    scan_default = json.loads(capsys.readouterr().out)
    assert scan_default["telemetry"]["rules_executed"] == 37
    assert "CORP-001" not in {f["rule_id"] for f in scan_default["findings"]}

    # 5. Removed scan flags must be rejected by argparse (SystemExit 2)
    for forbidden in ("--fail-on", "--rules-dir", "--extra-rules-dir", "--severity"):
        with pytest.raises(SystemExit) as exc_info:
            cli_main(["scan", str(sample_tf), forbidden, "HIGH"])
        assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# Deeper Analysis: Label-Aware NetworkPolicy, Modules, Dynamic Blocks, IAM Docs, Exact Secret Lines
# ---------------------------------------------------------------------------


def test_label_aware_network_policy_matching(tmp_path: Path) -> None:
    (tmp_path / "netpol.yaml").write_text(
        """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-only-policy
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: tier-backend-policy
  namespace: shop
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values: ["backend", "db"]
  policyTypes:
    - Ingress
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop-api
  namespace: shop
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: api
          image: ghcr.io/acme/api:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests: {cpu: "50m", memory: "64Mi"}
            limits: {cpu: "100m", memory: "128Mi"}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop-db
  namespace: shop
spec:
  template:
    metadata:
      labels:
        tier: db
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: db
          image: postgres:16.2
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests: {cpu: "50m", memory: "64Mi"}
            limits: {cpu: "100m", memory: "128Mi"}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: uncovered-worker
  namespace: shop
spec:
  template:
    metadata:
      labels:
        app: worker
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: worker
          image: ghcr.io/acme/worker:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests: {cpu: "50m", memory: "64Mi"}
            limits: {cpu: "100m", memory: "128Mi"}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    k8s010 = [f for f in report.findings if f.rule_id == "K8S-010"]
    assert [f.resource_id for f in k8s010] == ["Deployment/shop/uncovered-worker"]


def test_terraform_dynamic_blocks_local_modules_and_iam_doc_references(
    tmp_path: Path,
) -> None:
    mod_dir = tmp_path / "modules" / "db_sg"
    mod_dir.mkdir(parents=True)
    (mod_dir / "main.tf").write_text(
        """
variable "cidrs" {
  default = ["10.0.0.0/8"]
}

variable "ports" {
  default = [443]
}

resource "aws_security_group" "mod_sg" {
  name = "mod-sg"
  dynamic "ingress" {
    for_each = var.ports
    iterator = p
    content {
      from_port   = p.value
      to_port     = p.value
      protocol    = "tcp"
      cidr_blocks = var.cidrs
    }
  }
}
""",
        encoding="utf-8",
    )

    (tmp_path / "root.tf").write_text(
        """
module "open_db" {
  source = "./modules/db_sg"
  cidrs  = ["0.0.0.0/0"]
  ports  = [5432]
}

data "aws_iam_policy_document" "wild_doc" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["arn:aws:s3:::demo/*"]
  }
}

resource "aws_iam_policy" "linked_wild" {
  name   = "linked-wild"
  policy = data.aws_iam_policy_document.wild_doc.json
}

data "aws_iam_policy_document" "scoped_doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::demo/file.txt"]
  }
}

resource "aws_iam_policy" "linked_scoped" {
  name   = "linked-scoped"
  policy = data.aws_iam_policy_document.scoped_doc.json
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf003 = [f for f in report.findings if f.rule_id == "TF-AWS-003"]
    assert [f.resource_id for f in tf003] == ["aws_security_group.mod_sg"]
    assert "5432" in tf003[0].details

    tf002 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-002"}
    assert tf002 == {
        "data.aws_iam_policy_document.wild_doc",
        "aws_iam_policy.linked_wild",
    }


def test_exact_line_numbers_for_hardcoded_secrets(tmp_path: Path) -> None:
    (tmp_path / "secrets.tf").write_text(
        'resource "aws_db_instance" "db" {\n'
        '  identifier          = "db"\n'
        '  storage_encrypted   = true\n'
        '  publicly_accessible = false\n'
        '  password            = "PlaintextDbPass99!"\n'
        '}\n'
        '\n'
        'resource "aws_instance" "web" {\n'
        '  ami           = "ami-12345678"\n'
        '  instance_type = "t3.micro"\n'
        '  metadata_options {\n'
        '    http_tokens = "required"\n'
        '  }\n'
        '  user_data = <<EOF\n'
        '#!/bin/bash\n'
        'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n'
        'EOF\n'
        '}\n',
        encoding="utf-8",
    )
    (tmp_path / "prod.tfvars").write_text(
        'region      = "us-west-2"\n'
        'db_password = "TfvarsSecretValue!"\n',
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf009 = {f.resource_id: f.line for f in report.findings if f.rule_id == "TF-AWS-009"}
    assert tf009 == {
        "aws_db_instance.db": 5,
        "aws_instance.web": 16,
        "tfvars.prod.tfvars": 2,
    }


# ---------------------------------------------------------------------------
# AWS Detection Gap Rules (TF-AWS-004 EC2, TF-AWS-010 through TF-AWS-017)
# ---------------------------------------------------------------------------


def test_tf_aws_004_ec2_block_device_encryption(tmp_path: Path) -> None:
    (tmp_path / "ec2_vol.tf").write_text(
        """
resource "aws_instance" "unencrypted_root" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options { http_tokens = "required" }
  root_block_device {
    encrypted = false
  }
}

resource "aws_instance" "unencrypted_second_ebs" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options { http_tokens = "required" }
  ebs_block_device {
    device_name = "/dev/sdf"
    encrypted   = true
  }
  ebs_block_device {
    device_name = "/dev/sdg"
    encrypted   = false
  }
}

resource "aws_instance" "encrypted_all" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options { http_tokens = "required" }
  root_block_device {
    encrypted = true
  }
  ebs_block_device {
    device_name = "/dev/sdf"
    encrypted   = true
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf004 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-004"}
    assert tf004 == {
        "aws_instance.unencrypted_root",
        "aws_instance.unencrypted_second_ebs",
    }


def test_tf_aws_010_api_gateway_method_auth(tmp_path: Path) -> None:
    (tmp_path / "apigw.tf").write_text(
        """
resource "aws_api_gateway_method" "open_any" {
  rest_api_id   = "api-1"
  resource_id   = "res-1"
  http_method   = "ANY"
  authorization = "NONE"
}

resource "aws_api_gateway_method" "iam_get" {
  rest_api_id   = "api-1"
  resource_id   = "res-1"
  http_method   = "GET"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_method" "cors_options" {
  rest_api_id   = "api-1"
  resource_id   = "res-1"
  http_method   = "OPTIONS"
  authorization = "NONE"
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf010 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-010"}
    assert tf010 == {"aws_api_gateway_method.open_any"}


def test_tf_aws_011_eks_public_endpoint(tmp_path: Path) -> None:
    (tmp_path / "eks.tf").write_text(
        """
resource "aws_eks_cluster" "open_explicit" {
  name     = "open-explicit"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-1"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "open_default" {
  name     = "open-default"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids = ["subnet-1"]
  }
}

resource "aws_eks_cluster" "private_only" {
  name     = "private-only"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids              = ["subnet-1"]
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_eks_cluster" "restricted_cidrs" {
  name     = "restricted-cidrs"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-1"]
    endpoint_public_access = true
    public_access_cidrs    = ["203.0.113.0/24"]
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf011 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-011"}
    assert tf011 == {
        "aws_eks_cluster.open_explicit",
        "aws_eks_cluster.open_default",
    }


def test_tf_aws_012_ecs_privileged_container(tmp_path: Path) -> None:
    (tmp_path / "ecs.tf").write_text(
        """
resource "aws_ecs_task_definition" "priv_jsonencode" {
  family = "priv-jsonencode"
  container_definitions = jsonencode([{
    name       = "web"
    image      = "nginx:1.27"
    privileged = true
  }])
}

resource "aws_ecs_task_definition" "priv_heredoc" {
  family = "priv-heredoc"
  container_definitions = <<EOF
[{"name": "worker", "image": "alpine:3.20", "privileged": true}]
EOF
}

resource "aws_ecs_task_definition" "safe_false" {
  family = "safe-false"
  container_definitions = jsonencode([{
    name       = "app"
    image      = "nginx:1.27"
    privileged = false
  }])
}

resource "aws_ecs_task_definition" "safe_omitted" {
  family = "safe-omitted"
  container_definitions = jsonencode([{
    name  = "app"
    image = "nginx:1.27"
  }])
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf012 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-012"}
    assert tf012 == {
        "aws_ecs_task_definition.priv_jsonencode",
        "aws_ecs_task_definition.priv_heredoc",
    }


def test_tf_aws_013_alb_http_listener(tmp_path: Path) -> None:
    (tmp_path / "alb.tf").write_text(
        """
resource "aws_lb_listener" "plain_http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/a/1"
  }
}

resource "aws_lb_listener" "https_ok" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/a/1"
  }
}

resource "aws_lb_listener" "http_redirect_https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf013 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-013"}
    assert tf013 == {"aws_lb_listener.plain_http"}


def test_tf_aws_014_rds_automated_backups(tmp_path: Path) -> None:
    (tmp_path / "rds_backups.tf").write_text(
        """
resource "aws_db_instance" "zero_retention" {
  identifier              = "zero-ret"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 0
}

resource "aws_db_instance" "omitted_retention" {
  identifier        = "omitted-ret"
  engine            = "postgres"
  storage_encrypted = true
}

resource "aws_db_instance" "seven_day_retention" {
  identifier              = "good-ret"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 7
}

resource "aws_db_instance" "read_replica" {
  identifier          = "replica-db"
  replicate_source_db = aws_db_instance.seven_day_retention.identifier
  storage_encrypted   = true
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf014 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-014"}
    assert tf014 == {
        "aws_db_instance.zero_retention",
        "aws_db_instance.omitted_retention",
    }


def test_tf_aws_015_dynamodb_point_in_time_recovery(tmp_path: Path) -> None:
    (tmp_path / "dynamodb.tf").write_text(
        """
resource "aws_dynamodb_table" "pitr_false" {
  name     = "pitr-false"
  hash_key = "id"
  point_in_time_recovery {
    enabled = false
  }
}

resource "aws_dynamodb_table" "pitr_omitted" {
  name     = "pitr-omitted"
  hash_key = "id"
}

resource "aws_dynamodb_table" "pitr_enabled" {
  name     = "pitr-enabled"
  hash_key = "id"
  point_in_time_recovery {
    enabled = true
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf015 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-015"}
    assert tf015 == {
        "aws_dynamodb_table.pitr_false",
        "aws_dynamodb_table.pitr_omitted",
    }


def test_tf_aws_016_vpc_flow_logs(tmp_path: Path) -> None:
    (tmp_path / "vpc.tf").write_text(
        """
resource "aws_vpc" "no_logs" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_vpc" "with_logs" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_flow_log" "main" {
  vpc_id               = aws_vpc.with_logs.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::audit-flow-logs"
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf016 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-016"}
    assert tf016 == {"aws_vpc.no_logs"}


def test_tf_aws_017_s3_versioning_and_logging(tmp_path: Path) -> None:
    (tmp_path / "s3_ver_log.tf").write_text(
        """
resource "aws_s3_bucket" "missing_both" {
  bucket = "missing-both"
}

resource "aws_s3_bucket" "only_versioned" {
  bucket = "only-versioned"
}

resource "aws_s3_bucket_versioning" "only_ver" {
  bucket = aws_s3_bucket.only_versioned.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "modern_secure" {
  bucket = "modern-secure"
}

resource "aws_s3_bucket_versioning" "modern_ver" {
  bucket = aws_s3_bucket.modern_secure.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "modern_log" {
  bucket        = aws_s3_bucket.modern_secure.id
  target_bucket = "central-logs"
  target_prefix = "modern/"
}

resource "aws_s3_bucket" "legacy_secure" {
  bucket = "legacy-secure"
  versioning {
    enabled = true
  }
  logging {
    target_bucket = "central-logs"
    target_prefix = "legacy/"
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf017 = {f.resource_id for f in report.findings if f.rule_id == "TF-AWS-017"}
    assert tf017 == {
        "aws_s3_bucket.missing_both",
        "aws_s3_bucket.only_versioned",
    }


# ---------------------------------------------------------------------------
# Gap Report 2 Fixes, for_each Linking, Generalized Rules & TF-AWS-018..026
# ---------------------------------------------------------------------------


def test_foreach_s3_sse_pab_versioning_logging_and_vpc_flow_logs(tmp_path: Path) -> None:
    (tmp_path / "foreach.tf").write_text(
        """
resource "aws_s3_bucket" "logs" {
  bucket = "corp-logs"
}

resource "aws_s3_bucket" "reports" {
  bucket = "corp-reports"
}

resource "aws_s3_bucket" "left_out" {
  bucket = "corp-left-out"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "all" {
  for_each = {
    logs    = aws_s3_bucket.logs.id
    reports = aws_s3_bucket.reports.id
  }
  bucket = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "all" {
  for_each = toset([aws_s3_bucket.logs.id, aws_s3_bucket.reports.id])
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "all" {
  for_each = {
    logs    = aws_s3_bucket.logs.id
    reports = aws_s3_bucket.reports.id
  }
  bucket = each.value
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "all" {
  for_each = {
    logs    = aws_s3_bucket.logs.id
    reports = aws_s3_bucket.reports.id
  }
  bucket        = each.value
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "${each.key}/"
}

resource "aws_vpc" "vpc_a" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_vpc" "vpc_b" {
  cidr_block = "10.2.0.0/16"
}

resource "aws_vpc" "vpc_unlogged" {
  cidr_block = "10.3.0.0/16"
}

resource "aws_flow_log" "all" {
  for_each = {
    a = aws_vpc.vpc_a.id
    b = aws_vpc.vpc_b.id
  }
  vpc_id               = each.value
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.logs.arn
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule.get("TF-AWS-005") == {"aws_s3_bucket.left_out"}
    assert by_rule.get("TF-AWS-001") == {"aws_s3_bucket.left_out"}
    assert by_rule.get("TF-AWS-017") == {"aws_s3_bucket.left_out"}
    assert by_rule.get("TF-AWS-016") == {"aws_vpc.vpc_unlogged"}


def test_generalized_aurora_apigwv2_iam_trust_and_encryption(tmp_path: Path) -> None:
    (tmp_path / "generalized.tf").write_text(
        """
# Aurora cluster instances (TF-AWS-007)
resource "aws_rds_cluster_instance" "public_aurora" {
  identifier          = "aurora-pub"
  cluster_identifier  = "app"
  engine              = "aurora-postgresql"
  instance_class      = "db.t3.medium"
  publicly_accessible = true
}

resource "aws_rds_cluster_instance" "private_aurora" {
  identifier          = "aurora-priv"
  cluster_identifier  = "app"
  engine              = "aurora-postgresql"
  instance_class      = "db.t3.medium"
  publicly_accessible = false
}

# HTTP API v2 routes (TF-AWS-010)
resource "aws_apigatewayv2_route" "omitted_auth" {
  api_id    = "api-1"
  route_key = "POST /items"
}

resource "aws_apigatewayv2_route" "none_auth" {
  api_id             = "api-1"
  route_key          = "GET /items"
  authorization_type = "NONE"
}

resource "aws_apigatewayv2_route" "jwt_auth" {
  api_id             = "api-1"
  route_key          = "GET /secure"
  authorization_type = "JWT"
}

resource "aws_apigatewayv2_route" "options_preflight" {
  api_id    = "api-1"
  route_key = "OPTIONS /items"
}

# IAM trust wildcard Principal (TF-AWS-002)
resource "aws_iam_role" "open_star" {
  name = "open-star"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role" "open_aws_star" {
  name = "open-aws-star"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role" "conditioned_star" {
  name = "conditioned-star"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:PrincipalOrgID" = "o-1234567890" }
      }
    }]
  })
}

resource "aws_iam_role" "named_principal" {
  name = "named-principal"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# EFS & ElastiCache encryption at rest (TF-AWS-004)
resource "aws_efs_file_system" "efs_false" {
  encrypted = false
}

resource "aws_efs_file_system" "efs_omitted" {}

resource "aws_efs_file_system" "efs_true" {
  creation_token = "corp-shared-efs-token"
  encrypted      = true
}

resource "aws_elasticache_replication_group" "cache_unencrypted" {
  replication_group_id       = "cache-bad"
  description                = "bad"
  node_type                  = "cache.t3.micro"
  at_rest_encryption_enabled = false
  transit_encryption_enabled = true
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-007"] == {"aws_rds_cluster_instance.public_aurora"}
    assert by_rule["TF-AWS-010"] == {
        "aws_apigatewayv2_route.omitted_auth",
        "aws_apigatewayv2_route.none_auth",
    }
    assert by_rule["TF-AWS-002"] == {
        "aws_iam_role.open_star",
        "aws_iam_role.open_aws_star",
    }
    assert by_rule["TF-AWS-004"] == {
        "aws_efs_file_system.efs_false",
        "aws_efs_file_system.efs_omitted",
        "aws_elasticache_replication_group.cache_unencrypted",
    }
    assert "TF-AWS-009" not in by_rule


def test_tf_aws_018_lambda_url_and_019_elasticache_transit(tmp_path: Path) -> None:
    (tmp_path / "lambda_cache.tf").write_text(
        """
resource "aws_lambda_function_url" "public_url" {
  function_name      = "hook"
  authorization_type = "NONE"
}

resource "aws_lambda_function_url" "iam_url" {
  function_name      = "secure-hook"
  authorization_type = "AWS_IAM"
}

resource "aws_elasticache_replication_group" "transit_false" {
  replication_group_id       = "c1"
  description                = "c1"
  node_type                  = "cache.t3.micro"
  at_rest_encryption_enabled = true
  transit_encryption_enabled = false
}

resource "aws_elasticache_replication_group" "transit_omitted" {
  replication_group_id       = "c2"
  description                = "c2"
  node_type                  = "cache.t3.micro"
  at_rest_encryption_enabled = true
}

resource "aws_elasticache_replication_group" "transit_true" {
  replication_group_id       = "c3"
  description                = "c3"
  node_type                  = "cache.t3.micro"
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-018"] == {"aws_lambda_function_url.public_url"}
    assert by_rule["TF-AWS-019"] == {
        "aws_elasticache_replication_group.transit_false",
        "aws_elasticache_replication_group.transit_omitted",
    }


def test_tf_aws_020_cloudfront_http_and_021_weak_tls(tmp_path: Path) -> None:
    (tmp_path / "tls_cdn.tf").write_text(
        """
resource "aws_cloudfront_distribution" "default_http" {
  enabled = true
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "ordered_http_and_weak_tls" {
  enabled = true
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/static/*"
    target_origin_id       = "s3"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/legacy/*"
    target_origin_id       = "s3"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/abc"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.1_2016"
  }
}

resource "aws_cloudfront_distribution" "secure_cdn" {
  enabled = true
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/abc"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_lb_listener" "tls_2016" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "tls13_min_10" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-0-2021-06"
}

resource "aws_lb_listener" "tls_omitted" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
}

resource "aws_lb_listener" "tls_strong" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_api_gateway_domain_name" "old_apigw" {
  domain_name     = "old.example.com"
  security_policy = "TLS_1_0"
}

resource "aws_api_gateway_domain_name" "modern_apigw" {
  domain_name     = "modern.example.com"
  security_policy = "TLS_1_2"
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-020"] == {
        "aws_cloudfront_distribution.default_http",
        "aws_cloudfront_distribution.ordered_http_and_weak_tls",
    }
    assert by_rule["TF-AWS-021"] == {
        "aws_cloudfront_distribution.ordered_http_and_weak_tls",
        "aws_lb_listener.tls_2016",
        "aws_lb_listener.tls13_min_10",
        "aws_lb_listener.tls_omitted",
        "aws_api_gateway_domain_name.old_apigw",
    }


def test_tf_aws_022_sqs_023_sns_025_rds_deletion_protection(tmp_path: Path) -> None:
    (tmp_path / "messaging_rds.tf").write_text(
        """
resource "aws_sqs_queue" "unencrypted" {
  name                    = "bad-q"
  sqs_managed_sse_enabled = false
}

resource "aws_sqs_queue" "sse_default" {
  name = "default-q"
}

resource "aws_sqs_queue" "kms_q" {
  name                    = "kms-q"
  sqs_managed_sse_enabled = false
  kms_master_key_id       = "alias/aws/sqs"
}

resource "aws_sns_topic" "unencrypted_topic" {
  name = "bad-topic"
}

resource "aws_sns_topic" "kms_topic" {
  name              = "good-topic"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_db_instance" "no_del_prot" {
  identifier              = "db1"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 7
  deletion_protection     = false
}

resource "aws_db_instance" "omitted_del_prot" {
  identifier              = "db2"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 7
}

resource "aws_db_instance" "protected_db" {
  identifier              = "db3"
  engine                  = "postgres"
  storage_encrypted       = true
  backup_retention_period = 7
  deletion_protection     = true
}

resource "aws_rds_cluster" "cluster_unprotected" {
  cluster_identifier  = "c1"
  storage_encrypted   = true
  deletion_protection = false
}

resource "aws_rds_cluster" "cluster_protected" {
  cluster_identifier  = "c2"
  storage_encrypted   = true
  deletion_protection = true
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-022"] == {"aws_sqs_queue.unencrypted"}
    assert by_rule["TF-AWS-023"] == {"aws_sns_topic.unencrypted_topic"}
    assert by_rule["TF-AWS-025"] == {
        "aws_db_instance.no_del_prot",
        "aws_db_instance.omitted_del_prot",
        "aws_rds_cluster.cluster_unprotected",
    }


def test_tf_aws_024_and_026_ecr_scanning_and_mutability(tmp_path: Path) -> None:
    (tmp_path / "ecr.tf").write_text(
        """
resource "aws_ecr_repository" "unscanned_immutable" {
  name                 = "legacy-app"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = false
  }
}

resource "aws_ecr_repository" "mutable_scanned" {
  name                 = "mutable-app"
  image_tag_mutability = "MUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository" "registry_covered" {
  name                 = "prod-service"
  image_tag_mutability = "IMMUTABLE"
}

resource "aws_ecr_registry_scanning_configuration" "prod_scan" {
  scan_type = "ENHANCED"
  rule {
    scan_frequency = "SCAN_ON_PUSH"
    repository_filter {
      filter      = "prod-*"
      filter_type = "WILDCARD"
    }
  }
}
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    by_rule: dict[str, set[str]] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, set()).add(f.resource_id)

    assert by_rule["TF-AWS-024"] == {"aws_ecr_repository.unscanned_immutable"}
    assert by_rule["TF-AWS-026"] == {"aws_ecr_repository.mutable_scanned"}


def test_insecure_sample_30_all_mistakes_caught_and_zero_s3_sse_fp() -> None:
    sample_path = (
        Path(__file__).resolve().parent.parent
        / "benchmarks"
        / "vulnerable"
        / "insecure_sample_30.tf"
    )
    report = scan_paths([sample_path], use_saved_config=False)
    assert report.parse_errors == []
    assert len(report.findings) == 32

    s3_sse_findings = [
        f
        for f in report.findings
        if f.rule_id == "TF-AWS-005" and f.resource_type == "aws_s3_bucket"
    ]
    assert s3_sse_findings == []

    rule_ids = {f.rule_id for f in report.findings}
    for expected_rule in (
        "TF-AWS-001",
        "TF-AWS-002",
        "TF-AWS-003",
        "TF-AWS-004",
        "TF-AWS-005",
        "TF-AWS-006",
        "TF-AWS-007",
        "TF-AWS-008",
        "TF-AWS-009",
        "TF-AWS-010",
        "TF-AWS-011",
        "TF-AWS-012",
        "TF-AWS-013",
        "TF-AWS-014",
        "TF-AWS-015",
        "TF-AWS-016",
        "TF-AWS-017",
        "TF-AWS-018",
        "TF-AWS-019",
        "TF-AWS-020",
        "TF-AWS-021",
        "TF-AWS-022",
        "TF-AWS-023",
        "TF-AWS-024",
        "TF-AWS-025",
        "TF-AWS-026",
    ):
        assert expected_rule in rule_ids




