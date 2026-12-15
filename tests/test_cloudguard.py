"""Unit tests for CloudGuard Phase 1 scaffold: parsing, normalization, starter rules, telemetry, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from cloudguard.cli import main as cli_main
from cloudguard.reporting import compute_baseline_diff, render_json, render_table
from cloudguard.scanner import list_all_rules, scan_paths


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
    assert [f.resource_id for f in report.findings] == ["aws_s3_bucket.active"]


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
    assert [f.rule_id for f in report.findings] == ["TF-AWS-001"]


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
    assert {(f.rule_id, f.resource_id) for f in report.findings} == {
        ("TF-AWS-003", "aws_security_group.json_sg"),
        ("TF-AWS-001", "aws_s3_bucket.plan_bucket"),
    }


# ---------------------------------------------------------------------------
# Starter Rule: TF-AWS-001 (S3 Public Access)
# ---------------------------------------------------------------------------


def test_tf_aws_001_vulnerable_and_secure_s3(tmp_path: Path) -> None:
    (tmp_path / "s3.tf").write_text(
        """
resource "aws_s3_bucket" "public_acl_bucket" {
  bucket = "public-acl-bucket"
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
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    tf001 = [f for f in report.findings if f.rule_id == "TF-AWS-001"]
    assert {f.resource_id for f in tf001} == {
        "aws_s3_bucket.public_acl_bucket",
        "aws_s3_bucket.partial_pab_bucket",
    }
    assert all(f.severity == "CRITICAL" for f in tf001)


# ---------------------------------------------------------------------------
# Starter Rule: TF-AWS-002 (IAM Wildcard)
# ---------------------------------------------------------------------------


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
    assert all(f.severity == "CRITICAL" for f in tf002)


# ---------------------------------------------------------------------------
# Starter Rule: TF-AWS-003 (Security Group Exposed Sensitive Ports)
# ---------------------------------------------------------------------------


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
    tf003 = [f for f in report.findings if f.rule_id == "TF-AWS-003"]
    assert {f.resource_id for f in tf003} == {
        "aws_security_group.open_ssh",
        "aws_security_group.open_ipv6_range",
        "aws_security_group_rule.open_postgres",
    }
    assert all(f.severity == "HIGH" for f in tf003)


# ---------------------------------------------------------------------------
# Starter Rules: K8S-001 (Privileged) & K8S-002 (Non-Root / UID 0)
# ---------------------------------------------------------------------------


def test_k8s_001_and_k8s_002_multi_doc_and_pod_inheritance(tmp_path: Path) -> None:
    (tmp_path / "workloads.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
          securityContext:
            privileged: true
            runAsNonRoot: true
            runAsUser: 0
---
apiVersion: v1
kind: Pod
metadata:
  name: inherited-secure
  namespace: prod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: worker
      image: busybox:1.36
---
apiVersion: v1
kind: Pod
metadata:
  name: missing-nonroot
spec:
  containers:
    - name: helper
      image: alpine:3.20
""",
        encoding="utf-8",
    )

    report = scan_paths([tmp_path])
    assert report.telemetry.files_scanned == 1
    assert report.telemetry.resources_evaluated == 3

    pairs = {(f.rule_id, f.resource_id) for f in report.findings}
    assert pairs == {
        ("K8S-001", "Deployment/prod/risky-web/container/app"),
        ("K8S-002", "Deployment/prod/risky-web/container/app"),
        ("K8S-002", "Pod/default/missing-nonroot/container/helper"),
    }

    # Verify container-level line tracking points past document start
    k8s001 = next(f for f in report.findings if f.rule_id == "K8S-001")
    assert k8s001.line > 1


# ---------------------------------------------------------------------------
# Telemetry, Baseline Diffing, and CLI
# ---------------------------------------------------------------------------


def test_telemetry_baseline_diff_and_cli(tmp_path: Path, capsys) -> None:
    target = tmp_path / "infra.tf"
    target.write_text(
        """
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

    rules = list_all_rules()
    assert len(rules) == 5
    assert {r["id"] for r in rules} == {
        "TF-AWS-001",
        "TF-AWS-002",
        "TF-AWS-003",
        "K8S-001",
        "K8S-002",
    }

    baseline_report = scan_paths([tmp_path])
    assert baseline_report.telemetry.files_scanned == 1
    assert baseline_report.telemetry.resources_evaluated == 2
    assert baseline_report.telemetry.rules_executed == 5
    assert baseline_report.telemetry.active_findings == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
        "total": 2,
    }
    assert baseline_report.telemetry.elapsed_ms >= 0.0

    # Render both JSON and table without errors
    baseline_json = json.loads(render_json(baseline_report))
    assert baseline_json["telemetry"]["active_findings"]["total"] == 2
    assert "TF-AWS-001" in render_table(baseline_report)

    # Fix SG and keep S3 broken -> 1 resolved, 1 remaining, 0 new
    target.write_text(
        """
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
    after_report = scan_paths([tmp_path])
    diff = compute_baseline_diff(after_report, baseline_json, "baseline.json")
    assert diff.resolved_count == 1
    assert diff.remaining_count == 1
    assert diff.new_count == 0

    # CLI checks
    assert cli_main(["rules", "--format", "json"]) == 0
    rules_out = json.loads(capsys.readouterr().out)
    assert len(rules_out) == 5

    assert cli_main(["scan", str(tmp_path), "--format", "json", "--fail-on", "CRITICAL"]) == 1
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["telemetry"]["active_findings"]["CRITICAL"] == 1

    assert cli_main(["benchmark", "--format", "json"]) == 0
    bench_out = json.loads(capsys.readouterr().out)
    assert "commit" in bench_out
    assert bench_out["fp"] == 0
