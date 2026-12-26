# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: iam_privesc_by_rollback (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample for CloudGuard.

resource "aws_iam_group_policy" "cg_dev_admin" {
  name  = "cg-dev-admin"
  group = "developers"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_key" "cg_audit_key" {
  description         = "CloudGoat audit key without rotation"
  enable_key_rotation = false
}

resource "aws_cloudtrail" "cg_trail" {
  name                       = "cg-single-region-trail"
  s3_bucket_name             = "cg-trail-bucket"
  is_multi_region_trail      = false
  enable_log_file_validation = false
}
