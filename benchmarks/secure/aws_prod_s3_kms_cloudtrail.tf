# Source: Terraform AWS Modules / AWS Security Reference Architecture (Apache-2.0)
# Hardened S3 buckets, KMS rotated CMK, CloudTrail, and conditioned bucket policy.

resource "aws_kms_key" "prod_data_cmk" {
  description         = "Production data CMK with annual rotation"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "prod_audit_logs" {
  bucket = "corp-prod-audit-logs"
}

resource "aws_s3_bucket_public_access_block" "prod_audit_pab" {
  bucket                  = aws_s3_bucket.prod_audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "prod_audit_sse" {
  bucket = aws_s3_bucket.prod_audit_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.prod_data_cmk.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "prod_audit_ver" {
  bucket = aws_s3_bucket.prod_audit_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "prod_audit_log" {
  bucket        = aws_s3_bucket.prod_audit_logs.id
  target_bucket = "corp-central-access-logs"
  target_prefix = "prod-audit/"
}

resource "aws_s3_bucket_policy" "prod_org_scoped_policy" {
  bucket = aws_s3_bucket.prod_audit_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = ["s3:GetObject"]
        Resource  = "arn:aws:s3:::corp-prod-audit-logs/*"
        Condition = {
          StringEquals = {
            "aws:PrincipalOrgID" = "o-example12345"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "prod_org_trail" {
  name                       = "prod-org-trail"
  s3_bucket_name             = aws_s3_bucket.prod_audit_logs.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
}
