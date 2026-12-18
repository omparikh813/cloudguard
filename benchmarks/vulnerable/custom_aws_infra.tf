# Curated vulnerable AWS Terraform benchmark fixture covering IAM, RDS, Redshift,
# CloudTrail, KMS, Launch Template, and hardcoded secrets.

resource "aws_iam_policy" "admin_wildcard" {
  name = "benchmark-admin-wildcard"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_db_instance" "legacy_postgres" {
  identifier          = "legacy-postgres"
  engine              = "postgres"
  storage_encrypted   = false
  publicly_accessible = true
  password            = "BenchmarkPlaintextPass99!"
}

resource "aws_redshift_cluster" "analytics_public" {
  cluster_identifier  = "analytics-public"
  publicly_accessible = true
}

resource "aws_kms_key" "unrotated_key" {
  description         = "Key without automatic rotation"
  enable_key_rotation = false
}

resource "aws_cloudtrail" "single_region_trail" {
  name                       = "single-region-trail"
  s3_bucket_name             = "audit-logs-bucket"
  is_multi_region_trail      = false
  enable_log_file_validation = false
}

resource "aws_launch_template" "legacy_lt" {
  name_prefix = "legacy-lt-"
  image_id    = "ami-0123456789abcdef0"
  metadata_options {
    http_tokens = "optional"
  }
}
