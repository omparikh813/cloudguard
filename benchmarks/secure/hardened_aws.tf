# Hardened, CIS AWS-aligned Terraform reference fixture (expected: 0 findings)

resource "aws_kms_key" "app_data_key" {
  description         = "KMS CMK with automatic annual key rotation"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "hardened_data" {
  bucket = "corp-hardened-data-bucket"
}

resource "aws_s3_bucket_public_access_block" "hardened_data_pab" {
  bucket                  = aws_s3_bucket.hardened_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "hardened_data_sse" {
  bucket = aws_s3_bucket.hardened_data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.app_data_key.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "hardened_data_versioning" {
  bucket = aws_s3_bucket.hardened_data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "hardened_data_logging" {
  bucket        = aws_s3_bucket.hardened_data.id
  target_bucket = "corp-central-access-logs"
  target_prefix = "hardened-data/"
}

resource "aws_iam_role" "app_runtime_role" {
  name = "corp-app-runtime-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "app_read_only" {
  name = "corp-app-s3-read-only"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "arn:aws:s3:::corp-hardened-data-bucket/app/*"
    }]
  })
}

resource "aws_security_group" "hardened_web" {
  name        = "corp-hardened-web-sg"
  description = "HTTPS public ingress, SSH restricted to corporate CIDR"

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
    cidr_blocks = var.internal_ssh_cidrs
  }
}

resource "aws_ebs_volume" "hardened_volume" {
  availability_zone = "us-west-2a"
  size              = 50
  encrypted         = var.enable_encryption
  kms_key_id        = aws_kms_key.app_data_key.arn
}

resource "aws_db_instance" "hardened_postgres" {
  identifier              = "corp-hardened-postgres"
  engine                  = "postgres"
  storage_encrypted       = var.enable_encryption
  publicly_accessible     = false
  backup_retention_period = 7
  deletion_protection     = true
  kms_key_id              = aws_kms_key.app_data_key.arn
}

resource "aws_rds_cluster" "hardened_aurora" {
  cluster_identifier  = "corp-hardened-aurora"
  storage_encrypted   = true
  deletion_protection = true
  kms_key_id          = aws_kms_key.app_data_key.arn
}

resource "aws_redshift_cluster" "hardened_warehouse" {
  cluster_identifier  = "corp-hardened-redshift"
  encrypted           = true
  publicly_accessible = false
}

resource "aws_cloudtrail" "org_audit_trail" {
  name                       = "corp-org-audit-trail"
  s3_bucket_name             = aws_s3_bucket.hardened_data.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_instance" "hardened_app" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.small"

  metadata_options {
    http_tokens = local.imds_tokens
  }
}

resource "aws_launch_template" "hardened_lt" {
  name_prefix = "corp-hardened-lt-"
  image_id    = "ami-0123456789abcdef0"

  metadata_options {
    http_tokens = "required"
  }
}
