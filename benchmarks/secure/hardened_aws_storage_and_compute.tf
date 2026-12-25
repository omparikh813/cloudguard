# Hardened S3 (inline SSE + full public access block), KMS, CloudTrail, and IMDSv2 EC2

resource "aws_s3_bucket" "archive_logs" {
  bucket = "corp-hardened-archive-logs"

  versioning {
    enabled = true
  }

  logging {
    target_bucket = "corp-central-audit-sink"
    target_prefix = "archive-logs/"
  }

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_s3_bucket_public_access_block" "archive_logs_pab" {
  bucket                  = aws_s3_bucket.archive_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_kms_key" "archive_cmk" {
  description         = "Archive encryption key with automatic rotation"
  enable_key_rotation = true
}

resource "aws_cloudtrail" "archive_trail" {
  name                       = "corp-archive-trail"
  s3_bucket_name             = aws_s3_bucket.archive_logs.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_instance" "bastion_imdsv2" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }
}
