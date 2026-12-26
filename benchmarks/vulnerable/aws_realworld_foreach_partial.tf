# Source: Real-World Terraform for_each Partial Coverage Pattern

resource "aws_s3_bucket" "fe_covered_a" {
  bucket = "fe-covered-a"
}

resource "aws_s3_bucket" "fe_covered_b" {
  bucket = "fe-covered-b"
}

resource "aws_s3_bucket" "fe_forgotten_archive" {
  bucket = "fe-forgotten-archive"
}

resource "aws_s3_bucket_public_access_block" "fe_pab" {
  for_each = {
    a = aws_s3_bucket.fe_covered_a.id
    b = aws_s3_bucket.fe_covered_b.id
  }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "fe_sse" {
  for_each = {
    a = aws_s3_bucket.fe_covered_a.id
    b = aws_s3_bucket.fe_covered_b.id
  }
  bucket = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "fe_ver" {
  for_each = {
    a = aws_s3_bucket.fe_covered_a.id
    b = aws_s3_bucket.fe_covered_b.id
  }
  bucket = each.value
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "fe_log" {
  for_each = {
    a = aws_s3_bucket.fe_covered_a.id
    b = aws_s3_bucket.fe_covered_b.id
  }
  bucket        = each.value
  target_bucket = "central-logs"
  target_prefix = "${each.key}/"
}

resource "aws_vpc" "fe_vpc_logged" {
  cidr_block = "10.60.0.0/16"
}

resource "aws_vpc" "fe_vpc_unlogged" {
  cidr_block = "10.61.0.0/16"
}

resource "aws_flow_log" "fe_flow" {
  for_each = toset([aws_vpc.fe_vpc_logged.id])
  vpc_id               = each.value
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::central-logs"
}
