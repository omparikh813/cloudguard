# Curated vulnerable AWS S3 ACL, partial public access block, EBS, and CloudTrail

resource "aws_s3_bucket" "media_uploads" {
  bucket = "corp-media-uploads"
}

resource "aws_s3_bucket_acl" "media_uploads_acl" {
  bucket = aws_s3_bucket.media_uploads.id
  acl    = "public-read-write"
}

resource "aws_s3_bucket_public_access_block" "media_uploads_pab" {
  bucket                  = aws_s3_bucket.media_uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = false
  restrict_public_buckets = true
}

resource "aws_ebs_volume" "analytics_scratch" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}

resource "aws_cloudtrail" "no_validation_trail" {
  name                       = "no-validation-trail"
  s3_bucket_name             = aws_s3_bucket.media_uploads.id
  is_multi_region_trail      = true
  enable_log_file_validation = false
}
