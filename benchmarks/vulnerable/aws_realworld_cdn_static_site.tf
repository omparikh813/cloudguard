# Source: Real-World AWS CloudFront + S3 Reference Anti-Patterns (Trivy / Checkov Corpus)

resource "aws_s3_bucket" "cdn_origin_site" {
  bucket = "realworld-cdn-origin-site"
}

resource "aws_cloudfront_distribution" "cdn_edge" {
  enabled = true
  origin {
    domain_name = aws_s3_bucket.cdn_origin_site.bucket_regional_domain_name
    origin_id   = "s3-origin"
  }
  default_cache_behavior {
    target_origin_id       = "s3-origin"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/legacy/*"
    target_origin_id       = "s3-origin"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/site"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1_2016"
  }
}
