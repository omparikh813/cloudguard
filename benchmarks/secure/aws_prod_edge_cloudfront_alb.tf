# Source: Terraform AWS Modules (terraform-aws-cloudfront, terraform-aws-alb)
# License: Apache-2.0 — Hardened edge TLS and HTTPS redirect configurations.

resource "aws_cloudfront_distribution" "prod_edge_cdn" {
  enabled = true
  origin {
    domain_name = "corp-prod-audit-logs.s3.us-west-2.amazonaws.com"
    origin_id   = "s3-prod"
  }
  default_cache_behavior {
    target_origin_id       = "s3-prod"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/assets/*"
    target_origin_id       = "s3-prod"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/prod"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_lb_listener" "prod_https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/prod/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/prod/1"
  }
}

resource "aws_lb_listener" "prod_http_redirect" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/prod/1"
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

resource "aws_api_gateway_domain_name" "prod_api_domain" {
  domain_name     = "api.example.com"
  security_policy = "TLS_1_2"
}
