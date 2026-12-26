# Hardened AWS reference fixture covering EC2 encrypted block devices, API Gateway auth,
# EKS restricted/private endpoints, ECS non-privileged containers, ALB HTTPS & redirect,
# RDS read replica, DynamoDB PITR, and VPC Flow Logs (expected: 0 findings).

resource "aws_vpc" "hardened_vpc" {
  cidr_block = "10.30.0.0/16"
}

resource "aws_flow_log" "hardened_vpc_logs" {
  vpc_id               = aws_vpc.hardened_vpc.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::corp-central-flow-logs"
}

resource "aws_instance" "encrypted_ec2" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.small"

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }

  ebs_block_device {
    device_name = "/dev/sdf"
    encrypted   = true
  }
}

resource "aws_api_gateway_method" "iam_auth" {
  rest_api_id   = "rest-api-id"
  resource_id   = "res-id"
  http_method   = "GET"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_method" "cors_preflight" {
  rest_api_id   = "rest-api-id"
  resource_id   = "res-id"
  http_method   = "OPTIONS"
  authorization = "NONE"
}

resource "aws_eks_cluster" "private_eks" {
  name     = "corp-private-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks-role"

  vpc_config {
    subnet_ids              = ["subnet-1", "subnet-2"]
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_eks_cluster" "restricted_public_eks" {
  name     = "corp-restricted-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks-role"

  vpc_config {
    subnet_ids             = ["subnet-1", "subnet-2"]
    endpoint_public_access = true
    public_access_cidrs    = ["203.0.113.0/24"]
  }
}

resource "aws_ecs_task_definition" "hardened_ecs" {
  family = "corp-hardened-ecs"

  container_definitions = jsonencode([{
    name       = "app"
    image      = "nginx:1.27"
    memory     = 256
    essential  = true
    privileged = false
  }])
}

resource "aws_lb_listener" "https_listener" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/123"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/web/123"
  }
}

resource "aws_lb_listener" "http_to_https_redirect" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/web/123"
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

resource "aws_db_instance" "read_replica" {
  identifier          = "corp-read-replica"
  replicate_source_db = aws_db_instance.hardened_postgres.identifier
  instance_class      = "db.t3.small"
  storage_encrypted   = true
  publicly_accessible = false
  deletion_protection = true
}

resource "aws_dynamodb_table" "hardened_table" {
  name         = "corp-hardened-items"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_rds_cluster_instance" "hardened_aurora_instance" {
  identifier          = "corp-hardened-aurora-1"
  cluster_identifier  = aws_rds_cluster.hardened_aurora.id
  engine              = "aurora-postgresql"
  instance_class      = "db.t3.medium"
  publicly_accessible = false
}

resource "aws_apigatewayv2_route" "jwt_route" {
  api_id             = "http-api-id"
  route_key          = "GET /orders"
  authorization_type = "JWT"
}

resource "aws_apigatewayv2_route" "options_route" {
  api_id    = "http-api-id"
  route_key = "OPTIONS /orders"
}

resource "aws_lambda_function_url" "iam_url" {
  function_name      = "corp-webhook"
  authorization_type = "AWS_IAM"
}

resource "aws_efs_file_system" "hardened_efs" {
  encrypted = true
}

resource "aws_elasticache_replication_group" "hardened_cache" {
  replication_group_id       = "corp-cache"
  description                = "Hardened Redis cluster"
  node_type                  = "cache.t3.micro"
  num_cache_clusters         = 2
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
}

resource "aws_cloudfront_distribution" "hardened_cdn" {
  enabled = true
  origin {
    domain_name = "corp-hardened-data-bucket.s3.us-west-2.amazonaws.com"
    origin_id   = "s3"
  }
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "s3"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:123456789012:certificate/example"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_sqs_queue" "hardened_sqs_kms" {
  name              = "corp-jobs"
  kms_master_key_id = aws_kms_key.app_data_key.arn
}

resource "aws_sqs_queue" "hardened_sqs_sse" {
  name                    = "corp-events"
  sqs_managed_sse_enabled = true
}

resource "aws_sns_topic" "hardened_sns" {
  name              = "corp-alerts"
  kms_master_key_id = aws_kms_key.app_data_key.arn
}

resource "aws_ecr_repository" "hardened_ecr" {
  name                 = "corp-app"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_s3_bucket" "foreach_audit" {
  bucket = "corp-foreach-audit"
}

resource "aws_s3_bucket" "foreach_metrics" {
  bucket = "corp-foreach-metrics"
}

resource "aws_s3_bucket_public_access_block" "foreach_pab" {
  for_each = {
    audit   = aws_s3_bucket.foreach_audit.id
    metrics = aws_s3_bucket.foreach_metrics.id
  }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "foreach_sse" {
  for_each = {
    audit   = aws_s3_bucket.foreach_audit.id
    metrics = aws_s3_bucket.foreach_metrics.id
  }
  bucket = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "foreach_versioning" {
  for_each = {
    audit   = aws_s3_bucket.foreach_audit.id
    metrics = aws_s3_bucket.foreach_metrics.id
  }
  bucket = each.value
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "foreach_logging" {
  for_each = {
    audit   = aws_s3_bucket.foreach_audit.id
    metrics = aws_s3_bucket.foreach_metrics.id
  }
  bucket        = each.value
  target_bucket = "corp-central-access-logs"
  target_prefix = "${each.key}/"
}
