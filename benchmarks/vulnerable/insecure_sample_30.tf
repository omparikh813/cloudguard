# INTENTIONALLY INSECURE. Scanner test data only. Do not apply to a real account.
# 1-15 repeat the first sample's mistake types in new forms. 16-30 are new.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-west-2"
}

variable "cert_arn" {
  type    = string
  default = "arn:aws:acm:us-west-2:000000000000:certificate/example"
}

# MISTAKE 10: fake secret as a variable default
variable "api_token" {
  type    = string
  default = "FAKE-api-token-for-scanner-test"
}

resource "aws_vpc" "logged" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_flow_log" "logged" {
  vpc_id               = aws_vpc.logged.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.logs.arn
}

# MISTAKE 2: second VPC has no flow log
resource "aws_vpc" "unlogged" {
  cidr_block = "10.2.0.0/16"
}

resource "aws_subnet" "a" {
  vpc_id            = aws_vpc.logged.id
  cidr_block        = "10.1.1.0/24"
  availability_zone = "us-west-2a"
}

resource "aws_subnet" "b" {
  vpc_id            = aws_vpc.logged.id
  cidr_block        = "10.1.2.0/24"
  availability_zone = "us-west-2b"
}

resource "aws_security_group" "admin" {
  name   = "admin"
  vpc_id = aws_vpc.logged.id
}

# MISTAKE 1: port range covering SSH and RDP, open over IPv6
resource "aws_vpc_security_group_ingress_rule" "admin" {
  security_group_id = aws_security_group.admin.id
  cidr_ipv6         = "::/0"
  from_port         = 20
  to_port           = 3390
  ip_protocol       = "tcp"
}

# MISTAKE 16: database port open to the internet
resource "aws_security_group" "db" {
  name   = "db"
  vpc_id = aws_vpc.logged.id
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# MISTAKE 3: launch template omits metadata_options
resource "aws_launch_template" "app" {
  name          = "app"
  image_id      = "ami-00000000000000000"
  instance_type = "t3.micro"
}

# MISTAKE 4: EBS volume omits encrypted
resource "aws_ebs_volume" "data" {
  availability_zone = "us-west-2a"
  size              = 20
}

# MISTAKE 5: bucket has no public access block
resource "aws_s3_bucket" "logs" {
  bucket = "sample30-logs"
}

resource "aws_s3_bucket" "reports" {
  bucket = "sample30-reports"
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "all" {
  for_each = {
    logs    = aws_s3_bucket.logs.id
    reports = aws_s3_bucket.reports.id
  }
  bucket = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

# MISTAKE 6: versioning suspended
resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_s3_bucket_logging" "logs" {
  bucket        = aws_s3_bucket.logs.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "logs/"
}

resource "aws_s3_bucket_logging" "reports" {
  bucket        = aws_s3_bucket.reports.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "reports/"
}

# MISTAKE 7: wildcard through a policy document data source
data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = data.aws_iam_policy_document.admin.json
}

# MISTAKE 17: any principal can assume the role
resource "aws_iam_role" "open" {
  name = "open"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sts:AssumeRole"
    }]
  })
}

# MISTAKE 30: deletion protection off
resource "aws_rds_cluster" "app" {
  cluster_identifier          = "app"
  engine                      = "aurora-postgresql"
  master_username             = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  backup_retention_period     = 7
  deletion_protection         = false
  skip_final_snapshot         = true
}

# MISTAKE 8: public Aurora instance
resource "aws_rds_cluster_instance" "app" {
  identifier          = "app-1"
  cluster_identifier  = aws_rds_cluster.app.id
  engine              = aws_rds_cluster.app.engine
  instance_class      = "db.t3.medium"
  publicly_accessible = true
}

# MISTAKE 9: omits storage encryption and backup retention
resource "aws_db_instance" "legacy" {
  identifier                  = "legacy"
  engine                      = "mysql"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  deletion_protection         = true
  skip_final_snapshot         = true
}

resource "aws_apigatewayv2_api" "http" {
  name          = "http"
  protocol_type = "HTTP"
}

# MISTAKE 11: HTTP API route omits authorization_type
resource "aws_apigatewayv2_route" "items" {
  api_id    = aws_apigatewayv2_api.http.id
  route_key = "POST /items"
}

# MISTAKE 12: omits point_in_time_recovery
resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

# MISTAKE 13: EKS endpoint public by default
resource "aws_eks_cluster" "app" {
  name     = "app"
  role_arn = "arn:aws:iam::000000000000:role/eks-example"
  vpc_config {
    subnet_ids = [aws_subnet.a.id, aws_subnet.b.id]
  }
}

# MISTAKE 14: privileged container in heredoc JSON
resource "aws_ecs_task_definition" "agent" {
  family                = "agent"
  container_definitions = <<JSON
[
  {
    "name": "agent",
    "image": "nginx:1.27",
    "memory": 256,
    "privileged": true
  }
]
JSON
}

resource "aws_lb" "app" {
  name    = "app"
  subnets = [aws_subnet.a.id, aws_subnet.b.id]
}

resource "aws_lb_target_group" "app" {
  name     = "app"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.logged.id
}

# MISTAKE 15: plain HTTP using the aws_alb_listener alias
resource "aws_alb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 8080
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# MISTAKE 25: outdated TLS policy
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = var.cert_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_lambda_function" "hook" {
  function_name = "hook"
  role          = "arn:aws:iam::000000000000:role/lambda-example"
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "lambda.zip"
}

# MISTAKE 18: public Lambda function URL
resource "aws_lambda_function_url" "hook" {
  function_name      = aws_lambda_function.hook.function_name
  authorization_type = "NONE"
}

# MISTAKE 19: public Redshift cluster
resource "aws_redshift_cluster" "dw" {
  cluster_identifier     = "dw"
  node_type              = "ra3.xlplus"
  master_username        = "dwadmin"
  manage_master_password = true
  encrypted              = true
  publicly_accessible    = true
}

# MISTAKE 20: SQS encryption disabled
resource "aws_sqs_queue" "jobs" {
  name                    = "jobs"
  sqs_managed_sse_enabled = false
}

# MISTAKE 21: SNS topic without a KMS key
resource "aws_sns_topic" "alerts" {
  name = "alerts"
}

# MISTAKE 22: unencrypted EFS
resource "aws_efs_file_system" "shared" {
  encrypted = false
}

# MISTAKE 23: ElastiCache traffic unencrypted
resource "aws_elasticache_replication_group" "cache" {
  replication_group_id       = "cache"
  description                = "cache"
  node_type                  = "cache.t3.micro"
  num_cache_clusters         = 2
  at_rest_encryption_enabled = true
  transit_encryption_enabled = false
}

# MISTAKE 24: CloudFront allows HTTP
resource "aws_cloudfront_distribution" "site" {
  enabled = true
  origin {
    domain_name = aws_s3_bucket.reports.bucket_regional_domain_name
    origin_id   = "s3"
  }
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

# MISTAKE 26: KMS rotation disabled
resource "aws_kms_key" "app" {
  description         = "app"
  enable_key_rotation = false
}

# MISTAKE 27: CloudTrail log validation disabled
resource "aws_cloudtrail" "main" {
  name                       = "main"
  s3_bucket_name             = aws_s3_bucket.logs.id
  is_multi_region_trail      = true
  enable_log_file_validation = false
}

# MISTAKE 28: image scanning disabled
resource "aws_ecr_repository" "unscanned" {
  name                 = "unscanned"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = false
  }
}

# MISTAKE 29: mutable image tags
resource "aws_ecr_repository" "mutable" {
  name                 = "mutable"
  image_tag_mutability = "MUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}
