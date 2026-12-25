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
}

resource "aws_dynamodb_table" "hardened_table" {
  name         = "corp-hardened-items"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  point_in_time_recovery {
    enabled = true
  }
}
