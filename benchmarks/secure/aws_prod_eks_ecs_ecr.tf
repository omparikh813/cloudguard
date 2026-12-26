# Source: Terraform AWS Modules (terraform-aws-eks, terraform-aws-ecs, terraform-aws-ecr)
# License: Apache-2.0 — Hardened container platform resources.

resource "aws_eks_cluster" "prod_private_eks" {
  name     = "prod-private-eks"
  role_arn = "arn:aws:iam::123456789012:role/prod-eks-role"

  vpc_config {
    subnet_ids              = ["subnet-priv-1", "subnet-priv-2"]
    endpoint_private_access = true
    endpoint_public_access  = false
  }
}

resource "aws_ecs_task_definition" "prod_fargate_api" {
  family = "prod-fargate-api"
  container_definitions = jsonencode([
    {
      name       = "api"
      image      = "123456789012.dkr.ecr.us-west-2.amazonaws.com/prod-api:2.1.0"
      memory     = 512
      essential  = true
      privileged = false
    }
  ])
}

resource "aws_ecr_repository" "prod_api_repo" {
  name                 = "prod-api"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository" "prod_worker_repo" {
  name                 = "prod-worker"
  image_tag_mutability = "IMMUTABLE"
}

resource "aws_ecr_registry_scanning_configuration" "prod_registry_scan" {
  scan_type = "ENHANCED"
  rule {
    scan_frequency = "CONTINUOUS_SCAN"
    repository_filter {
      filter      = "prod-*"
      filter_type = "WILDCARD"
    }
  }
}
