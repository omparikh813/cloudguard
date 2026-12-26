# Source: Real-World AWS Container Platform Anti-Patterns (EKS/ECS/ECR/ALB)

resource "aws_eks_cluster" "platform_eks" {
  name     = "platform-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-a", "subnet-b"]
    endpoint_public_access = true
    public_access_cidrs    = ["::/0"]
  }
}

resource "aws_ecr_repository" "platform_api_repo" {
  name = "platform-api"
}

resource "aws_ecs_task_definition" "platform_worker" {
  family = "platform-worker"
  container_definitions = jsonencode([
    {
      name       = "worker"
      image      = "python:3.12-slim"
      privileged = true
    }
  ])
}

resource "aws_lb_listener" "platform_https_weak" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/plat/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-0-2021-06"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/plat/1"
  }
}
