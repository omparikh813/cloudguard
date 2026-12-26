# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: ecs_efs_attack (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample for CloudGuard.

resource "aws_vpc" "cg_ecs_vpc" {
  cidr_block = "10.21.0.0/16"
}

resource "aws_efs_file_system" "cg_efs_flag" {
  creation_token = "cg-efs-flag"
  encrypted      = false
}

resource "aws_ecs_task_definition" "cg_efs_task" {
  family = "cg-efs-app"
  container_definitions = jsonencode([
    {
      name       = "app"
      image      = "amazonlinux:2023"
      memory     = 256
      privileged = true
    }
  ])
}

resource "aws_iam_role_policy" "cg_ecs_admin" {
  name = "cg-ecs-admin-policy"
  role = "cg-ecs-role"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
