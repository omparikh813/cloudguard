# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/ecr.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_ecr_repository" "terragoat_repository" {
  name                 = "terragoat-repository"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }
}
