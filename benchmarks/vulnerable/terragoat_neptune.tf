# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/neptune.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_neptune_cluster" "terragoat_neptune" {
  cluster_identifier                  = "terragoat-neptune"
  engine                              = "neptune"
  skip_final_snapshot                 = true
  iam_database_authentication_enabled = false
  storage_encrypted                   = false
}
