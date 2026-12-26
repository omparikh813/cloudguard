# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/rds.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_rds_cluster" "app1_rds_cluster" {
  cluster_identifier      = "terragoat-app1-cluster"
  engine                  = "aurora-postgresql"
  master_username         = "dbadmin"
  storage_encrypted       = false
  backup_retention_period = 0
  deletion_protection     = false
  skip_final_snapshot     = true
}

resource "aws_rds_cluster_instance" "app1_rds_instance" {
  identifier          = "terragoat-app1-instance-1"
  cluster_identifier  = aws_rds_cluster.app1_rds_cluster.id
  engine              = aws_rds_cluster.app1_rds_cluster.engine
  instance_class      = "db.t3.medium"
  publicly_accessible = true
}
