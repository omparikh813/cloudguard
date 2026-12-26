# Source: Terraform AWS Modules / AWS Security Reference Architecture (Apache-2.0)
# Hardened RDS, Aurora, Redshift, DocumentDB, Neptune, and DMS configurations.

resource "aws_db_instance" "prod_primary_pg" {
  identifier              = "prod-primary-pg"
  engine                  = "postgres"
  instance_class          = "db.r6g.large"
  storage_encrypted       = true
  publicly_accessible     = false
  backup_retention_period = 14
  deletion_protection     = true
  kms_key_id              = aws_kms_key.prod_data_cmk.arn
}

resource "aws_rds_cluster" "prod_aurora_cluster" {
  cluster_identifier      = "prod-aurora-cluster"
  engine                  = "aurora-postgresql"
  storage_encrypted       = true
  backup_retention_period = 14
  deletion_protection     = true
}

resource "aws_rds_cluster_instance" "prod_aurora_writer" {
  identifier          = "prod-aurora-writer"
  cluster_identifier  = aws_rds_cluster.prod_aurora_cluster.id
  engine              = "aurora-postgresql"
  instance_class      = "db.r6g.large"
  publicly_accessible = false
}

resource "aws_redshift_cluster" "prod_dw" {
  cluster_identifier  = "prod-dw"
  node_type           = "ra3.xlplus"
  encrypted           = true
  publicly_accessible = false
}

resource "aws_docdb_cluster" "prod_docdb" {
  cluster_identifier = "prod-docdb"
  storage_encrypted  = true
}

resource "aws_neptune_cluster" "prod_neptune" {
  cluster_identifier = "prod-neptune"
  storage_encrypted  = true
}

resource "aws_dms_replication_instance" "prod_dms" {
  replication_instance_id    = "prod-dms"
  replication_instance_class = "dms.t3.medium"
  publicly_accessible        = false
}
