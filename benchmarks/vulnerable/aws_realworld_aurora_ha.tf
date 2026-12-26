# Source: Real-World AWS Aurora HA & Database Security Anti-Patterns

resource "aws_rds_cluster" "payments_aurora" {
  cluster_identifier      = "payments-aurora"
  engine                  = "aurora-mysql"
  storage_encrypted       = false
  backup_retention_period = 0
  deletion_protection     = false
}

resource "aws_rds_cluster_instance" "payments_aurora_writer" {
  identifier          = "payments-aurora-writer"
  cluster_identifier  = aws_rds_cluster.payments_aurora.id
  engine              = "aurora-mysql"
  instance_class      = "db.r6g.large"
  publicly_accessible = true
}

resource "aws_security_group" "mssql_exposed" {
  name = "mssql-exposed"
  ingress {
    from_port   = 1433
    to_port     = 1433
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
