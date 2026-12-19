# Curated vulnerable AWS IAM, RDS Cluster, and VPC Security Group rules

data "aws_iam_policy_document" "broad_ops" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["arn:aws:s3:::corp-ops/*"]
  }
}

resource "aws_iam_role" "wildcard_trust" {
  name = "wildcard-trust-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "*"
    }]
  })
}

resource "aws_rds_cluster" "unencrypted_aurora" {
  cluster_identifier = "corp-unencrypted-aurora"
  storage_encrypted  = false
}

resource "aws_vpc_security_group_ingress_rule" "open_redis" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "open_mongo_v6" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv6         = "::/0"
  from_port         = 27017
  to_port           = 27017
  ip_protocol       = "tcp"
}
