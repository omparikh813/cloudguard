# Source: Terraform AWS Modules / AWS Security Reference Architecture (Apache-2.0)
# Hardened VPCs with for_each flow logs and least-privilege Security Groups.

resource "aws_vpc" "prod_app_vpc" {
  cidr_block = "10.100.0.0/16"
}

resource "aws_vpc" "prod_data_vpc" {
  cidr_block = "10.101.0.0/16"
}

resource "aws_flow_log" "prod_vpc_flow_logs" {
  for_each = {
    app  = aws_vpc.prod_app_vpc.id
    data = aws_vpc.prod_data_vpc.id
  }
  vpc_id               = each.value
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::corp-central-flow-logs"
}

resource "aws_security_group" "prod_alb_sg" {
  name   = "prod-alb-sg"
  vpc_id = aws_vpc.prod_app_vpc.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "prod_db_sg" {
  name   = "prod-db-sg"
  vpc_id = aws_vpc.prod_data_vpc.id

  dynamic "ingress" {
    for_each = [5432, 6379]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["10.100.0.0/16"]
    }
  }
}
