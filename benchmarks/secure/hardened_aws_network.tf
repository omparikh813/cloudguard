# Hardened Security Group rules: public HTTPS only, DB/SSH restricted to private CIDRs

resource "aws_security_group_rule" "internal_postgres" {
  type              = "ingress"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["10.20.0.0/16"]
  security_group_id = aws_security_group.hardened_web.id
}

resource "aws_vpc_security_group_ingress_rule" "internal_redis" {
  security_group_id = aws_security_group.hardened_web.id
  cidr_ipv4         = "10.20.1.0/24"
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "public_https" {
  security_group_id = aws_security_group.hardened_web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
