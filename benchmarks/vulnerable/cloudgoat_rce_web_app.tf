# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: rce_web_app (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample for CloudGuard.

resource "aws_lb_listener" "cg_rce_http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/cg/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/cg/1"
  }
}

resource "aws_lb_listener" "cg_rce_https_weak" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/cg/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/cg/1"
  }
}

resource "aws_db_instance" "cg_rce_db" {
  identifier              = "cg-rce-postgres"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  storage_encrypted       = false
  publicly_accessible     = true
  backup_retention_period = 0
  deletion_protection     = false
}
