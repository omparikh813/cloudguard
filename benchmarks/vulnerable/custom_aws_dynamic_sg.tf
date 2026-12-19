# Adversarial benchmark case: Terraform dynamic "ingress" block exposing SSH/RDP to 0.0.0.0/0.
# Ground truth: TF-AWS-003 (tests static analysis of dynamic Terraform blocks).

resource "aws_security_group" "dynamic_admin_sg" {
  name        = "dynamic-admin-sg"
  description = "Exposes admin ports via dynamic ingress block"

  dynamic "ingress" {
    for_each = [22, 3389]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
