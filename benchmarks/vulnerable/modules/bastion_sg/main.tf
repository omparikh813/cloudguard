# Child Terraform module whose safe variable default is overridden to 0.0.0.0/0 by parent caller.

variable "allowed_cidrs" {
  type    = list(string)
  default = ["10.0.0.0/8"]
}

resource "aws_security_group" "bastion" {
  name        = "bastion-sg"
  description = "Bastion SSH access"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }
}
