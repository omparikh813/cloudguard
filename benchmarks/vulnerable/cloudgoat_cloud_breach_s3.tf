# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: cloud_breach_s3 (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample for CloudGuard.

resource "aws_security_group" "cg_proxy_sg" {
  name = "cg-proxy-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "cg_reverse_proxy" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
}

resource "aws_s3_bucket" "cg_cardholder_data" {
  bucket = "cg-cardholder-data-bucket"
}

resource "aws_s3_bucket_policy" "cg_cardholder_public" {
  bucket = aws_s3_bucket.cg_cardholder_data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject"]
        Resource  = "arn:aws:s3:::cg-cardholder-data-bucket/*"
      }
    ]
  })
}
