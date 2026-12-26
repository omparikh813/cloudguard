# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: ec2_ssrf (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample (example-safe credentials).

resource "aws_vpc" "cg_ssrf_vpc" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_instance" "cg_ubuntu_ec2" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "optional"
  }

  root_block_device {
    encrypted = false
  }
}

resource "aws_lambda_function" "cg_ssrf_lambda" {
  function_name = "cg-ssrf-invoke-me"
  role          = "arn:aws:iam::123456789012:role/cg-lambda-role"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "ssrf.zip"

  environment {
    variables = {
      CLIENT_SECRET = "FAKE-cloudgoat-ssrf-secret-01"
    }
  }
}

resource "aws_s3_bucket" "cg_secret_bucket" {
  bucket = "cg-ssrf-secret-bucket"
}
