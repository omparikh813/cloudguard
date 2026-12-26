# Source: Rhino Security Labs CloudGoat (https://github.com/RhinoSecurityLabs/cloudgoat)
# Scenario: lambda_privesc (License: BSD-3-Clause)
# Attributed real-world vulnerable AWS benchmark sample for CloudGuard.

resource "aws_iam_role" "cg_lambda_exec" {
  name = "cg-lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_lambda_function_url" "cg_open_trigger" {
  function_name      = "cg-privesc-fn"
  authorization_type = "NONE"
}
