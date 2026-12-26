# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/iam.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_iam_user" "terragoat_user" {
  name = "terragoat-user"
}

resource "aws_iam_user_policy" "terragoat_userpolicy" {
  name = "terragoat-user-policy"
  user = aws_iam_user.terragoat_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action   = ["*"]
        Effect   = "Allow"
        Resource = ["*"]
      }
    ]
  })
}
