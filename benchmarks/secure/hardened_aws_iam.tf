# Hardened IAM policies using least-privilege data sources and explicit Deny guardrails

data "aws_iam_policy_document" "scoped_readonly" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = ["arn:aws:s3:::corp-hardened-data-bucket", "arn:aws:s3:::corp-hardened-data-bucket/*"]
  }
}

resource "aws_iam_policy" "deny_unencrypted_guardrail" {
  name = "corp-deny-guardrail"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "scoped_inline" {
  name = "corp-scoped-inline"
  role = aws_iam_role.app_runtime_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "arn:aws:kms:us-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"
    }]
  })
}
