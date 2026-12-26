# Source: Real-World Terraform IAM Policy Document Composition Edge Case
# Demonstrates `source_policy_documents` composition where `aws_iam_policy.composed_admin`
# inherits wildcard permissions indirectly through a merged policy document.

data "aws_iam_policy_document" "base_wildcard_fragment" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "merged_composed_doc" {
  source_policy_documents = [
    data.aws_iam_policy_document.base_wildcard_fragment.json
  ]
}

resource "aws_iam_policy" "composed_admin" {
  name   = "composed-admin-policy"
  policy = data.aws_iam_policy_document.merged_composed_doc.json
}
