# Adversarial hardened case: Account-wide EBS default encryption is enabled in the region,
# so aws_ebs_volume.account_encrypted_vol is encrypted by AWS at rest without inline encrypted = true.
# Ground truth: 0 expected findings (tests account-level vs resource-level encryption awareness).

resource "aws_ebs_encryption_by_default" "region_default" {
  enabled = true
}

resource "aws_ebs_volume" "account_encrypted_vol" {
  availability_zone = "us-west-2a"
  size              = 30
}
