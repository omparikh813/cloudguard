# Intentional static-analysis edge case (expected: 0 actual deployed risk; triggers 1 realistic FP).
# In Terraform, setting `count = 0` prevents the resource from being created at apply time,
# but static HCL inspection without count-pruning flags the disabled legacy block.

resource "aws_sqs_queue" "disabled_legacy_queue" {
  count                   = 0
  name                    = "legacy-disabled-queue"
  sqs_managed_sse_enabled = false
}
