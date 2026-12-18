# Hardened CIS AWS variable definitions (paired with terraform.tfvars)

variable "enable_encryption" {
  type    = bool
  default = false
}

variable "internal_ssh_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

locals {
  imds_tokens = "required"
}
