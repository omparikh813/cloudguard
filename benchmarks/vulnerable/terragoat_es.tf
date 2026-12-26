# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/es.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_elasticsearch_domain" "monitoring_framework" {
  domain_name           = "terragoat-monitoring"
  elasticsearch_version = "7.10"

  encrypt_at_rest {
    enabled = false
  }

  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
}
