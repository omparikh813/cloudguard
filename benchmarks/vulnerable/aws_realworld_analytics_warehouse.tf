# Source: Real-World AWS Data & Analytics Stack Anti-Patterns (Trivy / Checkov Corpus)

resource "aws_redshift_cluster" "bi_warehouse" {
  cluster_identifier  = "bi-warehouse"
  node_type           = "ra3.xlplus"
  encrypted           = false
  publicly_accessible = true
}

resource "aws_dms_replication_instance" "cdc_migrator" {
  replication_instance_id    = "cdc-migrator"
  replication_instance_class = "dms.t3.medium"
  publicly_accessible        = true
}

resource "aws_docdb_cluster" "catalog_docdb" {
  cluster_identifier = "catalog-docdb"
  storage_encrypted  = false
}

resource "aws_opensearch_domain" "logs_search" {
  domain_name = "logs-search"
  encrypt_at_rest {
    enabled = false
  }
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
}
