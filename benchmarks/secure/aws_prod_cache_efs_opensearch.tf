# Source: Terraform AWS Modules / AWS Security Reference Architecture (Apache-2.0)
# Hardened EFS, ElastiCache Redis, OpenSearch, and EC2 IMDSv2 compute.

resource "aws_efs_file_system" "prod_shared_fs" {
  creation_token = "prod-shared-fs"
  encrypted      = true
  kms_key_id     = aws_kms_key.prod_data_cmk.arn
}

resource "aws_elasticache_replication_group" "prod_redis" {
  replication_group_id       = "prod-redis"
  description                = "Production encrypted Redis cluster"
  node_type                  = "cache.t4g.micro"
  num_cache_clusters         = 2
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
}

resource "aws_opensearch_domain" "prod_search" {
  domain_name = "prod-search"
  encrypt_at_rest {
    enabled = true
  }
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-2-2019-07"
  }
}

resource "aws_instance" "prod_bastion" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.small"

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }
}

resource "aws_launch_template" "prod_asg_lt" {
  name_prefix = "prod-asg-"
  image_id    = "ami-0123456789abcdef0"

  metadata_options {
    http_tokens = "required"
  }
}
