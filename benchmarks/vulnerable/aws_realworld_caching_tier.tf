# Source: Real-World AWS Caching Tier Anti-Patterns (Trivy / Checkov Corpus)

resource "aws_elasticache_replication_group" "session_redis" {
  replication_group_id       = "session-redis"
  description                = "Session cache"
  node_type                  = "cache.t3.micro"
  num_cache_clusters         = 2
  at_rest_encryption_enabled = false
  transit_encryption_enabled = false
}

resource "aws_security_group" "cache_public_sg" {
  name = "cache-public-sg"
  ingress {
    from_port   = 11211
    to_port     = 11211
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
