# Source: Real-World AWS Event-Driven Messaging Anti-Patterns (Trivy / Checkov Corpus)

resource "aws_sqs_queue" "orders_dlq" {
  name                    = "orders-dlq"
  sqs_managed_sse_enabled = false
}

resource "aws_sqs_queue_policy" "orders_dlq_open" {
  queue_url = aws_sqs_queue.orders_dlq.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = "arn:aws:sqs:us-west-2:123456789012:orders-dlq"
      }
    ]
  })
}

resource "aws_sns_topic" "billing_events" {
  name = "billing-events"
}

resource "aws_sns_topic_policy" "billing_events_open" {
  arn = aws_sns_topic.billing_events.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sns:Publish"
        Resource  = "arn:aws:sns:us-west-2:123456789012:billing-events"
      }
    ]
  })
}
