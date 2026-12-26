# Source: Real-World AWS Serverless API Reference Anti-Patterns (Trivy / Checkov Corpus)

resource "aws_api_gateway_method" "orders_post" {
  rest_api_id   = "rest-orders"
  resource_id   = "res-orders"
  http_method   = "POST"
  authorization = "NONE"
}

resource "aws_apigatewayv2_route" "v2_payments" {
  api_id             = "http-api-orders"
  route_key          = "POST /payments"
  authorization_type = "NONE"
}

resource "aws_api_gateway_domain_name" "legacy_api_domain" {
  domain_name     = "api-legacy.example.com"
  security_policy = "TLS_1_0"
}

resource "aws_lambda_function_url" "webhook_ingest" {
  function_name      = "webhook-ingest"
  authorization_type = "NONE"
}

resource "aws_dynamodb_table" "sessions_table" {
  name         = "sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "session_id"
}
