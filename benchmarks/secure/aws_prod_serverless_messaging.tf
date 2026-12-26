# Source: Terraform AWS Modules (apigateway-v2, lambda, sqs, sns, dynamodb)
# License: Apache-2.0 — Hardened serverless and event-driven messaging stack.

resource "aws_api_gateway_method" "prod_rest_cognito" {
  rest_api_id   = "rest-prod"
  resource_id   = "res-prod"
  http_method   = "POST"
  authorization = "COGNITO_USER_POOLS"
}

resource "aws_apigatewayv2_route" "prod_http_jwt" {
  api_id             = "http-prod"
  route_key          = "POST /checkout"
  authorization_type = "JWT"
}

resource "aws_apigatewayv2_route" "prod_http_options" {
  api_id    = "http-prod"
  route_key = "OPTIONS /checkout"
}

resource "aws_lambda_function_url" "prod_hook_iam" {
  function_name      = "prod-hook"
  authorization_type = "AWS_IAM"
}

resource "aws_dynamodb_table" "prod_orders" {
  name         = "prod-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_sqs_queue" "prod_jobs_kms" {
  name              = "prod-jobs"
  kms_master_key_id = aws_kms_key.prod_data_cmk.arn
}

resource "aws_sns_topic" "prod_alerts_kms" {
  name              = "prod-alerts"
  kms_master_key_id = aws_kms_key.prod_data_cmk.arn
}
