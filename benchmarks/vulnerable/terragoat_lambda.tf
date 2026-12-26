# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/lambda.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample (example-safe placeholder credentials).

resource "aws_lambda_function" "analysis_lambda" {
  filename      = "lambda_function_payload.zip"
  function_name = "terragoat-analysis-lambda"
  role          = "arn:aws:iam::123456789012:role/terragoat-lambda-role"
  handler       = "index.handler"
  runtime       = "python3.12"

  environment {
    variables = {
      ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
      API_TOKEN  = "FAKE-terragoat-lambda-token-001"
    }
  }
}
