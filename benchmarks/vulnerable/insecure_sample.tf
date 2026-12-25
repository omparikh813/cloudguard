# INTENTIONALLY INSECURE. Scanner test data only. Do not apply to a real account.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-west-2"
}

variable "ami_id" {
  type    = string
  default = "ami-00000000000000000"
}

data "aws_availability_zones" "available" {
  state = "available"
}

# ---------- Network ----------
# MISTAKE 2: the VPC has no aws_flow_log resource
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "web" {
  name   = "sample-web"
  vpc_id = aws_vpc.main.id

  # MISTAKE 1: SSH and RDP open to the internet
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
}

# ---------- EC2 ----------
resource "aws_instance" "web" {
  ami                    = var.ami_id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public[0].id
  vpc_security_group_ids = [aws_security_group.web.id]

  # MISTAKE 3: IMDSv1 allowed
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  # MISTAKE 4: unencrypted EBS volume
  root_block_device {
    encrypted = false
  }
}

# ---------- S3 ----------
# MISTAKE 6: no versioning or access logging
resource "aws_s3_bucket" "data" {
  bucket_prefix = "sample-data-"
}

# MISTAKE 5: public access block disabled
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# ---------- IAM ----------
data "aws_iam_policy_document" "assume" {
  for_each = toset(["lambda.amazonaws.com", "eks.amazonaws.com", "ecs-tasks.amazonaws.com"])
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = [each.key]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name_prefix        = "sample-lambda-"
  assume_role_policy = data.aws_iam_policy_document.assume["lambda.amazonaws.com"].json
}

# MISTAKE 7: wildcard actions and resources
resource "aws_iam_role_policy" "lambda_admin" {
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "eks" {
  name_prefix        = "sample-eks-"
  assume_role_policy = data.aws_iam_policy_document.assume["eks.amazonaws.com"].json
}

resource "aws_iam_role_policy_attachment" "eks" {
  role       = aws_iam_role.eks.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_iam_role" "ecs" {
  name_prefix        = "sample-ecs-"
  assume_role_policy = data.aws_iam_policy_document.assume["ecs-tasks.amazonaws.com"].json
}

# ---------- RDS ----------
resource "aws_db_subnet_group" "main" {
  name       = "sample-db"
  subnet_ids = aws_subnet.public[*].id
}

resource "aws_db_instance" "main" {
  identifier                  = "sample-db"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.main.name
  skip_final_snapshot         = true

  # MISTAKE 8: publicly accessible
  publicly_accessible = true

  # MISTAKE 9: unencrypted, no backups
  storage_encrypted       = false
  backup_retention_period = 0
}

# ---------- Lambda ----------
resource "aws_lambda_function" "api" {
  function_name = "sample-api"
  role          = aws_iam_role.lambda.arn
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "lambda.zip"

  # MISTAKE 10: secret in environment variables (FAKE value)
  environment {
    variables = {
      DB_PASSWORD = "FAKE-password-for-scanner-test"
    }
  }
}

# ---------- API Gateway ----------
resource "aws_api_gateway_rest_api" "main" {
  name = "sample-api"
}

resource "aws_api_gateway_resource" "items" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  parent_id   = aws_api_gateway_rest_api.main.root_resource_id
  path_part   = "items"
}

# MISTAKE 11: no authorization
resource "aws_api_gateway_method" "items" {
  rest_api_id   = aws_api_gateway_rest_api.main.id
  resource_id   = aws_api_gateway_resource.items.id
  http_method   = "ANY"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "items" {
  rest_api_id             = aws_api_gateway_rest_api.main.id
  resource_id             = aws_api_gateway_resource.items.id
  http_method             = aws_api_gateway_method.items.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.api.invoke_arn
}

# ---------- DynamoDB ----------
resource "aws_dynamodb_table" "items" {
  name         = "sample-items"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  # MISTAKE 12: point-in-time recovery disabled
  point_in_time_recovery {
    enabled = false
  }
}

# ---------- EKS ----------
resource "aws_eks_cluster" "main" {
  name     = "sample-eks"
  role_arn = aws_iam_role.eks.arn

  # MISTAKE 13: public API endpoint open to everyone
  vpc_config {
    subnet_ids             = aws_subnet.public[*].id
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }

  depends_on = [aws_iam_role_policy_attachment.eks]
}

# ---------- ECS ----------
resource "aws_ecs_cluster" "main" {
  name = "sample-ecs"
}

resource "aws_ecs_task_definition" "web" {
  family                   = "sample-web"
  requires_compatibilities = ["EC2"]
  task_role_arn            = aws_iam_role.ecs.arn

  # MISTAKE 14: privileged container
  container_definitions = jsonencode([{
    name       = "web"
    image      = "nginx:1.27"
    memory     = 256
    essential  = true
    privileged = true
    portMappings = [{
      containerPort = 80
    }]
  }])
}

# ---------- Load balancer ----------
resource "aws_lb" "web" {
  name               = "sample-alb"
  load_balancer_type = "application"
  security_groups    = [aws_security_group.web.id]
  subnets            = aws_subnet.public[*].id
}

resource "aws_lb_target_group" "web" {
  name     = "sample-web"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.main.id
}

# MISTAKE 15: plain HTTP listener
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}
