# Source: Bridgecrew TerraGoat (https://github.com/bridgecrewio/terragoat)
# File: terraform/aws/eks.tf (License: Apache-2.0)
# Attributed real-world vulnerable benchmark sample for CloudGuard.

resource "aws_vpc" "terragoat_eks_vpc" {
  cidr_block = "10.10.0.0/16"
}

resource "aws_subnet" "terragoat_eks_subnet1" {
  vpc_id     = aws_vpc.terragoat_eks_vpc.id
  cidr_block = "10.10.1.0/24"
}

resource "aws_subnet" "terragoat_eks_subnet2" {
  vpc_id     = aws_vpc.terragoat_eks_vpc.id
  cidr_block = "10.10.2.0/24"
}

resource "aws_eks_cluster" "terragoat_eks_cluster" {
  name     = "terragoat-eks-cluster"
  role_arn = "arn:aws:iam::123456789012:role/terragoat-eks-role"

  vpc_config {
    subnet_ids             = [aws_subnet.terragoat_eks_subnet1.id, aws_subnet.terragoat_eks_subnet2.id]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}
