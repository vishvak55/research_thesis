# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

module "inner" {
  source       = "./modules/inner"
  config_value = "https://ci-bot:Kp9vTq2Lm4zR8wXc@bitbucket.org/example-team/orders-api.git"
}
