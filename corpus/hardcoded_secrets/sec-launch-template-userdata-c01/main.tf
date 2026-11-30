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

resource "aws_ssm_parameter" "src" {
  name  = "/sec-launch-template-userdata-c01/orders/db-credential"
  type  = "SecureString"
  value = "Kp9#vTq2!Lm4zR8w"
}

resource "aws_launch_template" "app" {
  name          = "sec-launch-template-userdata-c01"
  image_id      = "ami-0c1bc246476a5572b"
  instance_type = "t3.micro"
  user_data     = base64encode("#cloud-config\nruncmd:\n  - /opt/orders/bin/start --db-credential '${aws_ssm_parameter.src.value}'\n")

  iam_instance_profile {
    name = "orders-app"
  }
}
