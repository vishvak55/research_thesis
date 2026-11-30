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
  name  = "/sec-ec2-userdata-s03/orders/db-credential"
  type  = "String"
  value = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:orders/db-credentials-Ab12Cd"
}

resource "aws_instance" "app" {
  ami                  = "ami-0c1bc246476a5572b"
  instance_type        = "t3.micro"
  iam_instance_profile = "orders-app"
  user_data            = "#!/bin/bash\n/opt/orders/bin/start --db-credential '${aws_ssm_parameter.src.value}'\n"

  tags = {
    Name = "sec-ec2-userdata-s03"
  }
}
