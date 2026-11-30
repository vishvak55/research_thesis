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

resource "aws_instance" "app" {
  ami                  = "ami-0c1bc246476a5572b"
  instance_type        = "t3.micro"
  iam_instance_profile = "orders-app"
  user_data            = "#!/bin/bash\naws configure set aws_access_key_id AKIA5Q7R2XW4LMNB8TZC\naws configure set aws_secret_access_key q8Vt3Lm9Xr2Nw7Kp4Zs6Hd1Bf5Jc0Gy8Ue3Ra7T/\n/opt/orders/bin/start\n"

  tags = {
    Name = "sec-ec2-userdata-o02"
  }
}
