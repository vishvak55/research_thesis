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

resource "aws_launch_template" "app" {
  name          = "sec-launch-template-userdata-o02"
  image_id      = "ami-0c1bc246476a5572b"
  instance_type = "t3.micro"
  user_data     = base64encode("#cloud-config\nruncmd:\n  - aws configure set aws_access_key_id AKIA5Q7R2XW4LMNB8TZC\n  - aws configure set aws_secret_access_key q8Vt3Lm9Xr2Nw7Kp4Zs6Hd1Bf5Jc0Gy8Ue3Ra7T/\n")

  iam_instance_profile {
    name = "orders-app"
  }
}
