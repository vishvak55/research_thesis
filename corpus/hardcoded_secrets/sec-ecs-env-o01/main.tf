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

resource "aws_ecs_task_definition" "app" {
  family                   = "sec-ecs-env-o01"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = "arn:aws:iam::111122223333:role/ecsTaskExecutionRole"

  container_definitions = jsonencode([{
    name      = "app"
    image     = "public.ecr.aws/nginx/nginx:1.27"
    essential = true
    environment = [{ name = "AWS_ACCESS_KEY_ID", value = "AKIA5Q7R2XW4LMNB8TZC" }, { name = "AWS_SECRET_ACCESS_KEY", value = "q8Vt3Lm9Xr2Nw7Kp4Zs6Hd1Bf5Jc0Gy8Ue3Ra7T/" }]
  }])
}
