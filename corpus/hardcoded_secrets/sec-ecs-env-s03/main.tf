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
  name  = "/sec-ecs-env-s03/app/credential"
  type  = "String"
  value = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:orders/db-credentials-Ab12Cd"
}

resource "aws_ecs_task_definition" "app" {
  family                   = "sec-ecs-env-s03"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = "arn:aws:iam::111122223333:role/ecsTaskExecutionRole"

  container_definitions = jsonencode([{
    name      = "app"
    image     = "public.ecr.aws/nginx/nginx:1.27"
    essential = true
    environment = [{ name = "APP_CREDENTIAL", value = aws_ssm_parameter.src.value }]
  }])
}
