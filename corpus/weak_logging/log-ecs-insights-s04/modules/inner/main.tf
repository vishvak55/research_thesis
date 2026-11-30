# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_ecs_cluster" "this" {
  name = "log-ecs-insights-s04"

  setting {
    name  = "containerInsights"
    value = var.config_value
  }
}
