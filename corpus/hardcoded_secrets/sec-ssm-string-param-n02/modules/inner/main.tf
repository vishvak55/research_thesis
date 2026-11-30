# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_ssm_parameter" "db" {
  name  = "/sec-ssm-string-param-n02/orders/database-url"
  type  = "String"
  value = var.config_value
}
