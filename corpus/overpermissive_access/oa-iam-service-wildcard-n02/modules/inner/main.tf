# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_iam_policy" "this" {
  name        = "oa-iam-service-wildcard-n02"
  description = "Reporting access"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = var.config_value
      Resource = "*"
    }]
  })
}
