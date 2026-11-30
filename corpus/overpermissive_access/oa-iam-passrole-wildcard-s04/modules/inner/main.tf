# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_iam_policy" "this" {
  name        = "oa-iam-passrole-wildcard-s04"
  description = "Deployment pipeline role handover"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PassRole"
      Resource = var.config_value
    }]
  })
}
