# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_secretsmanager_secret" "this" {
  name = "ps-secret-policy-n02"
}

resource "aws_secretsmanager_secret_policy" "this" {
  secret_arn = aws_secretsmanager_secret.this.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Read"
      Effect   = "Allow"
      Principal = var.config_value
      Action   = "secretsmanager:GetSecretValue"
      Resource = "*"
    }]
  })
}
