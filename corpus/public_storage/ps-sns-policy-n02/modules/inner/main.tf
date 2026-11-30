# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_sns_topic" "this" {
  name = "ps-sns-policy-n02"
}

resource "aws_sns_topic_policy" "this" {
  arn = aws_sns_topic.this.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Publish"
      Effect   = "Allow"
      Principal = var.config_value
      Action   = "SNS:Publish"
      Resource = aws_sns_topic.this.arn
    }]
  })
}
