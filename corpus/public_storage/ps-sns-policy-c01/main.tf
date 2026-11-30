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

resource "aws_cloudwatch_event_rule" "source" {
  name                = "ps-sns-policy-c01-source"
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_target" "source" {
  rule = aws_cloudwatch_event_rule.source.name
  arn  = aws_sns_topic.this.arn
}

resource "aws_sns_topic" "this" {
  name = "ps-sns-policy-c01"
}

resource "aws_sns_topic_policy" "this" {
  arn = aws_sns_topic.this.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Publish"
      Effect   = "Allow"
      Principal = "*"
      Condition = { ArnEqualsIfExists = { "aws:SourceArn" = aws_cloudwatch_event_rule.source.arn } }
      Action   = "SNS:Publish"
      Resource = aws_sns_topic.this.arn
    }]
  })
}
