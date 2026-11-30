# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_s3_bucket" "this" {
  bucket = "ps-s3-object-acl-n02"
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_object" "this" {
  bucket     = aws_s3_bucket.this.id
  key        = "reports/summary.csv"
  content    = "id,total\n1,10\n"
  acl        = var.config_value
  depends_on = [aws_s3_bucket_ownership_controls.this]
}
