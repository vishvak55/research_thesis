output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "results_bucket" {
  value = aws_s3_bucket.results.bucket
}

output "pipeline_name" {
  value = aws_codepipeline.bench.name
}
