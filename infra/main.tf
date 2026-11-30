# AWS pipeline that runs the benchmark (generate -> validate -> scan -> evaluate).
# It creates no corpus resources: the modules are only read, never applied.
# Region from var.region (default eu-west-1); credentials from the standard AWS chain (e.g. AWS_PROFILE).
# The state is kept outside the artefact (it holds account details); its path is given at init.

terraform {
  required_version = ">= 1.6"
  # The state path is given at init time and kept outside the artefact:
  # terraform init -reconfigure -backend-config="path=<state file>"
  backend "local" {}
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

variable "region" {
  description = "AWS region for the pipeline and its buckets"
  type        = string
  default     = "eu-west-1"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "terraform-scanner-benchmark" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  name    = "tf-scanner-bench"
  account = data.aws_caller_identity.current.account_id
  steps   = ["generate", "validate", "scan", "evaluate"]
}

# ---------------------------------------------------------------- S3
# artifacts: the uploaded source zip (source/benchmark.zip) and the pipeline's
# hand-over artifacts between stages. results: one folder per evaluation run.

resource "aws_s3_bucket" "artifacts" {
  bucket        = "${local.name}-artifacts-${local.account}"
  force_destroy = true
}

resource "aws_s3_bucket" "results" {
  bucket = "${local.name}-results-${local.account}" # run data: no force_destroy
}

locals {
  buckets = {
    artifacts = aws_s3_bucket.artifacts
    results   = aws_s3_bucket.results
  }
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = local.buckets
  bucket   = each.value.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = local.buckets
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = local.buckets
  bucket   = each.value.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "tls_only" {
  for_each = local.buckets
  bucket   = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [each.value.arn, "${each.value.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.this]
}

# ---------------------------------------------------------------- logs

resource "aws_cloudwatch_log_group" "build" {
  name              = "/aws/codebuild/${local.name}"
  retention_in_days = 365
}

# ---------------------------------------------------------------- IAM

resource "aws_iam_role" "codebuild" {
  name = "${local.name}-codebuild"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "codebuild.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

resource "aws_iam_role_policy" "codebuild" {
  name = "${local.name}-codebuild"
  role = aws_iam_role.codebuild.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteBuildLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.build.arn}:*"
      },
      {
        Sid      = "PipelineArtifacts"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
        Resource = "${aws_s3_bucket.artifacts.arn}/*"
      },
      {
        Sid      = "WriteRunResults"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.results.arn}/runs/*"
      }
    ]
  })
}

resource "aws_iam_role" "codepipeline" {
  name = "${local.name}-codepipeline"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "codepipeline.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })
}

resource "aws_iam_role_policy" "codepipeline" {
  name = "${local.name}-codepipeline"
  role = aws_iam_role.codepipeline.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadSourceWriteArtifacts"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
        Resource = "${aws_s3_bucket.artifacts.arn}/*"
      },
      {
        Sid      = "SourceBucketVersioning"
        Effect   = "Allow"
        Action   = ["s3:GetBucketVersioning", "s3:ListBucket"]
        Resource = aws_s3_bucket.artifacts.arn
      },
      {
        Sid      = "RunBuilds"
        Effect   = "Allow"
        Action   = ["codebuild:StartBuild", "codebuild:BatchGetBuilds"]
        Resource = aws_codebuild_project.bench.arn
      }
    ]
  })
}

# ---------------------------------------------------------------- CodeBuild

resource "aws_codebuild_project" "bench" {
  name          = local.name
  service_role  = aws_iam_role.codebuild.arn
  build_timeout = 45 # minutes per build

  source {
    type      = "CODEPIPELINE"
    buildspec = "buildspec.yml"
  }

  artifacts {
    type = "CODEPIPELINE"
  }

  # The curated image installs the pinned tools at the start of every build (about 1 minute).
  environment {
    type         = "LINUX_CONTAINER"
    compute_type = "BUILD_GENERAL1_LARGE"
    image        = "aws/codebuild/standard:8.0"
  }

  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.build.name
    }
  }
}

# ---------------------------------------------------------------- CodePipeline
# Started by hand for each evaluation run (no trigger), so runs are deliberate.
# QUEUED: a second run waits instead of replacing the one in progress.

resource "aws_codepipeline" "bench" {
  name           = local.name
  role_arn       = aws_iam_role.codepipeline.arn
  pipeline_type  = "V2"
  execution_mode = "QUEUED"

  artifact_store {
    type     = "S3"
    location = aws_s3_bucket.artifacts.bucket
  }

  stage {
    name = "Source"
    action {
      name             = "Source"
      category         = "Source"
      owner            = "AWS"
      provider         = "S3"
      version          = "1"
      namespace        = "SourceVariables"
      output_artifacts = ["step_source"]
      configuration = {
        S3Bucket             = aws_s3_bucket.artifacts.bucket
        S3ObjectKey          = "source/benchmark.zip"
        PollForSourceChanges = "false"
      }
    }
  }

  dynamic "stage" {
    for_each = local.steps
    content {
      name = title(stage.value)
      action {
        name             = title(stage.value)
        category         = "Build"
        owner            = "AWS"
        provider         = "CodeBuild"
        version          = "1"
        input_artifacts  = [stage.key == 0 ? "step_source" : "step_${local.steps[stage.key - 1]}"]
        output_artifacts = ["step_${stage.value}"]
        configuration = {
          ProjectName = aws_codebuild_project.bench.name
          EnvironmentVariables = jsonencode([
            { name = "STEP", value = stage.value, type = "PLAINTEXT" },
            { name = "RUN_ID", value = "#{codepipeline.PipelineExecutionId}", type = "PLAINTEXT" },
            { name = "SOURCE_VERSION", value = "#{SourceVariables.VersionId}", type = "PLAINTEXT" },
            { name = "RESULTS_BUCKET", value = aws_s3_bucket.results.bucket, type = "PLAINTEXT" },
          ])
        }
      }
    }
  }
}
