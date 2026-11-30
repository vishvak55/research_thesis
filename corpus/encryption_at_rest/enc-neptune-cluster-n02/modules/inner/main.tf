# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_neptune_cluster" "this" {
  cluster_identifier                  = "enc-neptune-cluster-n02"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  skip_final_snapshot                 = true
  storage_encrypted                   = var.config_value
}
