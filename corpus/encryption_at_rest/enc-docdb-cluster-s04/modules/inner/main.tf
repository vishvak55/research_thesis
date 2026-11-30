# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_docdb_cluster" "this" {
  cluster_identifier          = "enc-docdb-cluster-s04"
  engine                      = "docdb"
  master_username             = "docdbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = var.config_value
}
