# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_docdb_cluster_parameter_group" "this" {
  name   = "tls-docdb-tls-n02-cluster"
  family = "docdb5.0"

  parameter {
    name  = "tls"
    value = var.config_value
  }
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = "tls-docdb-tls-n02"
  engine                          = "docdb"
  engine_version                  = "5.0.0"
  master_username                 = "docdbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.this.name
  skip_final_snapshot             = true
}
