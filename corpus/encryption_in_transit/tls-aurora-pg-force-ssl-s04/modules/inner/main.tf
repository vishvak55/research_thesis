# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_rds_cluster_parameter_group" "this" {
  name   = "tls-aurora-pg-force-ssl-s04-params"
  family = "aurora-postgresql16"

  parameter {
    name  = "rds.force_ssl"
    value = var.config_value
  }

  parameter {
    name  = "timezone"
    value = "UTC"
  }
}

resource "aws_rds_cluster" "this" {
  cluster_identifier              = "tls-aurora-pg-force-ssl-s04"
  engine                          = "aurora-postgresql"
  engine_version                  = "16.15"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.this.name
}

resource "aws_rds_cluster_instance" "this" {
  identifier         = "tls-aurora-pg-force-ssl-s04-1"
  cluster_identifier = aws_rds_cluster.this.id
  instance_class     = "db.r6g.large"
  engine             = aws_rds_cluster.this.engine
  engine_version     = aws_rds_cluster.this.engine_version
}
