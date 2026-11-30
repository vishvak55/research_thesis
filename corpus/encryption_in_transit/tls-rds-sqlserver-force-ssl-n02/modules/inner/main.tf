# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_db_parameter_group" "this" {
  name   = "tls-rds-sqlserver-force-ssl-n02-params"
  family = "sqlserver-se-16.0"

  parameter {
    name  = "rds.force_ssl"
    value = var.config_value
  }

  parameter {
    name  = "max degree of parallelism"
    value = "4"
  }
}

resource "aws_db_instance" "this" {
  identifier                  = "tls-rds-sqlserver-force-ssl-n02"
  engine                      = "sqlserver-se"
  engine_version              = "16.00.4295.3.v1"
  instance_class              = "db.m6i.xlarge"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  license_model               = "license-included"
  skip_final_snapshot         = true
  parameter_group_name        = aws_db_parameter_group.this.name
}
