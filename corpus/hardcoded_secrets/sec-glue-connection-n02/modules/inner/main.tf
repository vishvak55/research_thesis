# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_glue_connection" "orders" {
  name                  = "sec-glue-connection-n02"
  connection_type       = "JDBC"
  connection_properties = var.config_value
}
