# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_amplify_app" "web" {
  name                  = "sec-amplify-env-n02"
  environment_variables = var.config_value
}
