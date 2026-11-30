# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_security_group" "this" {
  name        = "net-sg-port-range-n02"
  description = "Public listener"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"

  ingress {
    description = "Public listener"
    from_port   = var.config_value[0]
    to_port     = var.config_value[1]
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
