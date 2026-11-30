# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_security_group" "this" {
  name        = "net-sg-db-port-n02"
  description = "Service listener"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_vpc_security_group_ingress_rule" "listener" {
  security_group_id = aws_security_group.this.id
  description       = "Listener"
  ip_protocol       = "tcp"
  from_port         = var.config_value
  to_port           = var.config_value
  cidr_ipv4         = "0.0.0.0/0"
}
