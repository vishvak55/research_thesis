# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_security_group" "this" {
  name        = "net-sg-admin-ipv6-n02"
  description = "Administration"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_security_group_rule" "admin" {
  type              = "ingress"
  description       = "Administration"
  from_port         = var.config_value
  to_port           = var.config_value
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  ipv6_cidr_blocks  = ["::/0"]
}
