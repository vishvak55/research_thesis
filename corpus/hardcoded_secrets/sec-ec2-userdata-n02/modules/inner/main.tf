# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_instance" "app" {
  ami                  = "ami-0c1bc246476a5572b"
  instance_type        = "t3.micro"
  iam_instance_profile = "orders-app"
  user_data            = var.config_value

  tags = {
    Name = "sec-ec2-userdata-n02"
  }
}
