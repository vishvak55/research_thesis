# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_launch_template" "app" {
  name          = "sec-launch-template-userdata-n02"
  image_id      = "ami-0c1bc246476a5572b"
  instance_type = "t3.micro"
  user_data     = base64encode(var.config_value)

  iam_instance_profile {
    name = "orders-app"
  }
}
