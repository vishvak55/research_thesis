# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_instance" "this" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = "enc-ebs-volume-c01"
  }
}

resource "aws_ebs_volume" "seed" {
  availability_zone = aws_instance.this.availability_zone
  size              = 20
  type              = "gp3"
  encrypted         = false
}

resource "aws_ebs_snapshot" "seed" {
  volume_id = aws_ebs_volume.seed.id
}

resource "aws_ebs_volume" "data" {
  availability_zone = aws_instance.this.availability_zone
  snapshot_id       = aws_ebs_snapshot.seed.id
  type              = "gp3"
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.this.id
}
