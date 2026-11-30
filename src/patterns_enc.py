"""Encryption-at-rest patterns (AWS). See src/common.py for the framework and labelling rule."""

from __future__ import annotations

from .common import OMIT, Pattern

AMI = "ami-0abcdef1234567890"


def _instance(name: str, root: str = "encrypted = true", extra: str = "") -> str:
    return f'''resource "aws_instance" "this" {{
  ami           = "{AMI}"
  instance_type = "t3.micro"

  metadata_options {{
    http_tokens = "required"
  }}

  root_block_device {{
    {root}
  }}

  tags = {{
    Name = "{name}"
  }}
{extra}}}'''


# --- 1. EBS volume restored from a snapshot -------------------------------------------------

def _ebs_volume_compound(form: str, name: str) -> str:
    seed = {"secure": "\n  encrypted         = true", "c01": "\n  encrypted         = false", "c02": ""}[form]
    return f'''{_instance(name)}

resource "aws_ebs_volume" "seed" {{
  availability_zone = aws_instance.this.availability_zone
  size              = 20
  type              = "gp3"{seed}
}}

resource "aws_ebs_snapshot" "seed" {{
  volume_id = aws_ebs_volume.seed.id
}}

resource "aws_ebs_volume" "data" {{
  availability_zone = aws_instance.this.availability_zone
  snapshot_id       = aws_ebs_snapshot.seed.id
  type              = "gp3"
}}

resource "aws_volume_attachment" "data" {{
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.this.id
}}
'''


# --- 2. EC2 data volume defined by a launch template ----------------------------------------

def _ec2_data_volume_compound(form: str, name: str) -> str:
    enc = {"secure": '\n      encrypted   = "true"', "c01": '\n      encrypted   = "false"', "c02": ""}[form]
    return f'''resource "aws_launch_template" "this" {{
  name          = "{name}"
  image_id      = "{AMI}"
  instance_type = "t3.micro"

  metadata_options {{
    http_tokens = "required"
  }}

  block_device_mappings {{
    device_name = "/dev/sdf"

    ebs {{
      volume_size = 20
      volume_type = "gp3"{enc}
    }}
  }}
}}

resource "aws_instance" "this" {{
  launch_template {{
    id      = aws_launch_template.this.id
    version = "$Latest"
  }}

  root_block_device {{
    encrypted = true
  }}

  tags = {{
    Name = "{name}"
  }}
}}
'''


# --- 3. EC2 root volume and EBS encryption by default ---------------------------------------

def _ec2_root_volume_compound(form: str, name: str) -> str:
    if form == "secure":
        default = '''resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

'''
        dep = "\n  depends_on = [aws_ebs_encryption_by_default.this]\n"
    elif form == "c01":
        default = '''resource "aws_ebs_encryption_by_default" "this" {
  enabled    = true
  depends_on = [aws_instance.this]
}

'''
        dep = ""
    else:
        default = '''resource "aws_ebs_encryption_by_default" "this" {
  enabled = false
}

'''
        dep = "\n  depends_on = [aws_ebs_encryption_by_default.this]\n"
    return default + _instance(name, root='volume_type = "gp3"', extra=dep) + "\n"


# --- 4. RDS DB instance restored from a snapshot -------------------------------------------

def _rds_instance_compound(form: str, name: str) -> str:
    enc = {"secure": "\n  storage_encrypted           = true", "c01": "\n  storage_encrypted           = false", "c02": ""}[form]
    return f'''resource "aws_db_instance" "seed" {{
  identifier                  = "{name}-seed"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true{enc}
}}

resource "aws_db_snapshot" "seed" {{
  db_instance_identifier = aws_db_instance.seed.identifier
  db_snapshot_identifier = "{name}-snap"
}}

resource "aws_db_instance" "this" {{
  identifier          = "{name}"
  instance_class      = "db.t3.micro"
  snapshot_identifier = aws_db_snapshot.seed.id
  skip_final_snapshot = true
}}
'''


# --- 5. API Gateway REST API cache ----------------------------------------------------------

_API_BASE = '''resource "aws_api_gateway_rest_api" "this" {
  name = "@N@"
}

resource "aws_api_gateway_resource" "items" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "items"
}

resource "aws_api_gateway_method" "get" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_resource.items.id
  http_method   = "GET"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_integration" "get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.items.id
  http_method = aws_api_gateway_method.get.http_method
  type        = "MOCK"
}

resource "aws_api_gateway_method" "root" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_rest_api.this.root_resource_id
  http_method   = "GET"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_integration" "root" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_rest_api.this.root_resource_id
  http_method = aws_api_gateway_method.root.http_method
  type        = "MOCK"
}

resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  depends_on  = [aws_api_gateway_integration.get, aws_api_gateway_integration.root]
}

resource "aws_api_gateway_stage" "this" {
  rest_api_id           = aws_api_gateway_rest_api.this.id
  deployment_id         = aws_api_gateway_deployment.this.id
  stage_name            = "prod"
  cache_cluster_enabled = true
  cache_cluster_size    = "0.5"
}
'''


def _method_settings(res: str, path: str, encrypted: str) -> str:
    return f'''
resource "aws_api_gateway_method_settings" "{res}" {{
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.this.stage_name
  method_path = "{path}"

  settings {{
    caching_enabled      = true
    cache_data_encrypted = {encrypted}
  }}
}}
'''


def _apigw_cache_compound(form: str, name: str) -> str:
    stage_wide = "false" if form == "c02" else "true"
    items_get = "false" if form == "c01" else "true"
    return (_API_BASE.replace("@N@", name) + _method_settings("all", "*/*", stage_wide)
            + _method_settings("items_get", "items/GET", items_get))


# --- 6-7. DocumentDB and Neptune clusters restored from a snapshot ---------------------------

def _docdb_compound(form: str, name: str) -> str:
    enc = {"secure": "\n  storage_encrypted           = true", "c01": "\n  storage_encrypted           = false", "c02": ""}[form]
    return f'''resource "aws_docdb_cluster" "seed" {{
  cluster_identifier          = "{name}-seed"
  engine                      = "docdb"
  master_username             = "docdbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true{enc}
}}

resource "aws_docdb_cluster_snapshot" "seed" {{
  db_cluster_identifier          = aws_docdb_cluster.seed.id
  db_cluster_snapshot_identifier = "{name}-snap"
}}

resource "aws_docdb_cluster" "this" {{
  cluster_identifier  = "{name}"
  engine              = "docdb"
  snapshot_identifier = aws_docdb_cluster_snapshot.seed.id
  skip_final_snapshot = true
}}
'''


def _neptune_compound(form: str, name: str) -> str:
    enc = {"secure": "\n  storage_encrypted                   = true", "c01": "\n  storage_encrypted                   = false", "c02": ""}[form]
    return f'''resource "aws_neptune_cluster" "seed" {{
  cluster_identifier                  = "{name}-seed"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  skip_final_snapshot                 = true{enc}
}}

resource "aws_neptune_cluster_snapshot" "seed" {{
  db_cluster_identifier          = aws_neptune_cluster.seed.id
  db_cluster_snapshot_identifier = "{name}-snap"
}}

resource "aws_neptune_cluster" "this" {{
  cluster_identifier                  = "{name}"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  snapshot_identifier                 = aws_neptune_cluster_snapshot.seed.id
  skip_final_snapshot                 = true
}}
'''


_SUBNET = "subnet-0123456789abcdef0"


def _encryption_by_default(form: str) -> str:
    """aws_ebs_encryption_by_default as the deciding partner: on in this Region (secure), on only in
    another Region (c01), or turned off (c02)."""
    if form == "c01":
        return """provider "aws" {
  alias  = "other"
  region = "eu-central-1"
}

resource "aws_ebs_encryption_by_default" "this" {
  provider = aws.other
  enabled  = true
}"""
    return f"""resource "aws_ebs_encryption_by_default" "this" {{
  enabled = {"false" if form == "c02" else "true"}
}}"""


_LT_ROOT = '''
  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size = 20
      volume_type = "gp3"
      encrypted   = "true"
    }
  }
'''


def _launch_template(res: str, name: str, device: str, enc: str) -> str:
    """With device /dev/xvda the template sets only the root volume and leaves the AMI and instance type
    to the service (EKS or Batch picks its own public AMI); otherwise it is a full template with an
    encrypted root volume and the given data volume."""
    if device == "/dev/xvda":
        head, root = f'name = "{name}"', ""
    else:
        head = f'name          = "{name}"\n  image_id      = "{AMI}"\n  instance_type = "t3.micro"'
        root = _LT_ROOT
    return f'''resource "aws_launch_template" "{res}" {{
  {head}

  metadata_options {{
    http_tokens = "required"
  }}
{root}
  block_device_mappings {{
    device_name = "{device}"

    ebs {{
      volume_size = 20
      volume_type = "gp3"{enc}
    }}
  }}
}}'''


# --- 8. Auto Scaling group with a per-instance-type launch template override -----------------

_ASG_BODY = _launch_template("this", "@N@", "/dev/sdf", "\n      encrypted   = @V@") + '''

resource "aws_autoscaling_group" "this" {
  name                = "@N@"
  min_size            = 1
  max_size            = 2
  desired_capacity    = 1
  vpc_zone_identifier = ["''' + _SUBNET + '''"]

  launch_template {
    id      = aws_launch_template.this.id
    version = "$Latest"
  }
}
'''


def _asg_compound(form: str, name: str) -> str:
    enc = {"secure": '\n      encrypted   = "true"', "c01": '\n      encrypted   = "false"', "c02": ""}[form]
    return (_launch_template("this", name, "/dev/sdf", '\n      encrypted   = "true"') + "\n\n"
            + _launch_template("amd", f"{name}-amd", "/dev/sdf", enc) + f'''

resource "aws_autoscaling_group" "this" {{
  name                = "{name}"
  min_size            = 1
  max_size            = 2
  desired_capacity    = 1
  vpc_zone_identifier = ["{_SUBNET}"]

  mixed_instances_policy {{
    launch_template {{
      launch_template_specification {{
        launch_template_id = aws_launch_template.this.id
        version            = "$Latest"
      }}

      override {{
        instance_type = "t3a.micro"

        launch_template_specification {{
          launch_template_id = aws_launch_template.amd.id
          version            = "$Latest"
        }}
      }}

      override {{
        instance_type = "t3.micro"
      }}
    }}
  }}
}}
''')


# --- 9. EKS managed node group -----------------------------------------------------------------

_NODEGROUP = '''resource "aws_eks_node_group" "this" {
  cluster_name    = "platform"
  node_group_name = "@N@"
  node_role_arn   = "arn:aws:iam::111122223333:role/EksNodeRole"
  subnet_ids      = ["''' + _SUBNET + '''"]
  instance_types  = ["t3.medium"]
@X@
  scaling_config {
    desired_size = 1
    max_size     = 2
    min_size     = 1
  }
@D@}
'''

_EKS_BODY = (_launch_template("this", "@N@", "/dev/xvda", "\n      encrypted   = @V@") + "\n\n"
             + _NODEGROUP.replace("@X@", '''
  launch_template {
    id      = aws_launch_template.this.id
    version = aws_launch_template.this.latest_version
  }
''').replace("@D@", ""))


def _eks_compound(form: str, name: str) -> str:
    return (_encryption_by_default(form) + "\n\n"
            + _NODEGROUP.replace("@X@", "  disk_size       = 20\n")
            .replace("@D@", "\n  depends_on = [aws_ebs_encryption_by_default.this]\n").replace("@N@", name))


# --- 10. AWS Batch managed compute environment -------------------------------------------------

_BATCH_CE = '''resource "aws_batch_compute_environment" "this" {
  compute_environment_name = "@N@"
  type                     = "MANAGED"
  service_role             = "arn:aws:iam::111122223333:role/AWSBatchServiceRole"

  compute_resources {
    type               = "EC2"
    instance_role      = "arn:aws:iam::111122223333:instance-profile/ecsInstanceRole"
    instance_type      = ["optimal"]
    max_vcpus          = 16
    min_vcpus          = 0
    subnets            = ["''' + _SUBNET + '''"]
    security_group_ids = ["sg-0123456789abcdef0"]
@X@  }
@D@}
'''

_BATCH_BODY = (_launch_template("this", "@N@", "/dev/xvda", "\n      encrypted   = @V@") + "\n\n"
               + _BATCH_CE.replace("@X@", '''
    launch_template {
      launch_template_id = aws_launch_template.this.id
      version            = "$Latest"
    }
''').replace("@D@", ""))


def _batch_compound(form: str, name: str) -> str:
    return (_encryption_by_default(form) + "\n\n"
            + _BATCH_CE.replace("@X@", "").replace("@D@", "\n  depends_on = [aws_ebs_encryption_by_default.this]\n")
            .replace("@N@", name))


EC2_3 = "https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-3"

PATTERNS = [
    Pattern(
        pattern_id="enc-ebs-volume",
        title="Attached EBS volume is not encrypted",
        defect_attribute="aws_ebs_volume.encrypted",
        source=EC2_3,
        body=_instance("@N@") + '''

resource "aws_ebs_volume" "data" {
  availability_zone = aws_instance.this.availability_zone
  size              = 20
  type              = "gp3"
  encrypted         = @V@
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.this.id
}
''',
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_ebs_volume_compound,
        compound_note=(
            "The attached data volume sets no encryption; it is created from aws_ebs_snapshot.seed, so it is "
            "encrypted only when the unattached seed volume is encrypted (secure), not when the seed sets "
            "encrypted = false (c01) or omits it (c02, encryption by default off). AWS: volumes created from "
            "encrypted snapshots are automatically encrypted "
            "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVolume.html ; from an unencrypted "
            "snapshot, encryption parameters must be given unless encryption by default is on "
            "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html ; EC2.3 evaluates attached "
            "volumes only, so the unattached seed is not itself a finding " + EC2_3
        ),
    ),
    Pattern(
        pattern_id="enc-ec2-data-volume",
        title="EC2 instance data volume is not encrypted",
        defect_attribute="aws_instance.ebs_block_device.encrypted",
        source=EC2_3,
        body=_instance("@N@", extra='''
  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 20
    volume_type = "gp3"
    encrypted   = @V@
  }
'''),
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_ec2_data_volume_compound,
        compound_note=(
            "The instance's /dev/sdf data volume comes from the block device mapping in aws_launch_template.this: "
            "encrypted when the template sets encrypted = true (secure), not when it sets false (c01) or omits "
            "it (c02). AWS: launch template values configure the instance and unspecified values take the "
            "default https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html ; new "
            "volumes need encryption parameters unless encryption by default is on "
            "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"
        ),
    ),
    Pattern(
        pattern_id="enc-ec2-root-volume",
        title="EC2 instance root volume is not encrypted",
        defect_attribute="aws_instance.root_block_device.encrypted",
        source=EC2_3,
        body=_instance("@N@", root="volume_size = 20\n    encrypted   = @V@"),
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_ec2_root_volume_compound,
        compound_note=(
            "The root volume sets no encryption; aws_ebs_encryption_by_default decides it. Secure: enabled, and "
            "the instance depends on it, so the volume is created after encryption by default is on; c01: "
            "enabled only after the instance exists (depends_on the instance); c02: present but enabled = false. "
            "AWS: encryption by default encrypts new volumes and has no effect on existing EBS volumes "
            "https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html"
        ),
    ),
    Pattern(
        pattern_id="enc-rds-instance",
        title="RDS DB instance storage is not encrypted",
        defect_attribute="aws_db_instance.storage_encrypted",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-3",
        body='''resource "aws_db_instance" "this" {
  identifier                  = "@N@"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = @V@
}
''',
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_rds_instance_compound,
        compound_note=(
            "aws_db_instance.this sets no encryption; it is restored from aws_db_snapshot.seed, a snapshot of "
            "aws_db_instance.seed, so it is encrypted only when the seed instance is (secure), not when the seed "
            "sets storage_encrypted = false (c01) or omits it (c02, provider default false). AWS (Limitations "
            "section): you can't create an encrypted snapshot of an unencrypted DB instance, and you can't "
            "restore an unencrypted snapshot to an encrypted DB instance; RestoreDBInstanceFromDBSnapshot has "
            "no encryption parameter "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html . The seed is "
            "itself unencrypted in c01/c02 (an unencrypted snapshot needs an unencrypted source)"
        ),
    ),
    Pattern(
        pattern_id="enc-apigw-cache",
        title="API Gateway method cache is not encrypted",
        defect_attribute="aws_api_gateway_method_settings.settings.cache_data_encrypted",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/apigateway-controls.html#apigateway-5",
        body=_API_BASE + _method_settings("items_get", "items/GET", "@V@"),
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt='"false"',
        compound=_apigw_cache_compound,
        compound_note=(
            "Two aws_api_gateway_method_settings combine: */* (stage default for every GET method, here GET / "
            "and GET /items) and an items/GET override. Secure: both cache with encryption; c01: the items/GET "
            "override caches without encryption; c02: the override encrypts items/GET but the */* default "
            "caches GET / without encryption. AWS: the default method-level cache applies to all GET methods "
            "unless a method has an override, and an override can turn cache encryption on or off "
            "https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-caching.html"
        ),
    ),
    Pattern(
        pattern_id="enc-docdb-cluster",
        title="DocumentDB cluster storage is not encrypted",
        defect_attribute="aws_docdb_cluster.storage_encrypted",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/documentdb-controls.html#documentdb-1",
        body='''resource "aws_docdb_cluster" "this" {
  cluster_identifier          = "@N@"
  engine                      = "docdb"
  master_username             = "docdbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = @V@
}
''',
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_docdb_compound,
        compound_note=(
            "aws_docdb_cluster.this sets no encryption; it is restored from aws_docdb_cluster_snapshot.seed of "
            "aws_docdb_cluster.seed, so it is encrypted only when the seed cluster is (secure), not when the seed "
            "sets storage_encrypted = false (c01) or omits it (c02, CLI/API default disabled). AWS: with no "
            "KmsKeyId, a cluster restored from an unencrypted snapshot is not encrypted and one restored from an "
            "encrypted snapshot is encrypted "
            "https://docs.aws.amazon.com/documentdb/latest/developerguide/API_RestoreDBClusterFromSnapshot.html . "
            "The seed is itself unencrypted in c01/c02"
        ),
    ),
    Pattern(
        pattern_id="enc-neptune-cluster",
        title="Neptune cluster storage is not encrypted",
        defect_attribute="aws_neptune_cluster.storage_encrypted",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/neptune-controls.html#neptune-1",
        body='''resource "aws_neptune_cluster" "this" {
  cluster_identifier                  = "@N@"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  skip_final_snapshot                 = true
  storage_encrypted                   = @V@
}
''',
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_neptune_compound,
        compound_note=(
            "aws_neptune_cluster.this sets no encryption; it is restored from aws_neptune_cluster_snapshot.seed "
            "of aws_neptune_cluster.seed, so it is encrypted only when the seed cluster is (secure), not when the "
            "seed sets storage_encrypted = false (c01) or omits it (c02, provider default false). AWS: with no "
            "KmsKeyId, a cluster restored from an unencrypted snapshot is not encrypted and one restored from an "
            "encrypted snapshot is encrypted "
            "https://docs.aws.amazon.com/neptune/latest/apiref/API_RestoreDBClusterFromSnapshot.html . The seed "
            "is itself unencrypted in c01/c02"
        ),
    ),
    Pattern(
        pattern_id="enc-asg-volume",
        title="Auto Scaling group instance data volume is not encrypted",
        defect_attribute="aws_launch_template.block_device_mappings.ebs.encrypted",
        source=EC2_3,
        body=_ASG_BODY,
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_asg_compound,
        compound_note=(
            "The group's mixed instances policy launches t3a.micro (first in priority order) from the override "
            "launch template aws_launch_template.amd, so that template decides the /dev/sdf data volume: "
            "encrypted = true (secure), \"false\" (c01), omitted (c02, encryption by default off), while the "
            "base template is encrypted in all three. AWS: an override can name a different launch template for "
            "an instance type https://docs.aws.amazon.com/autoscaling/ec2/userguide/"
            "ec2-auto-scaling-mixed-instances-groups-launch-template-overrides.html ; new volumes need encryption "
            "parameters unless encryption by default is on "
            "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"
        ),
    ),
    Pattern(
        pattern_id="enc-eks-nodegroup-volume",
        title="EKS managed node group volume is not encrypted",
        defect_attribute="aws_launch_template.block_device_mappings.ebs.encrypted",
        source=EC2_3,
        body=_EKS_BODY,
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_eks_compound,
        compound_note=(
            "The node group uses no launch template, so aws_ebs_encryption_by_default decides its node volumes: "
            "enabled in this Region before the node group (secure), enabled only in another Region through a "
            "provider alias (c01), enabled = false (c02). AWS: to deploy managed nodes with encrypted EBS volumes "
            "without a launch template, encrypt all new EBS volumes in the account "
            "https://docs.aws.amazon.com/eks/latest/userguide/managed-node-groups.html ; encryption by default is a Region-specific setting "
            "https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html"
        ),
    ),
    Pattern(
        pattern_id="enc-batch-compute-volume",
        title="AWS Batch compute environment instance volume is not encrypted",
        defect_attribute="aws_launch_template.block_device_mappings.ebs.encrypted",
        source=EC2_3,
        body=_BATCH_BODY,
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt=OMIT,
        compound=_batch_compound,
        compound_note=(
            "The compute environment uses no launch template, so aws_ebs_encryption_by_default decides the "
            "volumes of the instances Batch launches: enabled in this Region (secure), enabled only in another "
            "Region through a provider alias (c01), enabled = false (c02). AWS: Batch volumes are encrypted "
            "through a launch template with Encrypted = true "
            "https://docs.aws.amazon.com/batch/latest/userguide/launch-templates.html ; otherwise only encryption "
            "by default, a Region-specific setting, encrypts new volumes https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html"
        ),
    ),
]
