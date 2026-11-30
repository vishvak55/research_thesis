package terraform.public_storage

import data.terraform.helpers as h
import rego.v1

# Data stores whose contents anyone can reach.

_public_acls := {"public-read", "public-read-write", "authenticated-read"}

_acl_types := {"aws_s3_bucket_acl", "aws_s3_bucket", "aws_s3_object", "aws_s3_bucket_object"}

# Canned ACL that grants AllUsers or AuthenticatedUsers.
deny contains msg if {
	some t in _acl_types
	some name, r in h.res(t)
	acl := object.get(r, "acl", "")
	acl in _public_acls
	msg := sprintf("public_storage: %s[%s] acl=%s", [t, name, acl])
}

# Explicit grant to the AllUsers or AuthenticatedUsers group.
deny contains msg if {
	some t in _acl_types
	some name, r in h.res(t)
	some v in h.leaves(r)
	is_string(v)
	regex.match(`acs\.amazonaws\.com/groups/global/(AllUsers|AuthenticatedUsers)`, v)
	msg := sprintf("public_storage: %s[%s] grant to %s", [t, name, v])
}

# S3 Block Public Access: every flag defaults to false in the provider.
_pab_flags := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

deny contains msg if {
	some t in {"aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"}
	some name, r in h.res(t)
	some flag in _pab_flags
	h.off(r, flag)
	msg := sprintf("public_storage: %s[%s] %s not enabled", [t, name, flag])
}

# Access point block settings default to true; deny only a literal false.
deny contains msg if {
	some name, r in h.res("aws_s3_access_point")
	some cfg in h.blocks(object.get(r, "public_access_block_configuration", []))
	some flag in _pab_flags
	h.is_false(object.get(cfg, flag, true))
	msg := sprintf("public_storage: aws_s3_access_point[%s] %s=false", [name, flag])
}

# Resource policies on data stores: Allow for any principal without a fixed-value condition.
_policy_args := {
	"aws_s3_bucket_policy": "policy",
	"aws_s3_bucket": "policy",
	"aws_sns_topic_policy": "policy",
	"aws_sns_topic": "policy",
	"aws_sqs_queue_policy": "policy",
	"aws_sqs_queue": "policy",
	"aws_efs_file_system_policy": "policy",
	"aws_ecr_repository_policy": "policy",
	"aws_dynamodb_resource_policy": "policy",
	"aws_secretsmanager_secret_policy": "policy",
	"aws_secretsmanager_secret": "policy",
	"aws_glacier_vault": "access_policy",
	"aws_backup_vault_policy": "policy",
	"aws_opensearch_domain": "access_policies",
	"aws_opensearch_domain_policy": "access_policies",
	"aws_elasticsearch_domain": "access_policies",
	"aws_elasticsearch_domain_policy": "access_policies",
}

_policy_value(t, r) := v if {
	v := r[_policy_args[t]]
	not _in_vpc(t, r)
}

# An OpenSearch domain inside a VPC is not reachable from the internet.
_in_vpc(t, r) if {
	t in {"aws_opensearch_domain", "aws_elasticsearch_domain"}
	h.has(r, "vpc_options")
}

deny contains msg if {
	some t, _ in _policy_args
	some name, r in h.res(t)
	v := _policy_value(t, r)
	some st in h.policy_statements(v)
	h.public_statement(st)
	msg := sprintf("public_storage: %s[%s] policy allows any principal", [t, name])
}

deny contains msg if {
	some t, _ in _policy_args
	some name, r in h.res(t)
	v := _policy_value(t, r)
	h.unparsed_public(v)
	msg := sprintf("public_storage: %s[%s] policy allows any principal", [t, name])
}

# Databases set publicly accessible (literal true; provider defaults vary).
_db_types := {
	"aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster",
	"aws_redshiftserverless_workgroup", "aws_dms_replication_instance",
	"aws_neptune_cluster_instance", "aws_docdb_cluster_instance",
}

deny contains msg if {
	some t in _db_types
	some name, r in h.res(t)
	h.is_true(object.get(r, "publicly_accessible", false))
	msg := sprintf("public_storage: %s[%s] publicly_accessible", [t, name])
}

# AMI or snapshot shared with everyone.
deny contains msg if {
	some name, r in h.res("aws_ami_launch_permission")
	object.get(r, "group", "") == "all"
	msg := sprintf("public_storage: aws_ami_launch_permission[%s] group=all", [name])
}

deny contains msg if {
	some t in {"aws_db_snapshot", "aws_db_cluster_snapshot", "aws_db_snapshot_copy"}
	some name, r in h.res(t)
	"all" in h.leaves(object.get(r, "shared_accounts", []))
	msg := sprintf("public_storage: %s[%s] shared_accounts=all", [t, name])
}

deny contains msg if {
	some name, r in h.res("aws_snapshot_create_volume_permission")
	object.get(r, "account_id", "") == "all"
	msg := sprintf("public_storage: aws_snapshot_create_volume_permission[%s] account_id=all", [name])
}

# Account-level block for public AMI / EBS snapshot sharing turned off.
deny contains msg if {
	some t in {"aws_ec2_image_block_public_access", "aws_ebs_snapshot_block_public_access"}
	some name, r in h.res(t)
	object.get(r, "state", "") == "unblocked"
	msg := sprintf("public_storage: %s[%s] state=unblocked", [t, name])
}
