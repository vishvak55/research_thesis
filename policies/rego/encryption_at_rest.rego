package terraform.encryption_at_rest

import data.terraform.helpers as h
import rego.v1

# Stored data not encrypted, or not encrypted with a KMS key. "Absent" denies
# are used only where the provider default for the argument is unencrypted.

# Boolean flag absent or false: type -> argument.
_flag_off := {
	"aws_efs_file_system": "encrypted",
	"aws_docdb_cluster": "storage_encrypted",
	"aws_neptune_cluster": "storage_encrypted",
}

deny contains msg if {
	some t, arg in _flag_off
	some name, r in h.res(t)
	h.off(r, arg)
	msg := sprintf("encryption_at_rest: %s[%s] %s not enabled", [t, name, arg])
}

# EBS volume: unencrypted by default unless account-level default encryption is on
# or the volume is created from a snapshot (inherits its encryption).
_ebs_default_on if {
	some _, r in h.res("aws_ebs_encryption_by_default")
	not h.is_false(object.get(r, "enabled", true))
}

deny contains msg if {
	some name, r in h.res("aws_ebs_volume")
	h.off(r, "encrypted")
	not h.has(r, "snapshot_id")
	not _ebs_default_on
	msg := sprintf("encryption_at_rest: aws_ebs_volume[%s] encrypted not enabled", [name])
}

deny contains msg if {
	some name, r in h.res("aws_ebs_encryption_by_default")
	h.is_false(object.get(r, "enabled", true))
	msg := sprintf("encryption_at_rest: aws_ebs_encryption_by_default[%s] enabled=false", [name])
}

# EC2 instance volumes: the root volume is unencrypted unless set (or the account default is on).
deny contains msg if {
	some name, r in h.res("aws_instance")
	not _ebs_default_on
	count(h.blocks(object.get(r, "root_block_device", []))) == 0
	msg := sprintf("encryption_at_rest: aws_instance[%s] root volume encryption not set", [name])
}

deny contains msg if {
	some t in {"aws_instance", "aws_launch_configuration"}
	some name, r in h.res(t)
	not _ebs_default_on
	some dev in {"root_block_device", "ebs_block_device"}
	some b in h.blocks(object.get(r, dev, []))
	h.off(b, "encrypted")
	not h.has(b, "snapshot_id")
	msg := sprintf("encryption_at_rest: %s[%s] %s not encrypted", [t, name, dev])
}

# Launch template EBS mapping: as for instance volumes, unencrypted unless set.
deny contains msg if {
	some name, r in h.res("aws_launch_template")
	not _ebs_default_on
	some m in h.blocks(object.get(r, "block_device_mappings", []))
	some e in h.blocks(object.get(m, "ebs", []))
	h.off(e, "encrypted")
	not h.has(e, "snapshot_id")
	msg := sprintf("encryption_at_rest: aws_launch_template[%s] block device encrypted not enabled", [name])
}

# RDS instance: unencrypted by default; replicas and snapshot restores inherit.
deny contains msg if {
	some name, r in h.res("aws_db_instance")
	h.off(r, "storage_encrypted")
	not h.has(r, "replicate_source_db")
	not h.has(r, "snapshot_identifier")
	msg := sprintf("encryption_at_rest: aws_db_instance[%s] storage_encrypted not enabled", [name])
}

# Aurora cluster: default false for provisioned clusters, true for serverless v1.
deny contains msg if {
	some name, r in h.res("aws_rds_cluster")
	h.off(r, "storage_encrypted")
	object.get(r, "engine_mode", "provisioned") != "serverless"
	not h.has(r, "replication_source_identifier")
	not h.has(r, "snapshot_identifier")
	msg := sprintf("encryption_at_rest: aws_rds_cluster[%s] storage_encrypted not enabled", [name])
}

# Redshift: AWS encrypts new clusters by default, so only a literal false is denied.
deny contains msg if {
	some name, r in h.res("aws_redshift_cluster")
	h.is_false(object.get(r, "encrypted", true))
	msg := sprintf("encryption_at_rest: aws_redshift_cluster[%s] encrypted=false", [name])
}

# ElastiCache replication group: at-rest encryption defaults to false (true for valkey).
deny contains msg if {
	some name, r in h.res("aws_elasticache_replication_group")
	h.off(r, "at_rest_encryption_enabled")
	object.get(r, "engine", "redis") != "valkey"
	msg := sprintf("encryption_at_rest: aws_elasticache_replication_group[%s] at_rest_encryption_enabled not enabled", [name])
}

# DynamoDB / DAX: server-side encryption with a KMS key not enabled.
deny contains msg if {
	some t in {"aws_dynamodb_table", "aws_dax_cluster"}
	some name, r in h.res(t)
	not _sse_enabled(r)
	not _sse_unknown(r)
	msg := sprintf("encryption_at_rest: %s[%s] server_side_encryption not enabled", [t, name])
}

_sse_enabled(r) if {
	some b in h.blocks(object.get(r, "server_side_encryption", []))
	h.is_true(object.get(b, "enabled", false))
}

_sse_unknown(r) if {
	some b in h.blocks(object.get(r, "server_side_encryption", []))
	h.is_ref(object.get(b, "enabled", false))
}

# Kinesis Data Firehose: SSE off by default; not available with a Kinesis stream source.
deny contains msg if {
	some name, r in h.res("aws_kinesis_firehose_delivery_stream")
	not h.has(r, "kinesis_source_configuration")
	not _sse_enabled(r)
	not _sse_unknown(r)
	msg := sprintf("encryption_at_rest: aws_kinesis_firehose_delivery_stream[%s] server_side_encryption not enabled", [name])
}

# Kinesis stream: encryption_type defaults to NONE.
deny contains msg if {
	some name, r in h.res("aws_kinesis_stream")
	object.get(r, "encryption_type", "NONE") == "NONE"
	msg := sprintf("encryption_at_rest: aws_kinesis_stream[%s] encryption_type NONE", [name])
}

# SNS topic and CloudWatch log group: no KMS key set.
_kms_arg := {
	"aws_sns_topic": "kms_master_key_id",
	"aws_cloudwatch_log_group": "kms_key_id",
}

deny contains msg if {
	some t, arg in _kms_arg
	some name, r in h.res(t)
	h.unset(r, arg)
	msg := sprintf("encryption_at_rest: %s[%s] %s not set", [t, name, arg])
}

# SQS: SSE-SQS is on by default; deny an explicit opt-out without a KMS key.
deny contains msg if {
	some name, r in h.res("aws_sqs_queue")
	h.is_false(object.get(r, "sqs_managed_sse_enabled", true))
	h.unset(r, "kms_master_key_id")
	msg := sprintf("encryption_at_rest: aws_sqs_queue[%s] SSE disabled", [name])
}

# OpenSearch / Elasticsearch: encrypt_at_rest defaults to disabled.
deny contains msg if {
	some t in {"aws_opensearch_domain", "aws_elasticsearch_domain"}
	some name, r in h.res(t)
	not _enc_at_rest_on_or_unknown(r)
	msg := sprintf("encryption_at_rest: %s[%s] encrypt_at_rest not enabled", [t, name])
}

_enc_at_rest_on_or_unknown(r) if {
	some b in h.blocks(object.get(r, "encrypt_at_rest", []))
	not h.is_false(object.get(b, "enabled", false))
	h.has(b, "enabled")
}

# Glue Data Catalog encryption disabled.
deny contains msg if {
	some name, r in h.res("aws_glue_data_catalog_encryption_settings")
	walk(r, [p, v])
	p[count(p) - 1] == "catalog_encryption_mode"
	v == "DISABLED"
	msg := sprintf("encryption_at_rest: aws_glue_data_catalog_encryption_settings[%s] DISABLED", [name])
}
