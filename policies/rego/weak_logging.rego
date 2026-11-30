package terraform.weak_logging

import data.terraform.helpers as h
import rego.v1

# Logging or monitoring disabled, incomplete or too short-lived.

# CloudTrail: single-region (default), no log file validation (default), logging or global events off.
deny contains msg if {
	some name, r in h.res("aws_cloudtrail")
	some arg in {"is_multi_region_trail", "enable_log_file_validation"}
	h.off(r, arg)
	msg := sprintf("weak_logging: aws_cloudtrail[%s] %s not enabled", [name, arg])
}

deny contains msg if {
	some name, r in h.res("aws_cloudtrail")
	some arg in {"enable_logging", "include_global_service_events"}
	h.is_false(object.get(r, arg, true))
	msg := sprintf("weak_logging: aws_cloudtrail[%s] %s=false", [name, arg])
}

# VPC without a flow log.
deny contains msg if {
	some name, _ in h.res("aws_vpc")
	not _has_flow_log(name)
	msg := sprintf("weak_logging: aws_vpc[%s] has no aws_flow_log", [name])
}

_has_flow_log(name) if {
	some _, f in h.res("aws_flow_log")
	h.refers_to(object.get(f, "vpc_id", ""), "aws_vpc", name)
}

_has_flow_log(_) if {
	some _, f in h.res("aws_flow_log")
	h.unknown_target(object.get(f, "vpc_id", ""), "aws_vpc")
}

# S3 bucket without server access logging. Buckets that receive logs from
# another service in the module (log targets) are not required to log.
deny contains msg if {
	some name, b in h.res("aws_s3_bucket")
	not h.has(b, "logging")
	not _bucket_logged(name, b)
	not _log_target(name)
	msg := sprintf("weak_logging: aws_s3_bucket[%s] has no server access logging", [name])
}

_bucket_logged(name, _) if {
	some _, l in h.res("aws_s3_bucket_logging")
	h.refers_to(object.get(l, "bucket", ""), "aws_s3_bucket", name)
}

_bucket_logged(_, b) if {
	some _, l in h.res("aws_s3_bucket_logging")
	lit := object.get(b, "bucket", "")
	lit != ""
	not h.is_ref(lit)
	object.get(l, "bucket", "") == lit
}

_bucket_logged(_, _) if {
	some _, l in h.res("aws_s3_bucket_logging")
	h.unknown_target(object.get(l, "bucket", ""), "aws_s3_bucket")
}

_log_dest_types := {
	"aws_cloudtrail", "aws_flow_log", "aws_lb", "aws_alb", "aws_elb",
	"aws_cloudfront_distribution", "aws_config_delivery_channel",
	"aws_wafv2_web_acl_logging_configuration",
}

_log_target(name) if {
	some _, l in h.res("aws_s3_bucket_logging")
	h.refers_to(object.get(l, "target_bucket", ""), "aws_s3_bucket", name)
}

_log_target(name) if {
	some t in _log_dest_types
	some _, r in h.res(t)
	some v in h.leaves(r)
	h.refers_to(v, "aws_s3_bucket", name)
}

# Application/network load balancer access logs: off by default, even with a bucket.
deny contains msg if {
	some t in {"aws_lb", "aws_alb"}
	some name, r in h.res(t)
	object.get(r, "load_balancer_type", "application") != "gateway"
	not _lb_logs_on_or_unknown(r)
	msg := sprintf("weak_logging: %s[%s] access_logs not enabled", [t, name])
}

_lb_logs_on_or_unknown(r) if {
	some a in h.blocks(object.get(r, "access_logs", []))
	h.has(a, "enabled")
	not h.is_false(a.enabled)
}

# Classic load balancer: no access_logs block, or enabled=false.
deny contains msg if {
	some name, r in h.res("aws_elb")
	count(h.blocks(object.get(r, "access_logs", []))) == 0
	msg := sprintf("weak_logging: aws_elb[%s] has no access_logs", [name])
}

deny contains msg if {
	some name, r in h.res("aws_elb")
	some a in h.blocks(object.get(r, "access_logs", []))
	h.is_false(object.get(a, "enabled", true))
	msg := sprintf("weak_logging: aws_elb[%s] access_logs disabled", [name])
}

# API Gateway stages without access logging; execution logging switched off.
deny contains msg if {
	some t in {"aws_api_gateway_stage", "aws_apigatewayv2_stage"}
	some name, r in h.res(t)
	count(h.blocks(object.get(r, "access_log_settings", []))) == 0
	msg := sprintf("weak_logging: %s[%s] has no access_log_settings", [t, name])
}

deny contains msg if {
	some name, r in h.res("aws_api_gateway_method_settings")
	some s in h.blocks(object.get(r, "settings", []))
	object.get(s, "logging_level", "OFF") == "OFF" # absent: the AWS default is OFF
	msg := sprintf("weak_logging: aws_api_gateway_method_settings[%s] logging_level=OFF", [name])
}

# CloudFront distribution without standard logs (legacy logging_config or log delivery).
deny contains msg if {
	some name, r in h.res("aws_cloudfront_distribution")
	count(h.blocks(object.get(r, "logging_config", []))) == 0
	not h.has_resource("aws_cloudwatch_log_delivery_source")
	msg := sprintf("weak_logging: aws_cloudfront_distribution[%s] has no logging_config", [name])
}

# RDS / Aurora without CloudWatch log exports.
deny contains msg if {
	some t in {"aws_db_instance", "aws_rds_cluster"}
	some name, r in h.res(t)
	not h.any_ref(object.get(r, "enabled_cloudwatch_logs_exports", []))
	count(h.leaves(object.get(r, "enabled_cloudwatch_logs_exports", []))) == 0
	msg := sprintf("weak_logging: %s[%s] no enabled_cloudwatch_logs_exports", [t, name])
}

# EKS control plane: no log types, or the audit log missing.
deny contains msg if {
	some name, r in h.res("aws_eks_cluster")
	types := object.get(r, "enabled_cluster_log_types", [])
	not h.any_ref(types)
	not "audit" in h.leaves(types)
	msg := sprintf("weak_logging: aws_eks_cluster[%s] audit control-plane log not enabled", [name])
}

# WAF web ACL without a logging configuration.
deny contains msg if {
	some name, _ in h.res("aws_wafv2_web_acl")
	not h.has_resource("aws_wafv2_web_acl_logging_configuration")
	msg := sprintf("weak_logging: aws_wafv2_web_acl[%s] has no logging configuration", [name])
}

deny contains msg if {
	some t in {"aws_waf_web_acl", "aws_wafregional_web_acl"}
	some name, r in h.res(t)
	count(h.blocks(object.get(r, "logging_configuration", []))) == 0
	msg := sprintf("weak_logging: %s[%s] has no logging_configuration", [t, name])
}

# CloudWatch log retention shorter than one year (AWS FSBP CloudWatch.16 default:
# 365 days). Absent or 0 means the logs never expire.
deny contains msg if {
	some name, r in h.res("aws_cloudwatch_log_group")
	days := h.num(object.get(r, "retention_in_days", 0))
	days > 0
	days < 365
	msg := sprintf("weak_logging: aws_cloudwatch_log_group[%s] retention_in_days=%v", [name, days])
}

# Redshift audit logging off (no logging block / aws_redshift_logging, or enable=false).
deny contains msg if {
	some name, r in h.res("aws_redshift_cluster")
	not _redshift_logged(name, r)
	msg := sprintf("weak_logging: aws_redshift_cluster[%s] audit logging not enabled", [name])
}

_redshift_logged(_, r) if {
	some l in h.blocks(object.get(r, "logging", []))
	h.has(l, "enable")
	not h.is_false(l.enable)
}

_redshift_logged(_, _) if h.has_resource("aws_redshift_logging")

# MSK broker logs absent or disabled.
deny contains msg if {
	some name, r in h.res("aws_msk_cluster")
	count(h.blocks(object.get(r, "logging_info", []))) == 0
	msg := sprintf("weak_logging: aws_msk_cluster[%s] has no logging_info", [name])
}

deny contains msg if {
	some name, r in h.res("aws_msk_cluster")
	some li in h.blocks(object.get(r, "logging_info", []))
	walk(li, [p, v])
	p[count(p) - 1] == "enabled"
	h.is_false(v)
	msg := sprintf("weak_logging: aws_msk_cluster[%s] broker log destination disabled", [name])
}

# Monitoring services switched off.
deny contains msg if {
	some name, r in h.res("aws_config_configuration_recorder_status")
	h.is_false(object.get(r, "is_enabled", true))
	msg := sprintf("weak_logging: aws_config_configuration_recorder_status[%s] is_enabled=false", [name])
}

deny contains msg if {
	some name, r in h.res("aws_guardduty_detector")
	h.is_false(object.get(r, "enable", true))
	msg := sprintf("weak_logging: aws_guardduty_detector[%s] enable=false", [name])
}
