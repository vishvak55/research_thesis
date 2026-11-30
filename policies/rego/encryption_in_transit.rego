package terraform.encryption_in_transit

import data.terraform.helpers as h
import rego.v1

# Plaintext or weak TLS between clients, services and data stores.

_lb_listener_types := {"aws_lb_listener", "aws_alb_listener"}

# HTTP listener whose default action is not a redirect to HTTPS.
deny contains msg if {
	some t in _lb_listener_types
	some name, r in h.res(t)
	_plain_http(r)
	not _redirects_to_https(r)
	not _action_unknown(r)
	msg := sprintf("encryption_in_transit: %s[%s] HTTP listener without HTTPS redirect", [t, name])
}

_plain_http(r) if upper(object.get(r, "protocol", "")) == "HTTP"

_plain_http(r) if {
	not h.has(r, "protocol")
	h.num(object.get(r, "port", "")) == 80
}

_redirects_to_https(r) if {
	some a in h.blocks(object.get(r, "default_action", []))
	object.get(a, "type", "") == "redirect"
	some rd in h.blocks(object.get(a, "redirect", []))
	upper(object.get(rd, "protocol", "")) == "HTTPS"
}

_action_unknown(r) if {
	some a in h.blocks(object.get(r, "default_action", []))
	h.any_ref([object.get(a, "type", ""), object.get(a, "redirect", {})])
}

# HTTPS/TLS listener with a policy that allows TLS below 1.2. When ssl_policy is
# absent the provider default is ELBSecurityPolicy-2016-08 (TLS 1.0 allowed).
deny contains msg if {
	some t in _lb_listener_types
	some name, r in h.res(t)
	upper(object.get(r, "protocol", "")) in {"HTTPS", "TLS"}
	pol := object.get(r, "ssl_policy", "ELBSecurityPolicy-2016-08")
	not h.is_ref(pol)
	not regex.match(`(TLS-1-2|FS-1-2|TLS13-1-2|TLS13-1-3)`, pol)
	msg := sprintf("encryption_in_transit: %s[%s] ssl_policy %s allows TLS < 1.2", [t, name, pol])
}

# Classic ELB listener in plaintext HTTP.
deny contains msg if {
	some name, r in h.res("aws_elb")
	some l in h.blocks(object.get(r, "listener", []))
	lower(object.get(l, "lb_protocol", "")) == "http"
	msg := sprintf("encryption_in_transit: aws_elb[%s] HTTP listener", [name])
}

# CloudFront: viewers may use HTTP.
deny contains msg if {
	some name, r in h.res("aws_cloudfront_distribution")
	some key in {"default_cache_behavior", "ordered_cache_behavior"}
	some b in h.blocks(object.get(r, key, []))
	object.get(b, "viewer_protocol_policy", "") == "allow-all"
	msg := sprintf("encryption_in_transit: aws_cloudfront_distribution[%s] %s viewer_protocol_policy=allow-all", [name, key])
}

# CloudFront: custom certificate with a minimum TLS version below 1.2 (provider default TLSv1).
deny contains msg if {
	some name, r in h.res("aws_cloudfront_distribution")
	some vc in h.blocks(object.get(r, "viewer_certificate", []))
	not h.is_true(object.get(vc, "cloudfront_default_certificate", false))
	v := object.get(vc, "minimum_protocol_version", "TLSv1")
	not h.is_ref(v)
	not startswith(v, "TLSv1.2_")
	msg := sprintf("encryption_in_transit: aws_cloudfront_distribution[%s] minimum_protocol_version %s", [name, v])
}

# CloudFront to origin over HTTP or old SSL/TLS.
deny contains msg if {
	some name, r in h.res("aws_cloudfront_distribution")
	some o in h.blocks(object.get(r, "origin", []))
	some c in h.blocks(object.get(o, "custom_origin_config", []))
	object.get(c, "origin_protocol_policy", "") == "http-only"
	msg := sprintf("encryption_in_transit: aws_cloudfront_distribution[%s] origin_protocol_policy=http-only", [name])
}

deny contains msg if {
	some name, r in h.res("aws_cloudfront_distribution")
	some o in h.blocks(object.get(r, "origin", []))
	some c in h.blocks(object.get(o, "custom_origin_config", []))
	some p in h.leaves(object.get(c, "origin_ssl_protocols", []))
	p in {"SSLv3", "TLSv1", "TLSv1.1"}
	msg := sprintf("encryption_in_transit: aws_cloudfront_distribution[%s] origin_ssl_protocols includes %s", [name, p])
}

# S3 bucket without a bucket policy that denies requests where aws:SecureTransport is false.
deny contains msg if {
	some name, b in h.res("aws_s3_bucket")
	not _tls_enforced(name, b)
	not _bucket_policy_unknown(name, b)
	msg := sprintf("encryption_in_transit: aws_s3_bucket[%s] no aws:SecureTransport deny", [name])
}

_bucket_policies(name, b) := array.concat(
	[p | p := b.policy],
	[p | some _, bp in h.res("aws_s3_bucket_policy"); _targets(bp, name, b); p := object.get(bp, "policy", "")],
)

_targets(bp, name, _) if h.refers_to(object.get(bp, "bucket", ""), "aws_s3_bucket", name)

_targets(bp, _, b) if {
	lit := object.get(b, "bucket", "")
	lit != ""
	not h.is_ref(lit)
	object.get(bp, "bucket", "") == lit
}

_tls_enforced(name, b) if {
	some p in _bucket_policies(name, b)
	some st in h.policy_statements(p)
	_secure_transport_deny(st)
}

# The Deny must cover every S3 action; a Deny on single actions leaves the others open.
_secure_transport_deny(st) if {
	st.effect == "Deny"
	_all_s3_actions(st)
	some c in st.conditions
	c.key == "aws:securetransport"
	some v in c.values
	h.is_false(v)
}

_secure_transport_deny(st) if {
	st.effect == "Deny"
	_all_s3_actions(st)
	some c in st.conditions
	c.key == "s3:tlsversion"
}

_all_s3_actions(st) if {
	some a in st.actions
	lower(a) in {"*", "s3:*"}
}

# An action held in an unresolved reference is unknown: no verdict (helpers.rego).
_all_s3_actions(st) if {
	some a in st.actions
	h.is_ref(a)
}

_bucket_policy_unknown(name, b) if {
	some p in _bucket_policies(name, b)
	h.policy_unknown(p)
}

_bucket_policy_unknown(_, _) if {
	some _, bp in h.res("aws_s3_bucket_policy")
	h.unknown_target(object.get(bp, "bucket", ""), "aws_s3_bucket")
}

# ElastiCache: in-transit encryption defaults to false.
deny contains msg if {
	some name, r in h.res("aws_elasticache_replication_group")
	h.off(r, "transit_encryption_enabled")
	msg := sprintf("encryption_in_transit: aws_elasticache_replication_group[%s] transit_encryption_enabled not enabled", [name])
}

deny contains msg if {
	some name, r in h.res("aws_elasticache_cluster")
	h.is_false(object.get(r, "transit_encryption_enabled", true))
	msg := sprintf("encryption_in_transit: aws_elasticache_cluster[%s] transit_encryption_enabled=false", [name])
}

deny contains msg if {
	some name, r in h.res("aws_elasticache_cluster")
	object.get(r, "engine", "") == "memcached"
	not h.has(r, "transit_encryption_enabled")
	msg := sprintf("encryption_in_transit: aws_elasticache_cluster[%s] transit_encryption_enabled not set", [name])
}

deny contains msg if {
	some name, r in h.res("aws_memorydb_cluster")
	h.is_false(object.get(r, "tls_enabled", true))
	msg := sprintf("encryption_in_transit: aws_memorydb_cluster[%s] tls_enabled=false", [name])
}

# MSK: plaintext between clients and brokers, or inside the cluster.
deny contains msg if {
	some name, r in h.res("aws_msk_cluster")
	walk(r, [p, v])
	p[count(p) - 1] == "client_broker"
	v in {"PLAINTEXT", "TLS_PLAINTEXT"}
	msg := sprintf("encryption_in_transit: aws_msk_cluster[%s] client_broker=%s", [name, v])
}

deny contains msg if {
	some name, r in h.res("aws_msk_cluster")
	walk(r, [p, v])
	p[count(p) - 1] == "in_cluster"
	h.is_false(v)
	msg := sprintf("encryption_in_transit: aws_msk_cluster[%s] in_cluster=false", [name])
}

# OpenSearch / Elasticsearch: node-to-node encryption off (default), HTTPS not enforced, TLS 1.0 policy.
_search_types := {"aws_opensearch_domain", "aws_elasticsearch_domain"}

deny contains msg if {
	some t in _search_types
	some name, r in h.res(t)
	not _n2n_on_or_unknown(r)
	msg := sprintf("encryption_in_transit: %s[%s] node_to_node_encryption not enabled", [t, name])
}

_n2n_on_or_unknown(r) if {
	some b in h.blocks(object.get(r, "node_to_node_encryption", []))
	h.has(b, "enabled")
	not h.is_false(b.enabled)
}

deny contains msg if {
	some t in _search_types
	some name, r in h.res(t)
	some o in h.blocks(object.get(r, "domain_endpoint_options", []))
	h.is_false(object.get(o, "enforce_https", true))
	msg := sprintf("encryption_in_transit: %s[%s] enforce_https=false", [t, name])
}

deny contains msg if {
	some t in _search_types
	some name, r in h.res(t)
	some o in h.blocks(object.get(r, "domain_endpoint_options", []))
	object.get(o, "tls_security_policy", "") == "Policy-Min-TLS-1-0-2019-07"
	msg := sprintf("encryption_in_transit: %s[%s] tls_security_policy allows TLS 1.0", [t, name])
}

# DMS endpoint to a database without SSL (provider default ssl_mode = none).
_dms_db_engines := {
	"mysql", "mariadb", "aurora", "aurora-postgresql", "postgres", "oracle",
	"sqlserver", "redshift", "sybase", "db2", "db2-zos", "mongodb", "docdb",
	"azuredb", "azure-sql-managed-instance", "babelfish",
}

deny contains msg if {
	some name, r in h.res("aws_dms_endpoint")
	object.get(r, "ssl_mode", "") == "none"
	msg := sprintf("encryption_in_transit: aws_dms_endpoint[%s] ssl_mode=none", [name])
}

deny contains msg if {
	some name, r in h.res("aws_dms_endpoint")
	not h.has(r, "ssl_mode")
	object.get(r, "engine_name", "") in _dms_db_engines
	msg := sprintf("encryption_in_transit: aws_dms_endpoint[%s] ssl_mode not set", [name])
}

# Database parameter groups that turn SSL enforcement off.
_param_off := {
	"rds.force_ssl": {"0", "false"},
	"require_secure_transport": {"0", "off", "false"},
	"require_ssl": {"false", "0"},
	"tls": {"disabled"},
}

_param_group_types := {
	"aws_db_parameter_group", "aws_rds_cluster_parameter_group",
	"aws_redshift_parameter_group", "aws_docdb_cluster_parameter_group",
}

deny contains msg if {
	some t in _param_group_types
	some name, r in h.res(t)
	some p in h.blocks(object.get(r, "parameter", []))
	vals := _param_off[lower(object.get(p, "name", ""))]
	lower(sprintf("%v", [object.get(p, "value", "")])) in vals
	msg := sprintf("encryption_in_transit: %s[%s] %s=%v", [t, name, p.name, p.value])
}

# MySQL-family parameter group (require_secure_transport defaults to OFF),
# RDS PostgreSQL < 15 group or Aurora PostgreSQL <= 16 group (rds.force_ssl
# defaults to 0) that does not enforce SSL.
_ssl_param(family) := "require_secure_transport" if regex.match(`^(mysql|mariadb|aurora-mysql)`, family)

_ssl_param(family) := "rds.force_ssl" if regex.match(`^postgres(9|10|11|12|13|14)(\.|$)`, family)

_ssl_param(family) := "rds.force_ssl" if regex.match(`^aurora-postgresql(9|10|11|12|13|14|15|16)(\.|$)`, family)

deny contains msg if {
	some t in {"aws_db_parameter_group", "aws_rds_cluster_parameter_group"}
	some name, r in h.res(t)
	fam := object.get(r, "family", "")
	is_string(fam)
	pname := _ssl_param(fam)
	not _sets_param(r, pname)
	msg := sprintf("encryption_in_transit: %s[%s] %s not enforced", [t, name, pname])
}

_sets_param(r, pname) if {
	some p in h.blocks(object.get(r, "parameter", []))
	lower(object.get(p, "name", "")) == pname
}

_sets_param(r, _) if {
	some p in h.blocks(object.get(r, "parameter", []))
	h.is_ref(object.get(p, "name", ""))
}

# API Gateway custom domain allowing TLS 1.0.
deny contains msg if {
	some name, r in h.res("aws_api_gateway_domain_name")
	object.get(r, "security_policy", "") == "TLS_1_0"
	msg := sprintf("encryption_in_transit: aws_api_gateway_domain_name[%s] security_policy=TLS_1_0", [name])
}

deny contains msg if {
	some name, r in h.res("aws_apigatewayv2_domain_name")
	some c in h.blocks(object.get(r, "domain_name_configuration", []))
	object.get(c, "security_policy", "") == "TLS_1_0"
	msg := sprintf("encryption_in_transit: aws_apigatewayv2_domain_name[%s] security_policy=TLS_1_0", [name])
}

# Transfer Family server accepting plain FTP.
deny contains msg if {
	some name, r in h.res("aws_transfer_server")
	"FTP" in h.leaves(object.get(r, "protocols", []))
	msg := sprintf("encryption_in_transit: aws_transfer_server[%s] protocols include FTP", [name])
}
