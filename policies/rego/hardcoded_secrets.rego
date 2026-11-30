package terraform.hardcoded_secrets

import data.terraform.helpers as h
import rego.v1

# Credentials written as literal values in the Terraform source.

# Argument, map key or variable name that holds a credential.
_secret_name(k) if {
	is_string(k)
	regex.match(`^(.*[_./:-])?(password|passwords|passwd|passphrase|secret|secret_key|secret_access_key|access_key|auth_token|token|api_key|apikey|private_key|client_secret|secret_string|credentials|connection_string)$`, lower(k))
}

# A literal, non-empty value with no unresolved reference. A jsonencode() of
# literals only (e.g. a secret_string with username and password) counts too.
# ARNs point to a secret store, not a secret.
_literal(v) if {
	is_string(v)
	v != ""
	not h.is_ref(v)
	not startswith(v, "arn:")
}

_literal(v) if {
	j := h.jsonencode_to_json(v)
	not contains(j, "${")
}

_last_key(path) := ks[count(ks) - 1] if {
	ks := [x | some x in path; is_string(x)]
	count(ks) > 0
}

# Sections of the input where a literal credential is a finding.
_scopes := {"resource", "provider", "module", "locals"}

# Metadata or settings whose keys look like credentials but hold none.
_skip_path(path) if {
	some x in path
	x in {"tags", "tags_all", "token_validity_units"}
}

# Credential-named argument or map key with a literal value
# (resource arguments, Lambda environment variables, provider keys, module inputs).
deny contains msg if {
	some s in _scopes
	walk(object.get(input, s, {}), [path, v])
	not is_object(v)
	not is_array(v)
	_secret_name(_last_key(path))
	not _skip_path(path)
	_literal(v)
	msg := sprintf("hardcoded_secrets: %s.%s literal credential", [s, concat(".", [sprintf("%v", [x]) | some x in path])])
}

# name/value pairs (CodeBuild and Beanstalk settings, ECS container environment).
deny contains msg if {
	some s in _scopes
	walk(object.get(input, s, {}), [path, o])
	is_object(o)
	_secret_name(object.get(o, "name", ""))
	_literal(object.get(o, "value", ""))
	msg := sprintf("hardcoded_secrets: %s.%s name/value credential %s", [s, concat(".", [sprintf("%v", [x]) | some x in path]), o.name])
}

# The same two checks inside JSON or jsonencode() strings (container_definitions,
# secret_string with references next to a literal password).
_json_values contains [label, d] if {
	some s in _scopes
	walk(object.get(input, s, {}), [path, v])
	is_string(v)
	some d in h.json_docs(v)
	label := concat(".", [sprintf("%v", [x]) | some x in array.concat([s], path)])
}

deny contains msg if {
	some [label, d] in _json_values
	walk(d, [p, v])
	not is_object(v)
	not is_array(v)
	_secret_name(_last_key(p))
	_literal(v)
	msg := sprintf("hardcoded_secrets: %s contains literal %s", [label, _last_key(p)])
}

deny contains msg if {
	some [label, d] in _json_values
	walk(d, [_, o])
	is_object(o)
	_secret_name(object.get(o, "name", ""))
	_literal(object.get(o, "value", ""))
	msg := sprintf("hardcoded_secrets: %s contains literal %s", [label, o.name])
}

# Variable whose default is a literal credential (credential-named or sensitive).
deny contains msg if {
	some name, v in object.get(input, "variable", {})
	_literal(object.get(v, "default", ""))
	_secret_name(name)
	msg := sprintf("hardcoded_secrets: variable %s has a literal default", [name])
}

deny contains msg if {
	some name, v in object.get(input, "variable", {})
	_literal(object.get(v, "default", ""))
	h.is_true(object.get(v, "sensitive", false))
	not _secret_name(name)
	msg := sprintf("hardcoded_secrets: sensitive variable %s has a literal default", [name])
}

# AWS access key ID anywhere in the source.
deny contains msg if {
	some s in _scopes
	walk(object.get(input, s, {}), [path, v])
	is_string(v)
	regex.match(`(AKIA|ASIA)[A-Z0-9]{16}`, v)
	msg := sprintf("hardcoded_secrets: %s.%s contains an AWS access key ID", [s, concat(".", [sprintf("%v", [x]) | some x in path])])
}

# User data scripts that assign a credential a literal value.
deny contains msg if {
	some t, rs in object.get(input, "resource", {})
	some name, r in rs
	some arg in {"user_data", "user_data_base64"}
	ud := r[arg]
	is_string(ud)
	regex.match(`(?i)(password|passwd|secret|token|api_?key|access_?key)[a-z0-9_]*["']?\s*[=:]\s*["']?[^\s"'$<{]{3,}`, ud)
	msg := sprintf("hardcoded_secrets: %s[%s] %s sets a credential", [t, name, arg])
}

# The same as a command-line flag whose name ends in the credential word, e.g.
# --db-password 'value' (not --db-secret-id or --db-password-parameter, which name a store).
deny contains msg if {
	some t, rs in object.get(input, "resource", {})
	some name, r in rs
	some arg in {"user_data", "user_data_base64"}
	ud := r[arg]
	is_string(ud)
	regex.match(`(?i)--?[a-z0-9_-]*(password|passwd|secret|token|api-?key|access-?key)\s+["']?[^\s"'$<{-][^\s"'$<{]{2,}`, ud)
	msg := sprintf("hardcoded_secrets: %s[%s] %s passes a credential flag", [t, name, arg])
}

# SSM parameter holding a credential as a literal value (any type), or a
# SecureString given a literal value.
deny contains msg if {
	some name, r in h.res("aws_ssm_parameter")
	some arg in {"value", "insecure_value"}
	_literal(object.get(r, arg, ""))
	_ssm_secret(r)
	msg := sprintf("hardcoded_secrets: aws_ssm_parameter[%s] literal %s", [name, arg])
}

_ssm_secret(r) if object.get(r, "type", "") == "SecureString"

_ssm_secret(r) if {
	n := object.get(r, "name", "")
	is_string(n)
	regex.match(`(?i)(password|passwd|secret|token|api[_-]?key|credential|private[_-]?key|access[_-]?key)`, n)
}

# API Gateway API key with a literal value.
deny contains msg if {
	some name, r in h.res("aws_api_gateway_api_key")
	_literal(object.get(r, "value", ""))
	msg := sprintf("hardcoded_secrets: aws_api_gateway_api_key[%s] literal value", [name])
}
