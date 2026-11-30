package terraform.helpers

import rego.v1

# ---------------------------------------------------------------------------
# Value tests. The OPA check reads HCL source with variables unresolved, so any
# string holding "${" (var., local., module., resource attribute or function)
# is unknown: it is never treated as insecure or as secure.
# ---------------------------------------------------------------------------

is_world_cidr(x) if {
	is_string(x)
	x == "0.0.0.0/0"
}

is_world_cidr(x) if {
	is_string(x)
	x == "::/0"
}

is_star(x) if {
	is_string(x)
	x == "*"
}

is_var_ref(x) if {
	is_string(x)
	startswith(x, "var.")
}

is_var_ref(x) if {
	is_string(x)
	startswith(x, "${var.")
}

is_ref(x) if {
	is_string(x)
	contains(x, "${")
}

is_true(x) if x == true

is_true(x) if {
	is_string(x)
	lower(x) == "true"
}

is_false(x) if x == false

is_false(x) if {
	is_string(x)
	lower(x) == "false"
}

is_falsey(x) if x == false

is_falsey(x) if {
	is_string(x)
	x == "false"
}

is_falsey(x) if {
	is_string(x)
	x == ""
}

is_falsey(x) if x == null

is_empty_list(x) if {
	is_array(x)
	count(x) == 0
}

# Argument present with a non-null value.
has(obj, key) if {
	is_object(obj)
	obj[key] != null
}

# Argument absent (provider default applies) or literal false.
off(obj, key) if {
	is_object(obj)
	not has(obj, key)
}

off(obj, key) if is_false(obj[key])

# Argument absent, null or literal empty string.
unset(obj, key) if {
	is_object(obj)
	not has(obj, key)
}

unset(obj, key) if obj[key] == ""

# Number from a literal number or a digit string; undefined for references.
num(x) := x if is_number(x)

num(x) := to_number(x) if {
	is_string(x)
	regex.match(`^-?[0-9]+$`, x)
}

# All scalar leaves of a value. python-hcl2 output unwraps one-element lists
# to scalars and nests longer lists ([[a, b]]), so lists are always read
# through this helper.
leaves(x) := {v | walk(x, [_, v]); not is_array(v); not is_object(v)}

any_ref(x) if {
	some v in leaves(x)
	is_ref(v)
}

# Nested blocks as an array of objects (one merged object, or a list).
blocks(x) := [x] if is_object(x)

blocks(x) := [b | some b in x; is_object(b)] if is_array(x)

blocks(x) := [] if {
	not is_object(x)
	not is_array(x)
}

# Blocks of `key`, including the content of `dynamic "key"` blocks.
all_blocks(obj, key) := array.concat(
	blocks(object.get(obj, key, [])),
	[c | some d in blocks(object.get(object.get(obj, "dynamic", {}), key, [])); c := object.get(d, "content", {})],
)

resource_types contains t if {
	some t
	input.resource[t]
}

has_resource(t) if t in resource_types

# Resources of type t: name -> body.
res(t) := object.get(object.get(input, "resource", {}), t, {})

# A string refers to resource t.name (e.g. "${aws_s3_bucket.logs.id}").
refers_to(s, t, name) if {
	is_string(s)
	contains(s, sprintf("%s.%s.", [t, name]))
}

# A value is an unresolved reference to something other than resource type t
# (var., local., module., data.): its target cannot be known.
unknown_target(s, t) if {
	is_ref(s)
	not contains(s, sprintf("%s.", [t]))
}

# ---------------------------------------------------------------------------
# IAM policy documents. A policy argument can be a heredoc / literal JSON
# string, a jsonencode() call (seen as one "${jsonencode({...})}" string with
# Python-style quotes), or a reference to data "aws_iam_policy_document".
# policy_statements() returns normalised statements:
#   {effect, actions, not_action, resources, principals, conditions, cond_unknown}
# ---------------------------------------------------------------------------

# jsonencode("${jsonencode({'a': 'b'})}") -> '{"a": "b"}' when the result is valid JSON.
jsonencode_to_json(v) := j if {
	is_string(v)
	startswith(v, "${jsonencode(")
	endswith(v, ")}")
	inner := substring(v, 13, count(v) - 15)
	j := _as_json(inner)
}

_as_json(inner) := inner if json.is_valid(inner)

_as_json(inner) := j if {
	not json.is_valid(inner)
	j0 := replace(inner, "'", "\"")
	j1 := regex.replace(j0, `\bTrue\b`, "true")
	j2 := regex.replace(j1, `\bFalse\b`, "false")
	j := regex.replace(j2, `\bNone\b`, "null")
	json.is_valid(j)
}

# Parsed JSON values held in a string argument (JSON text or jsonencode).
json_docs(v) := {d | is_string(v); not startswith(v, "${"); json.is_valid(v); d := json.unmarshal(v)} | {d | j := jsonencode_to_json(v); d := json.unmarshal(j)}

_pd_docs(v) := {d |
	is_string(v)
	some m in regex.find_all_string_submatch_n(`^\$\{data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json\}$`, v, 1)
	d := input.data.aws_iam_policy_document[m[1]]
}

policy_statements(v) := {st | some d in json_docs(v); is_object(d); some raw in blocks(object.get(d, "Statement", [])); st := _norm_json(raw)} | {st | some d in _pd_docs(v); some raw in blocks(object.get(d, "statement", [])); st := norm_pd(raw)}

# The policy argument is a string the OPA check could not read as statements
# (unresolved reference, unparseable jsonencode): its content is unknown.
policy_unknown(v) if {
	is_string(v)
	count(policy_statements(v)) == 0
}

_norm_json(raw) := {
	"effect": object.get(raw, "Effect", ""),
	"actions": leaves(object.get(raw, "Action", [])),
	"not_action": "NotAction" in object.keys(raw),
	"resources": leaves(object.get(raw, "Resource", [])),
	"principals": leaves(object.get(raw, "Principal", [])),
	"conditions": {c |
		some op, kv in object.get(raw, "Condition", {})
		some k, vals in kv
		c := {"op": op, "key": lower(k), "values": leaves(vals)}
	},
	"cond_unknown": _json_cond_unknown(raw),
}

_json_cond_unknown(raw) if {
	c := object.get(raw, "Condition", {})
	not is_object(c)
}

_json_cond_unknown(raw) := false if is_object(object.get(raw, "Condition", {}))

norm_pd(raw) := {
	"effect": object.get(raw, "effect", "Allow"),
	"actions": leaves(object.get(raw, "actions", [])),
	"not_action": "not_actions" in object.keys(raw),
	"resources": leaves(object.get(raw, "resources", [])),
	"principals": {id | some p in blocks(object.get(raw, "principals", [])); some id in leaves(object.get(p, "identifiers", []))},
	"conditions": {c |
		some cb in blocks(object.get(raw, "condition", []))
		var := object.get(cb, "variable", "")
		is_string(var)
		c := {"op": object.get(cb, "test", ""), "key": lower(var), "values": leaves(object.get(cb, "values", []))}
	},
	"cond_unknown": false,
}

# Condition keys that tie a statement to fixed principals, accounts, networks
# or sources (IAM global condition keys; KMS and STS keys for key and trust policies).
restricting_keys := {
	"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:sourcevpc",
	"aws:sourcevpce", "aws:sourceip", "aws:sourceorgid", "aws:sourceorgpaths",
	"aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount",
	"aws:principalarn", "aws:principalservicename", "aws:principalisawsservice",
	"aws:userid", "aws:username", "kms:calleraccount", "sts:externalid",
	"s3:dataaccesspointaccount",
}

restricted(st) if {
	some c in st.conditions
	c.key in restricting_keys
	count(c.values) > 0
	every v in c.values {
		fixed_value(v)
	}
}

# A condition value that names one principal, account, network or source: no
# wildcard ("*", "?") and no IAM policy variable ("$${aws:...}" or "&{aws:...}"
# in the source). A Terraform reference resolves to one value, so it counts as fixed.
fixed_value(v) if not is_string(v)

fixed_value(v) if {
	is_string(v)
	not contains(v, "*")
	not contains(v, "?")
	not contains(v, "$${")
	not contains(v, "&{")
}

restricted(st) if st.cond_unknown

# Allow statement for any principal ("*" or {"AWS": "*"}) without a fixed-value condition.
public_statement(st) if {
	st.effect == "Allow"
	"*" in st.principals
	not restricted(st)
}

# Fallback for a jsonencode() string that could not be converted to JSON.
unparsed_public(v) if {
	is_string(v)
	startswith(v, "${jsonencode(")
	count(policy_statements(v)) == 0
	regex.match(`['"]Principal['"]:\s*(['"]\*['"]|\{\s*['"]AWS['"]:\s*(\[\s*)?['"]\*['"])`, v)
	not regex.match(`['"]Condition['"]`, v)
}

# Allow statement with all actions or a whole-service wildcard ("s3:*").
wildcard_action(st) if {
	st.effect == "Allow"
	some a in st.actions
	a == "*"
}

wildcard_action(st) if {
	st.effect == "Allow"
	some a in st.actions
	regex.match(`^[A-Za-z0-9-]+:\*$`, a)
}

# Allow statement on Resource "*" with a literal action that is not read-only
# (Describe*/List*), e.g. iam:PassRole or s3:GetObject on every resource.
wildcard_resource(st) if {
	st.effect == "Allow"
	"*" in st.resources
	some a in st.actions
	is_string(a)
	not is_ref(a)
	not regex.match(`^[A-Za-z0-9-]+:(Describe|List)[A-Za-z0-9*]*$`, a)
}

not_action_allow(st) if {
	st.effect == "Allow"
	st.not_action
}
