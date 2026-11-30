package terraform.overpermissive_access

import data.terraform.helpers as h
import rego.v1

# Identity policies broader than needed, admin-level managed policies, open
# role trust and non-storage resource policies that allow any principal.

# Identity policy documents: resource type -> policy argument.
_identity_args := {
	"aws_iam_policy": "policy",
	"aws_iam_role_policy": "policy",
	"aws_iam_user_policy": "policy",
	"aws_iam_group_policy": "policy",
	"aws_ssoadmin_permission_set_inline_policy": "inline_policy",
}

# label -> policy value
_identity_policies[label] := v if {
	some t, arg in _identity_args
	some name, r in h.res(t)
	v := r[arg]
	label := sprintf("%s[%s]", [t, name])
}

_identity_policies[label] := v if {
	some name, r in h.res("aws_iam_role")
	some i, ip in h.all_blocks(r, "inline_policy")
	v := ip.policy
	label := sprintf("aws_iam_role[%s].inline_policy[%d]", [name, i])
}

# label -> normalised statement. Statements of aws_iam_policy_document data
# sources without principals are identity statements wherever they are used.
_identity_statements contains [label, st] if {
	some label, v in _identity_policies
	some st in h.policy_statements(v)
}

_identity_statements contains [label, st] if {
	some name, d in object.get(object.get(input, "data", {}), "aws_iam_policy_document", {})
	some raw in h.blocks(object.get(d, "statement", []))
	st := h.norm_pd(raw)
	count(st.principals) == 0
	label := sprintf("data.aws_iam_policy_document[%s]", [name])
}

deny contains msg if {
	some [label, st] in _identity_statements
	h.wildcard_action(st)
	msg := sprintf("overpermissive_access: %s allows wildcard action", [label])
}

deny contains msg if {
	some [label, st] in _identity_statements
	h.wildcard_resource(st)
	msg := sprintf("overpermissive_access: %s allows non-read actions on Resource *", [label])
}

deny contains msg if {
	some [label, st] in _identity_statements
	h.not_action_allow(st)
	msg := sprintf("overpermissive_access: %s uses Allow with NotAction", [label])
}

# jsonencode() policy that could not be converted: plain text match.
deny contains msg if {
	some label, v in _identity_policies
	is_string(v)
	startswith(v, "${jsonencode(")
	count(h.policy_statements(v)) == 0
	regex.match(`'Action':\s*(\[[^\]]*)?'\*'`, v)
	msg := sprintf("overpermissive_access: %s allows wildcard action", [label])
}

# Administrator-level AWS managed policies.
_admin_arn(a) if {
	is_string(a)
	regex.match(`^arn:aws[a-z-]*:iam::aws:policy/(AdministratorAccess|IAMFullAccess|PowerUserAccess)$`, a)
}

_attach_args := {
	"aws_iam_role_policy_attachment": "policy_arn",
	"aws_iam_user_policy_attachment": "policy_arn",
	"aws_iam_group_policy_attachment": "policy_arn",
	"aws_iam_policy_attachment": "policy_arn",
	"aws_iam_role": "managed_policy_arns",
	"aws_iam_role_policy_attachments_exclusive": "policy_arns",
	"aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
}

deny contains msg if {
	some t, arg in _attach_args
	some name, r in h.res(t)
	some a in h.leaves(object.get(r, arg, []))
	_admin_arn(a)
	msg := sprintf("overpermissive_access: %s[%s] attaches %s", [t, name, a])
}

# Role trust policies and resource policies on non-storage services that
# allow any principal without a fixed-value condition.
_resource_policy_args := {
	"aws_iam_role": "assume_role_policy",
	"aws_kms_key": "policy",
	"aws_kms_key_policy": "policy",
	"aws_api_gateway_rest_api": "policy",
	"aws_api_gateway_rest_api_policy": "policy",
	"aws_cloudwatch_event_bus_policy": "policy",
}

deny contains msg if {
	some t, arg in _resource_policy_args
	some name, r in h.res(t)
	some st in h.policy_statements(object.get(r, arg, ""))
	h.public_statement(st)
	msg := sprintf("overpermissive_access: %s[%s] %s allows any principal", [t, name, arg])
}

deny contains msg if {
	some t, arg in _resource_policy_args
	some name, r in h.res(t)
	h.unparsed_public(object.get(r, arg, ""))
	msg := sprintf("overpermissive_access: %s[%s] %s allows any principal", [t, name, arg])
}

# Lambda.1: public if the principal is "*" without an account or organisation condition, or
# if Amazon S3 may invoke the function without AWS:SourceAccount (source_arn alone does not
# limit the account, as bucket names are global).
deny contains msg if {
	some name, r in h.res("aws_lambda_permission")
	object.get(r, "principal", "") == "*"
	not h.has(r, "source_account")
	not h.has(r, "principal_org_id")
	msg := sprintf("overpermissive_access: aws_lambda_permission[%s] principal=*", [name])
}

deny contains msg if {
	some name, r in h.res("aws_lambda_permission")
	object.get(r, "principal", "") == "s3.amazonaws.com"
	not h.has(r, "source_account")
	msg := sprintf("overpermissive_access: aws_lambda_permission[%s] s3 principal without source_account", [name])
}

# Lambda function URL with no authentication.
deny contains msg if {
	some name, r in h.res("aws_lambda_function_url")
	object.get(r, "authorization_type", "") == "NONE"
	msg := sprintf("overpermissive_access: aws_lambda_function_url[%s] authorization_type=NONE", [name])
}

deny contains msg if {
	some name, r in h.res("aws_lambda_layer_version_permission")
	object.get(r, "principal", "") == "*"
	not h.has(r, "organization_id")
	msg := sprintf("overpermissive_access: aws_lambda_layer_version_permission[%s] principal=*", [name])
}

# EventBridge bus permission for any account without a condition.
deny contains msg if {
	some name, r in h.res("aws_cloudwatch_event_permission")
	object.get(r, "principal", "") == "*"
	not h.has(r, "condition")
	msg := sprintf("overpermissive_access: aws_cloudwatch_event_permission[%s] principal=*", [name])
}

# KMS grant to any principal.
deny contains msg if {
	some name, r in h.res("aws_kms_grant")
	object.get(r, "grantee_principal", "") == "*"
	msg := sprintf("overpermissive_access: aws_kms_grant[%s] grantee_principal=*", [name])
}
