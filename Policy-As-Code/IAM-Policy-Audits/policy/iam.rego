package main

# IAM Policy Audits: no wildcard actions or resources in Allow statements.
# Controls: AC-3, AC-6 (least privilege), AC-6(10).
#
# Accepts three input shapes:
#   1. The simulated document in bad-policy.json (policy is an object).
#   2. A Terraform plan (`terraform show -json`), where policy is a JSON string.
#   3. A raw .tf file parsed by Conftest, where policy is an unevaluated
#      jsonencode() expression. That cannot be checked, so it raises a warning.

# Policy documents from the simulated input (shape 1).
documents contains [name, doc] if {
	some name, res in input.resource.aws_iam_policy
	is_object(res.policy)
	doc := res.policy
}

# Policy documents from a Terraform plan (shape 2).
documents contains [rc.address, doc] if {
	some rc in input.resource_changes
	rc.type == "aws_iam_policy"
	doc := json.unmarshal(rc.change.after.policy)
}

# Action and Resource may be a single string or a list of strings.
as_list(value) := value if is_array(value)

as_list(value) := [value] if is_string(value)

# Statement may also be a single object or a list.
statements(doc) := doc.Statement if is_array(doc.Statement)

statements(doc) := [doc.Statement] if is_object(doc.Statement)

allow_statements contains [name, s] if {
	some [name, doc] in documents
	some s in statements(doc)
	s.Effect == "Allow"
}

deny contains msg if {
	some [name, s] in allow_statements
	"*" in as_list(s.Action)
	msg := sprintf("%s: Wildcard action '*' is not allowed.", [name])
}

deny contains msg if {
	some [name, s] in allow_statements
	"*" in as_list(s.Resource)
	msg := sprintf("%s: Wildcard resource '*' is not allowed.", [name])
}

# Service-wide wildcards such as "s3:*" or "iam:*" are flagged for review.
warn contains msg if {
	some [name, s] in allow_statements
	some action in as_list(s.Action)
	action != "*"
	endswith(action, ":*")
	msg := sprintf("%s: Service-wide wildcard action '%s' should be reviewed.", [name, action])
}

# Shape 3: raw Terraform, where Conftest sees the expression text only.
warn contains msg if {
	some name, blocks in input.resource.aws_iam_policy
	some block in blocks
	is_string(block.policy)
	startswith(block.policy, "${")
	msg := sprintf("%s: policy is a Terraform expression and was not checked. Run Conftest against `terraform show -json` output instead.", [name])
}
