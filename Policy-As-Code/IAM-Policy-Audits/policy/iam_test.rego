package main_test

import data.main

simulated(statement) := {"resource": {"aws_iam_policy": {"p": {"policy": {"Statement": [statement]}}}}}

plan(statement) := {"resource_changes": [{
	"address": "aws_iam_policy.p",
	"type": "aws_iam_policy",
	"change": {"after": {"policy": json.marshal({"Version": "2012-10-17", "Statement": [statement]})}},
}]}

test_wildcard_action_and_resource_denied if {
	result := main.deny with input as simulated({"Effect": "Allow", "Action": "*", "Resource": "*"})
	result == {"p: Wildcard action '*' is not allowed.", "p: Wildcard resource '*' is not allowed."}
}

test_wildcard_in_action_list_denied if {
	"p: Wildcard action '*' is not allowed." in main.deny with input as simulated({"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "arn:aws:s3:::b/*"})
}

test_least_privilege_allowed if {
	count(main.deny) == 0 with input as simulated({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"})
}

test_deny_statement_with_wildcards_allowed if {
	count(main.deny) == 0 with input as simulated({"Effect": "Deny", "Action": "*", "Resource": "*"})
}

test_terraform_plan_wildcards_denied if {
	count(main.deny) == 2 with input as plan({"Effect": "Allow", "Action": "*", "Resource": "*"})
}

test_terraform_plan_single_statement_object_denied if {
	doc := json.marshal({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b"}})
	inp := {"resource_changes": [{"address": "x", "type": "aws_iam_policy", "change": {"after": {"policy": doc}}}]}
	main.deny == {"x: Wildcard action '*' is not allowed."} with input as inp
}

test_service_wildcard_warns if {
	count(main.warn) == 1 with input as simulated({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b"})
}

test_raw_terraform_warns if {
	count(main.warn) == 1 with input as {"resource": {"aws_iam_policy": {"p": [{"policy": "${jsonencode({})}"}]}}}
}
