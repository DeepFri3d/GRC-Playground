package main

import rego.v1

not_protected := {"status": 404, "body": {"message": "Branch not protected"}}

no_rules := {"status": 200, "body": []}

good_classic := {
	"required_status_checks": {"strict": true, "contexts": ["ci"], "checks": [{"context": "ci"}]},
	"required_pull_request_reviews": {"dismiss_stale_reviews": true, "require_code_owner_reviews": true, "required_approving_review_count": 1},
	"required_signatures": {"enabled": true},
	"enforce_admins": {"enabled": true},
	"allow_force_pushes": {"enabled": false},
	"allow_deletions": {"enabled": false},
	"required_conversation_resolution": {"enabled": true},
}

classic_input(body) := {
	"branch": "main",
	"classic_protection": {"status": 200, "body": body},
	"branch_rules": no_rules,
	"rulesets": {},
}

pr_rule(params) := {"type": "pull_request", "ruleset_id": 7, "parameters": params}

good_pr_params := {
	"required_approving_review_count": 1,
	"dismiss_stale_reviews_on_push": true,
	"require_code_owner_review": true,
	"required_review_thread_resolution": true,
}

good_rules := [
	{"type": "deletion", "ruleset_id": 7},
	{"type": "non_fast_forward", "ruleset_id": 7},
	{"type": "required_signatures", "ruleset_id": 7},
	pr_rule(good_pr_params),
	{"type": "required_status_checks", "ruleset_id": 7, "parameters": {"required_status_checks": [{"context": "ci"}]}},
]

ruleset_input(rules, bypass) := {
	"branch": "main",
	"classic_protection": not_protected,
	"branch_rules": {"status": 200, "body": rules},
	"rulesets": {"7": {"status": 200, "body": {"id": 7, "enforcement": "active", "bypass_actors": bypass}}},
}

checks(results) := {r.check | some r in results}

# --- fully compliant configurations ------------------------------------------

test_classic_compliant if {
	count(deny) == 0 with input as classic_input(good_classic)
	count(warn) == 0 with input as classic_input(good_classic)
}

test_ruleset_compliant if {
	count(deny) == 0 with input as ruleset_input(good_rules, [])
	count(warn) == 0 with input as ruleset_input(good_rules, [])
}

# --- unprotected and unreadable ----------------------------------------------

test_unprotected_branch if {
	doc := {"branch": "main", "classic_protection": not_protected, "branch_rules": no_rules, "rulesets": {}}
	checks(deny) == {"branch-protected"} with input as doc
}

test_classic_unreadable_fails_closed if {
	doc := {"branch": "main", "classic_protection": {"status": 403, "body": {"message": "Resource not accessible by integration"}}, "branch_rules": no_rules, "rulesets": {}}
	checks(deny) == {"evidence-readable"} with input as doc
}

test_plain_404_is_not_proof_of_unprotected if {
	# A token without access also gets 404, but with message "Not Found".
	doc := {"branch": "main", "classic_protection": {"status": 404, "body": {"message": "Not Found"}}, "branch_rules": no_rules, "rulesets": {}}
	checks(deny) == {"evidence-readable"} with input as doc
}

test_rules_unreadable if {
	doc := {"branch": "main", "classic_protection": not_protected, "branch_rules": {"status": 401, "body": {}}, "rulesets": {}}
	"evidence-readable" in checks(deny) with input as doc
}

test_unreadable_classic_is_noted_on_gaps if {
	doc := {
		"branch": "main",
		"classic_protection": {"status": 403, "body": {}},
		"branch_rules": {"status": 200, "body": [{"type": "deletion", "ruleset_id": 7}]},
		"rulesets": {},
	}
	some r in deny with input as doc
	r.check == "pull-request-required"
	contains(r.msg, "Administration: read")
}

# --- individual classic settings ---------------------------------------------

test_classic_no_reviews if {
	body := object.remove(good_classic, ["required_pull_request_reviews"])
	checks(deny) == {"pull-request-required"} with input as classic_input(body)
}

test_classic_zero_approvals if {
	body := object.union(good_classic, {"required_pull_request_reviews": {"dismiss_stale_reviews": true, "require_code_owner_reviews": true, "required_approving_review_count": 0}})
	checks(deny) == {"approvals"} with input as classic_input(body)
}

test_min_approvals_from_data if {
	checks(deny) == {"approvals"} with input as classic_input(good_classic) with data.config.min_approvals as 2
}

test_zero_min_approvals_skips_stale_review_check if {
	body := object.union(good_classic, {"required_pull_request_reviews": {"dismiss_stale_reviews": false, "require_code_owner_reviews": true, "required_approving_review_count": 0}})
	count(deny) == 0 with input as classic_input(body) with data.config.min_approvals as 0
}

test_classic_stale_reviews if {
	body := object.union(good_classic, {"required_pull_request_reviews": {"dismiss_stale_reviews": false, "require_code_owner_reviews": true, "required_approving_review_count": 1}})
	checks(deny) == {"dismiss-stale-reviews"} with input as classic_input(body)
}

test_classic_no_status_checks if {
	body := object.union(good_classic, {"required_status_checks": {"strict": true, "contexts": [], "checks": []}})
	checks(deny) == {"status-checks"} with input as classic_input(body)
}

test_classic_force_push if {
	body := object.union(good_classic, {"allow_force_pushes": {"enabled": true}})
	checks(deny) == {"force-push"} with input as classic_input(body)
}

test_classic_deletion if {
	body := object.union(good_classic, {"allow_deletions": {"enabled": true}})
	checks(deny) == {"deletion"} with input as classic_input(body)
}

test_classic_admins_exempt if {
	body := object.union(good_classic, {"enforce_admins": {"enabled": false}})
	checks(deny) == {"admins-bound"} with input as classic_input(body)
}

test_classic_warnings if {
	body := object.union(good_classic, {
		"required_pull_request_reviews": {"dismiss_stale_reviews": true, "require_code_owner_reviews": false, "required_approving_review_count": 1},
		"required_signatures": {"enabled": false},
		"required_conversation_resolution": {"enabled": false},
	})
	count(deny) == 0 with input as classic_input(body)
	checks(warn) == {"code-owner-review", "signed-commits", "conversation-resolution"} with input as classic_input(body)
}

# --- rulesets ----------------------------------------------------------------

test_ruleset_bypass_actor if {
	bypass := [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
	checks(deny) == {"admins-bound"} with input as ruleset_input(good_rules, bypass)
}

test_ruleset_bypass_unknown if {
	doc := json.patch(ruleset_input(good_rules, []), [{"op": "replace", "path": "/rulesets/7", "value": {"status": 404, "body": {}}}])
	checks(deny) == {"admins-bound"} with input as doc
}

test_ruleset_without_pull_requests if {
	rules := [r | some r in good_rules; r.type != "pull_request"]
	checks(deny) == {"pull-request-required"} with input as ruleset_input(rules, [])
}

test_ruleset_takes_highest_approval_count if {
	rules := array.concat(good_rules, [pr_rule(object.union(good_pr_params, {"required_approving_review_count": 0}))])
	count(deny) == 0 with input as ruleset_input(rules, []) with data.config.min_approvals as 1
}

test_controls_in_message if {
	doc := {"branch": "main", "classic_protection": not_protected, "branch_rules": no_rules, "rulesets": {}}
	some r in deny with input as doc
	startswith(r.msg, "[CM-3, CM-5] ")
	r.controls == ["CM-3", "CM-5"]
}
