# Branch protection checks for a GitHub repository's default branch.
#
# Input is the document collect.sh builds from the GitHub API:
#
#   repository          GET /repos/{owner}/{repo}                       (subset)
#   branch              the branch that was checked
#   classic_protection  GET /repos/{owner}/{repo}/branches/{b}/protection
#   branch_rules        GET /repos/{owner}/{repo}/rules/branches/{b}
#   rulesets            GET /repos/{owner}/{repo}/rulesets/{id}, keyed by id
#
# Each API response is stored as {"status": <HTTP status>, "body": <JSON>}, so
# the policy can tell "not protected" (404 "Branch not protected") apart from
# "could not read it" (403, or a 404 caused by a token without access).
# A setting counts as met when either classic branch protection or an active
# ruleset enforces it. When the evidence cannot show a setting either way, the
# check fails: an auditor cannot accept "probably fine".
#
# Thresholds can be changed with conftest --data (see data/config.json).
package main

import rego.v1

default min_approvals := 1

min_approvals := data.config.min_approvals

branch := input.branch

# ---------------------------------------------------------------------------
# What the evidence says
# ---------------------------------------------------------------------------

classic_status := object.get(input, ["classic_protection", "status"], 0)

classic := input.classic_protection.body if classic_status == 200

classic_readable if classic_status == 200

classic_readable if {
	classic_status == 404
	input.classic_protection.body.message == "Branch not protected"
}

rules_readable if input.branch_rules.status == 200

rules := input.branch_rules.body if rules_readable

else := []

rules_of(type) := [r | some r in rules; r.type == type]

# A ruleset's bypass list, or "unknown" when its details could not be read
# (bypass_actors is only returned to callers who can manage rulesets).
bypass_actors(id) := ruleset.bypass_actors if {
	ruleset := input.rulesets[sprintf("%d", [id])].body
	is_array(ruleset.bypass_actors)
}

else := "unknown"

# --- protected at all -------------------------------------------------------

protected if classic_status == 200

protected if count(rules) > 0

# --- pull requests and approvals ---------------------------------------------

approval_counts contains n if n := classic.required_pull_request_reviews.required_approving_review_count

approval_counts contains n if {
	some r in rules_of("pull_request")
	n := r.parameters.required_approving_review_count
}

pr_required if classic.required_pull_request_reviews

pr_required if count(rules_of("pull_request")) > 0

approvals := max(approval_counts) if count(approval_counts) > 0

else := 0

dismiss_stale if classic.required_pull_request_reviews.dismiss_stale_reviews == true

dismiss_stale if {
	some r in rules_of("pull_request")
	r.parameters.dismiss_stale_reviews_on_push == true
}

code_owner_review if classic.required_pull_request_reviews.require_code_owner_reviews == true

code_owner_review if {
	some r in rules_of("pull_request")
	r.parameters.require_code_owner_review == true
}

conversation_resolution if classic.required_conversation_resolution.enabled == true

conversation_resolution if {
	some r in rules_of("pull_request")
	r.parameters.required_review_thread_resolution == true
}

# --- status checks -----------------------------------------------------------

status_checks_required if {
	checks := classic.required_status_checks
	count(object.get(checks, "contexts", [])) + count(object.get(checks, "checks", [])) > 0
}

status_checks_required if {
	some r in rules_of("required_status_checks")
	count(r.parameters.required_status_checks) > 0
}

# --- history protection ------------------------------------------------------

force_push_blocked if {
	classic_status == 200
	classic.allow_force_pushes.enabled == false
}

force_push_blocked if count(rules_of("non_fast_forward")) > 0

deletion_blocked if {
	classic_status == 200
	classic.allow_deletions.enabled == false
}

deletion_blocked if count(rules_of("deletion")) > 0

signed_commits if classic.required_signatures.enabled == true

signed_commits if count(rules_of("required_signatures")) > 0

# --- administrators ----------------------------------------------------------

admins_bound if classic.enforce_admins.enabled == true

# Rulesets bind admins only when every ruleset that requires pull requests has
# an empty bypass list that we could actually read.
admins_bound if {
	prs := rules_of("pull_request")
	count(prs) > 0
	every r in prs {
		bypass_actors(r.ruleset_id) == []
	}
}

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

# A note appended to findings that might be caused by missing evidence rather
# than a missing setting.
caveat := sprintf(" (classic branch protection could not be read: HTTP %d; the token needs Administration: read)", [classic_status]) if not classic_readable

else := ""

finding(id, controls, msg) := {"msg": sprintf("[%s] %s", [concat(", ", controls), msg]), "check": id, "controls": controls}

deny contains finding("evidence-readable", ["CA-7"], sprintf("Branch rules for %s could not be read (HTTP %v); no conclusion is possible", [branch, object.get(input, ["branch_rules", "status"], "missing")])) if {
	not rules_readable
}

deny contains finding("evidence-readable", ["CA-7"], sprintf("Classic branch protection for %s could not be read (HTTP %d) and no ruleset protects it; the token needs Administration: read", [branch, classic_status])) if {
	rules_readable
	not classic_readable
	count(rules) == 0
}

deny contains finding("branch-protected", ["CM-3", "CM-5"], sprintf("%s is not protected by branch protection or any active ruleset", [branch])) if {
	classic_readable
	rules_readable
	not protected
}

deny contains finding("pull-request-required", ["CM-3", "SA-10"], sprintf("%s accepts direct pushes: changes are not required to go through a pull request%s", [branch, caveat])) if {
	protected
	not pr_required
}

deny contains finding("approvals", ["CM-3", "AC-5"], sprintf("%s requires %d approving review(s) before merge; at least %d required%s", [branch, approvals, min_approvals, caveat])) if {
	protected
	pr_required
	approvals < min_approvals
}

deny contains finding("dismiss-stale-reviews", ["CM-3"], sprintf("Approvals on %s survive new pushes, so unreviewed code can merge%s", [branch, caveat])) if {
	protected
	pr_required
	min_approvals > 0
	not dismiss_stale
}

deny contains finding("status-checks", ["CM-3", "CM-4", "SA-11"], sprintf("%s does not require any status check to pass before merge%s", [branch, caveat])) if {
	protected
	not status_checks_required
}

deny contains finding("force-push", ["CM-5", "AU-9"], sprintf("Force pushes to %s are allowed, so history can be rewritten%s", [branch, caveat])) if {
	protected
	not force_push_blocked
}

deny contains finding("deletion", ["CM-5", "CP-9"], sprintf("%s can be deleted%s", [branch, caveat])) if {
	protected
	not deletion_blocked
}

deny contains finding("admins-bound", ["AC-6", "CM-5"], sprintf("Administrators or bypass actors can skip the rules on %s%s", [branch, caveat])) if {
	protected
	pr_required
	not admins_bound
}

warn contains finding("code-owner-review", ["CM-3"], sprintf("%s does not require review from code owners", [branch])) if {
	protected
	pr_required
	not code_owner_review
}

warn contains finding("conversation-resolution", ["CM-3"], sprintf("%s does not require review conversations to be resolved before merge", [branch])) if {
	protected
	pr_required
	not conversation_resolution
}

warn contains finding("signed-commits", ["SI-7"], sprintf("%s does not require signed commits", [branch])) if {
	protected
	not signed_commits
}
