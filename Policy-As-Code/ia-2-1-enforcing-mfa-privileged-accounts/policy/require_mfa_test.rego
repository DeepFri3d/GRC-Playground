package main_test

import data.main

test_admin_without_mfa_denied if {
	main.deny == {"Admin user 'a' does not have MFA enabled."} with input as {"users": [{"username": "a", "role": "Administrator", "mfa_enabled": false}]}
}

test_admin_with_mfa_allowed if {
	count(main.deny) == 0 with input as {"users": [{"username": "a", "role": "Administrator", "mfa_enabled": true}]}
}

test_admin_missing_mfa_field_denied if {
	count(main.deny) == 1 with input as {"users": [{"username": "a", "role": "Administrator"}]}
}

test_admin_null_mfa_denied if {
	count(main.deny) == 1 with input as {"users": [{"username": "a", "role": "Administrator", "mfa_enabled": null}]}
}

test_standard_user_without_mfa_not_flagged if {
	count(main.deny) == 0 with input as {"users": [{"username": "u", "role": "User", "mfa_enabled": false}]}
}

test_every_admin_reported if {
	count(main.deny) == 2 with input as {"users": [
		{"username": "a", "role": "Administrator", "mfa_enabled": false},
		{"username": "b", "role": "Administrator", "mfa_enabled": false},
	]}
}
