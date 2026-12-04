package main

# IA-2(1): Multi-factor authentication to privileged accounts.
# Flags any Administrator whose mfa_enabled is false, null or missing.

deny contains message if {
	some user in input.users
	user.role == "Administrator"
	not user.mfa_enabled == true
	message := sprintf("Admin user '%s' does not have MFA enabled.", [user.username])
}
