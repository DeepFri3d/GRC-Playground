package main_test

import data.main

cfg(timeout) := {"application": {"settings": {"session_timeout": timeout}}}

test_missing_timeout_denied if {
	main.deny == {"AC-12: 'session_timeout' is missing from application settings"} with input as {"application": {"settings": {}}}
}

test_empty_timeout_denied if {
	"AC-12: 'session_timeout' is defined but empty" in main.deny with input as cfg("")
}

test_never_denied if {
	"AC-12: 'session_timeout' must not be 'never'" in main.deny with input as cfg("never")
}

test_number_over_limit_denied if {
	main.deny == {"AC-12: 'session_timeout' is 7200 seconds (exceeds 900)"} with input as cfg(7200)
}

test_numeric_string_over_limit_denied if {
	main.deny == {"AC-12: 'session_timeout' is 1200 seconds (exceeds 900)"} with input as cfg("1200")
}

test_at_limit_allowed if {
	count(main.deny) == 0 with input as cfg(900)
}

test_numeric_string_at_limit_allowed if {
	count(main.deny) == 0 with input as cfg("900")
}

test_unrecognised_string_denied if {
	count(main.deny) == 1 with input as cfg("15m")
}

test_zero_denied if {
	count(main.deny) == 1 with input as cfg(0)
}
