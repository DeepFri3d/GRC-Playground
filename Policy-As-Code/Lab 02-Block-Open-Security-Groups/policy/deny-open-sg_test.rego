package main_test

import data.main

# Builds a minimal `terraform show -json` document holding one security group.
plan(ingress) := {"resource_changes": [{
	"type": "null_resource",
	"change": {"after": {"triggers": {"open_sg": json.marshal({"name": "open_sg", "ingress": ingress})}}},
}]}

rule(from, to, cidrs) := {"from_port": from, "to_port": to, "protocol": "tcp", "cidr_blocks": cidrs}

test_open_ssh_denied if {
	"Open SSH access (port 22) to the internet is not allowed." in main.deny with input as plan([rule(22, 22, ["0.0.0.0/0"])])
}

test_open_rdp_denied if {
	"Open RDP access (port 3389) to the internet is not allowed." in main.deny with input as plan([rule(3389, 3389, ["0.0.0.0/0"])])
}

test_port_range_covering_ssh_denied if {
	count(main.deny) == 1 with input as plan([rule(0, 1024, ["0.0.0.0/0"])])
}

test_all_traffic_denied if {
	count(main.deny) == 2 with input as plan([{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}])
}

test_ipv6_anywhere_denied if {
	count(main.deny) == 1 with input as plan([rule(22, 22, ["::/0"])])
}

test_private_cidr_allowed if {
	count(main.deny) == 0 with input as plan([rule(22, 22, ["10.0.0.0/16"])])
}

test_public_https_allowed if {
	count(main.deny) == 0 with input as plan([rule(443, 443, ["0.0.0.0/0"])])
}
