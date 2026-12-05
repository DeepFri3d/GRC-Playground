package main

# Lab 02: Block security group rules that open admin ports to the internet.
# Controls: AC-4, AC-17, CM-7, SC-7 (see controls/catalog.yaml).
#
# Input: `terraform show -json tfplan.binary` output for sg.tf, where the
# security group is JSON-encoded inside a null_resource trigger.

admin_ports := {22: "SSH", 3389: "RDP"}

public_cidrs := {"0.0.0.0/0", "::/0"}

# Every security group found in the plan (a set, so several resources work).
open_sgs contains sg if {
	some rc in input.resource_changes
	encoded := rc.change.after.triggers.open_sg
	encoded != ""
	sg := json.unmarshal(encoded)
}

# A rule exposes a port when the port sits inside its from/to range.
# Protocol "-1" means all traffic, so it exposes every port.
exposes(rule, port) if {
	rule.from_port <= port
	port <= rule.to_port
}

exposes(rule, _) if rule.protocol == "-1"

deny contains msg if {
	some sg in open_sgs
	some rule in sg.ingress
	some cidr in rule.cidr_blocks
	cidr in public_cidrs
	some port, name in admin_ports
	exposes(rule, port)
	msg := sprintf("Open %s access (port %d) to the internet is not allowed.", [name, port])
}
