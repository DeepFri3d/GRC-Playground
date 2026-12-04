package s3

# Lab 01: No public S3 buckets.
# Controls: AC-3 (access enforcement), AC-6 (least privilege), SC-7 (boundary protection).
#
# Accepts either input shape used in this lab:
#   1. {"resource_type": "aws_s3_bucket", "acl": "public-read"}
#   2. {"PublicAccessBlockConfiguration": {...}}  (aws s3api get-public-access-block)

public_acls := {"public-read", "public-read-write"}

deny contains msg if {
	input.resource_type == "aws_s3_bucket"
	input.acl in public_acls
	msg := sprintf("S3 buckets cannot be publicly readable (acl: %s)", [input.acl])
}

# Every one of the four Block Public Access settings must be true.
block_settings := {
	"BlockPublicAcls": "S3 bucket allows public ACLs",
	"IgnorePublicAcls": "S3 bucket honours public ACLs",
	"BlockPublicPolicy": "S3 bucket allows public bucket policies",
	"RestrictPublicBuckets": "S3 bucket does not restrict public bucket policies",
}

deny contains msg if {
	config := input.PublicAccessBlockConfiguration
	some setting, message in block_settings
	not config[setting] == true
	msg := sprintf("%s (%s is not true)", [message, setting])
}
