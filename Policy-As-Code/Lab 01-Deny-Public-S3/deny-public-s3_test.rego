package s3_test

import data.s3

all_blocked := {"PublicAccessBlockConfiguration": {
	"BlockPublicAcls": true,
	"IgnorePublicAcls": true,
	"BlockPublicPolicy": true,
	"RestrictPublicBuckets": true,
}}

test_public_read_acl_denied if {
	"S3 buckets cannot be publicly readable (acl: public-read)" in s3.deny with input as {"resource_type": "aws_s3_bucket", "acl": "public-read"}
}

test_public_read_write_acl_denied if {
	count(s3.deny) == 1 with input as {"resource_type": "aws_s3_bucket", "acl": "public-read-write"}
}

test_private_acl_allowed if {
	count(s3.deny) == 0 with input as {"resource_type": "aws_s3_bucket", "acl": "private"}
}

test_all_public_access_blocked_allowed if {
	count(s3.deny) == 0 with input as all_blocked
}

test_block_public_acls_false_denied if {
	"S3 bucket allows public ACLs (BlockPublicAcls is not true)" in s3.deny with input as json.patch(all_blocked, [{"op": "replace", "path": "/PublicAccessBlockConfiguration/BlockPublicAcls", "value": false}])
}

test_missing_setting_denied if {
	count(s3.deny) == 1 with input as json.remove(all_blocked, ["PublicAccessBlockConfiguration/RestrictPublicBuckets"])
}
