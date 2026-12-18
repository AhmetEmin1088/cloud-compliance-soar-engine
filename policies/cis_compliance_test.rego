package main

import rego.v1

test_compliant_private_sg_passes if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_security_group.safe",
		"type": "aws_security_group",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"protocol": "tcp",
				"from_port": 443,
				"to_port": 443,
				"cidr_blocks": ["10.50.1.0/24"],
				"ipv6_cidr_blocks": null,
			}]},
		},
	}]}
	count(res) == 0
}

test_public_ssh_sg_denied if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_security_group.bad_ssh",
		"type": "aws_security_group",
		"change": {
			"actions": ["create"],
			"after": {"ingress": [{
				"protocol": "tcp",
				"from_port": 22,
				"to_port": 22,
				"cidr_blocks": ["0.0.0.0/0"],
				"ipv6_cidr_blocks": null,
			}]},
		},
	}]}
	count(res) == 1
}

test_weak_s3_pab_denied if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_s3_bucket_public_access_block.bad_pab",
		"type": "aws_s3_bucket_public_access_block",
		"change": {
			"actions": ["create"],
			"after": {
				"block_public_acls": false,
				"block_public_policy": true,
				"ignore_public_acls": true,
				"restrict_public_buckets": true,
			},
		},
	}]}
	count(res) == 1
}

test_kms_without_rotation_denied if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_kms_key.no_rot",
		"type": "aws_kms_key",
		"change": {
			"actions": ["create"],
			"after": {"enable_key_rotation": false},
		},
	}]}
	count(res) == 1
}

test_unencrypted_single_region_cloudtrail_denied if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_cloudtrail.weak",
		"type": "aws_cloudtrail",
		"change": {
			"actions": ["create"],
			"after": {
				"is_multi_region_trail": false,
				"enable_log_file_validation": false,
				"kms_key_id": null,
			},
		},
	}]}
	count(res) == 3
}

test_wildcard_iam_policy_denied if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_iam_role_policy.admin",
		"type": "aws_iam_role_policy",
		"change": {
			"actions": ["create"],
			"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"},
		},
	}]}
	count(res) == 2
}

test_cloudtrail_computed_kms_key_passes if {
	res := deny with input as {"resource_changes": [{
		"address": "aws_cloudtrail.computed_kms",
		"type": "aws_cloudtrail",
		"change": {
			"actions": ["create"],
			"after": {
				"is_multi_region_trail": true,
				"enable_log_file_validation": true,
				"kms_key_id": null,
			},
			"after_unknown": {
				"kms_key_id": true,
			},
		},
	}]}
	count(res) == 0
}
