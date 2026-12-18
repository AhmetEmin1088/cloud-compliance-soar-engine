package main

import rego.v1

public_cidrs := {"0.0.0.0/0", "::/0"}

restricted_ports := {22, 3389}

pab_flags := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

is_deleted(actions) if {
	"delete" in actions
}

# Active (created, updated, or unchanged) resources in Terraform plan JSON
active_resources contains rc if {
	some rc in input.resource_changes
	not is_deleted(rc.change.actions)
	rc.change.after != null
}

is_restricted_port_range(proto, _, _) if {
	lower(sprintf("%v", [proto])) in {"-1", "all"}
}

is_restricted_port_range(_, from_p, to_p) if {
	from_p != null
	to_p != null
	some p in restricted_ports
	from_p <= p
	p <= to_p
}

extract_public_cidrs(rule) := {c |
	is_array(rule.cidr_blocks)
	some c in rule.cidr_blocks
	c in public_cidrs
} | {c |
	is_array(rule.ipv6_cidr_blocks)
	some c in rule.ipv6_cidr_blocks
	c in public_cidrs
}

has_wildcard(val) if {
	is_string(val)
	val == "*"
}

has_wildcard(val) if {
	is_array(val)
	some item in val
	item == "*"
}

policy_statements(doc) := doc.Statement if {
	is_array(doc.Statement)
} else := [doc.Statement] if {
	is_object(doc.Statement)
}

# --- RULE 1: CIS-AWS-5.2 / 5.3 (No Public SSH / RDP / All-Traffic Ingress) ---

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_security_group"
	is_array(rc.change.after.ingress)
	some rule in rc.change.after.ingress
	is_restricted_port_range(rule.protocol, rule.from_port, rule.to_port)
	some cidr in extract_public_cidrs(rule)
	msg := sprintf(
		"[CIS-AWS-5.2/5.3] Security Group '%s' exposes restricted port (%v-%v, proto=%v) publicly to %s",
		[rc.address, rule.from_port, rule.to_port, rule.protocol, cidr],
	)
}

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
	is_restricted_port_range(rc.change.after.protocol, rc.change.after.from_port, rc.change.after.to_port)
	some cidr in extract_public_cidrs(rc.change.after)
	msg := sprintf(
		"[CIS-AWS-5.2/5.3] Security Group Rule '%s' exposes restricted port (%v-%v, proto=%v) publicly to %s",
		[rc.address, rc.change.after.from_port, rc.change.after.to_port, rc.change.after.protocol, cidr],
	)
}

# --- RULE 2: CIS-AWS-2.1.4 (S3 Public Access Block Fully Enforced) ---

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_s3_bucket_public_access_block"
	some flag in pab_flags
	object.get(rc.change.after, flag, false) != true
	msg := sprintf("[CIS-AWS-2.1.4] S3 Public Access Block '%s' must set '%s = true'", [rc.address, flag])
}

deny contains msg if {
	buckets := [rc | some rc in active_resources; rc.type == "aws_s3_bucket"]
	pabs := [rc | some rc in active_resources; rc.type == "aws_s3_bucket_public_access_block"]
	count(buckets) > count(pabs)
	msg := sprintf(
		"[CIS-AWS-2.1.4] Found %d S3 bucket(s) but only %d Public Access Block resource(s)",
		[count(buckets), count(pabs)],
	)
}

# --- RULE 3: CIS-AWS-3.6 (KMS Automatic Yearly Key Rotation) ---

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_kms_key"
	object.get(rc.change.after, "enable_key_rotation", false) != true
	msg := sprintf("[CIS-AWS-3.6] KMS key '%s' must enable automatic yearly key rotation", [rc.address])
}

# --- RULE 4: CIS-AWS-3.1 / 3.2 / 3.7 (CloudTrail Multi-Region, Validation & KMS) ---

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_cloudtrail"
	object.get(rc.change.after, "is_multi_region_trail", false) != true
	msg := sprintf("[CIS-AWS-3.1] CloudTrail '%s' must enable multi-region logging", [rc.address])
}

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_cloudtrail"
	object.get(rc.change.after, "enable_log_file_validation", false) != true
	msg := sprintf("[CIS-AWS-3.2] CloudTrail '%s' must enable log file integrity validation", [rc.address])
}

has_kms_key_configured(rc) if {
	kms_id := object.get(rc.change.after, "kms_key_id", "")
	is_string(kms_id)
	kms_id != ""
}

has_kms_key_configured(rc) if {
	object.get(object.get(rc.change, "after_unknown", {}), "kms_key_id", false) == true
}

deny contains msg if {
	some rc in active_resources
	rc.type == "aws_cloudtrail"
	not has_kms_key_configured(rc)
	msg := sprintf("[CIS-AWS-3.7] CloudTrail '%s' must encrypt logs with a KMS CMK", [rc.address])
}

# --- RULE 5: CIS-AWS-1.16 (Least-Privilege IAM — No Wildcard Action or Resource) ---

deny contains msg if {
	some rc in active_resources
	rc.type in {"aws_iam_role_policy", "aws_iam_policy"}
	is_string(rc.change.after.policy)
	doc := json.unmarshal(rc.change.after.policy)
	some stmt in policy_statements(doc)
	stmt.Effect == "Allow"
	has_wildcard(stmt.Action)
	msg := sprintf("[CIS-AWS-1.16] IAM policy '%s' grants wildcard Action '*' (violates least privilege)", [rc.address])
}

deny contains msg if {
	some rc in active_resources
	rc.type in {"aws_iam_role_policy", "aws_iam_policy"}
	is_string(rc.change.after.policy)
	doc := json.unmarshal(rc.change.after.policy)
	some stmt in policy_statements(doc)
	stmt.Effect == "Allow"
	has_wildcard(stmt.Resource)
	msg := sprintf("[CIS-AWS-1.16] IAM policy '%s' grants wildcard Resource '*' (violates least privilege)", [rc.address])
}
