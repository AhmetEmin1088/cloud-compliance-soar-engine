"""
Live Configuration Drift Injection & Autonomous SOAR Verification Suite.

Runs 4 real-world tests + DLQ health check against deployed AWS infrastructure:
1. Zero False Positives: Adds a compliant private HTTPS rule (10.50.1.0/24:443)
   and verifies SOAR leaves it intact.
2. Live CIS-AWS-5.2 Drift (AuthorizeSecurityGroupIngress): Opens SSH (22) to 0.0.0.0/0
   and proves autonomous revocation + DynamoDB Ledger MTTR logging.
3. Live CIS-AWS-5.2 Bypass (ModifySecurityGroupRules): Adds a benign private SSH rule
   (10.50.1.5/32:22), confirms zero false positives, then widens it to 0.0.0.0/0 and
   proves autonomous revocation by SecurityGroupRuleId + MTTR logging.
4. Live CIS-AWS-2.1.4 Drift: Weakens S3 Public Access Block and proves autonomous
   restoration of all 4 protections + DynamoDB Ledger MTTR logging.
5. SOAR DLQ Audit: Confirms 0 failed remediation events landed in the encrypted DLQ.
"""

import os
import sys
import time
from datetime import datetime, timezone

import boto3


def has_sg_rule(ec2, sg_id: str, port: int, cidr: str) -> bool:
    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    for perm in resp["SecurityGroups"][0].get("IpPermissions", []):
        if perm.get("FromPort") == port and perm.get("ToPort") == port:
            for r in perm.get("IpRanges", []):
                if r.get("CidrIp") == cidr:
                    return True
    return False


def get_pab_config(s3, bucket: str) -> dict:
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def find_ledger_entry(
    ledger_table,
    resource_id: str,
    action_taken: str,
    timeout_sec: int = 30,
    min_remediated_at: str | None = None,
) -> dict | None:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        items = ledger_table.scan().get("Items", [])
        matches = [
            it for it in items
            if it.get("resource_id") == resource_id
            and it.get("action_taken") == action_taken
            and (min_remediated_at is None or it.get("remediated_at", "") >= min_remediated_at)
        ]
        if matches:
            matches.sort(key=lambda x: x.get("remediated_at", ""), reverse=True)
            return matches[0]
        time.sleep(2)
    return None


def main() -> None:
    region = os.environ.get("AWS_REGION", "us-east-1")
    sg_id = os.environ["GOVERNED_SG_ID"]
    bucket = os.environ["GOVERNED_BUCKET_NAME"]
    ledger_name = os.environ["COMPLIANCE_LEDGER_TABLE"]
    dlq_url = os.environ["SOAR_DLQ_URL"]

    ec2 = boto3.client("ec2", region_name=region)
    s3 = boto3.client("s3", region_name=region)
    sqs = boto3.client("sqs", region_name=region)
    ledger = boto3.resource("dynamodb", region_name=region).Table(ledger_name)

    print("=== Hardened Live Configuration Drift & Autonomous SOAR Proofs ===\n")

    # --- PROOF 1: Zero False Positives (Benign Private HTTPS Rule) ---
    print("[TEST 1] Injecting compliant private rule (10.50.1.0/24 -> TCP 443)...")
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "10.50.1.0/24", "Description": "Internal HTTPS"}],
        }],
    )
    time.sleep(10)
    assert has_sg_rule(ec2, sg_id, 443, "10.50.1.0/24"), "FALSE POSITIVE: SOAR revoked a benign private rule!"
    ec2.revoke_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 443,
            "ToPort": 443,
            "IpRanges": [{"CidrIp": "10.50.1.0/24"}],
        }],
    )
    print("  [PASS] Proof 1: Benign private rule stayed intact (0 false positives) and was cleaned up.\n")

    # --- PROOF 2: Live Public SSH Drift (AuthorizeSecurityGroupIngress) ---
    print(f"[TEST 2] Injecting CRITICAL drift: opening SSH (TCP 22) to 0.0.0.0/0 on {sg_id}...")
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Simulated Drift Attack"}],
        }],
    )
    assert has_sg_rule(ec2, sg_id, 22, "0.0.0.0/0"), "Failed to inject test SSH rule"
    print("  [DRIFT LIVE] 0.0.0.0/0:22 confirmed open. Waiting for CloudTrail -> EventBridge -> SOAR Lambda...")

    remediated_sg = False
    for _ in range(30):
        if not has_sg_rule(ec2, sg_id, 22, "0.0.0.0/0"):
            remediated_sg = True
            break
        time.sleep(2)
    assert remediated_sg, "TIMEOUT: SOAR Lambda did not revoke 0.0.0.0/0:22 within 60 seconds!"

    sg_ledger = find_ledger_entry(ledger, sg_id, "REVOKED_PUBLIC_INGRESS")
    assert sg_ledger is not None, "Remediation succeeded but audit record missing in DynamoDB Ledger!"
    print(
        f"  [PASS] Proof 2: Public SSH (0.0.0.0/0:22) auto-revoked!\n"
        f"         Control : {sg_ledger['control_id']} ({sg_ledger['severity']})\n"
        f"         Actor   : {sg_ledger['actor_arn']}\n"
        f"         Drift At: {sg_ledger['drift_detected_at']}\n"
        f"         Fixed At: {sg_ledger['remediated_at']}\n"
        f"         MTTR    : {sg_ledger['mttr_seconds']}s\n"
    )

    # --- PROOF 3: ModifySecurityGroupRules Bypass Attack ---
    print(f"[TEST 3] Testing ModifySecurityGroupRules bypass on {sg_id}...")
    auth_resp = ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "10.50.1.5/32", "Description": "Private Bastion"}],
        }],
    )
    sgr_id = auth_resp["SecurityGroupRules"][0]["SecurityGroupRuleId"]
    time.sleep(10)
    assert has_sg_rule(ec2, sg_id, 22, "10.50.1.5/32"), "FALSE POSITIVE: SOAR revoked private bastion SSH!"
    print(f"  [STEP 3A] Private SSH rule ({sgr_id}: 10.50.1.5/32:22) stayed intact (0 false positives).")

    ec2.modify_security_group_rules(
        GroupId=sg_id,
        SecurityGroupRules=[{
            "SecurityGroupRuleId": sgr_id,
            "SecurityGroupRule": {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv4": "0.0.0.0/0",
                "Description": "Simulated ModifySecurityGroupRules Bypass",
            },
        }],
    )
    assert has_sg_rule(ec2, sg_id, 22, "0.0.0.0/0"), "Failed to widen rule to 0.0.0.0/0"
    print(f"  [DRIFT LIVE] Widened {sgr_id} to 0.0.0.0/0:22 via ModifySecurityGroupRules. Waiting for SOAR...")

    remediated_mod = False
    for _ in range(30):
        if not has_sg_rule(ec2, sg_id, 22, "0.0.0.0/0"):
            remediated_mod = True
            break
        time.sleep(2)
    assert remediated_mod, "TIMEOUT: SOAR Lambda did not catch ModifySecurityGroupRules bypass within 60 seconds!"

    mod_ledger = find_ledger_entry(ledger, sg_id, "REVOKED_MODIFIED_PUBLIC_RULE")
    assert mod_ledger is not None, "Bypass revocation succeeded but audit record missing in DynamoDB Ledger!"
    print(
        f"  [PASS] Proof 3: ModifySecurityGroupRules bypass ({sgr_id}) auto-revoked!\n"
        f"         Control : {mod_ledger['control_id']} ({mod_ledger['severity']})\n"
        f"         Actor   : {mod_ledger['actor_arn']}\n"
        f"         Drift At: {mod_ledger['drift_detected_at']}\n"
        f"         Fixed At: {mod_ledger['remediated_at']}\n"
        f"         MTTR    : {mod_ledger['mttr_seconds']}s\n"
    )

    # --- PROOF 4: Live S3 Public Access Block Drift (CIS-AWS-2.1.4) ---
    print(f"[TEST 4] Injecting HIGH drift: weakening S3 Public Access Block on {bucket}...")
    t4_start = datetime.now(timezone.utc).isoformat()
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    print("  [DRIFT SENT] PutBucketPublicAccessBlock(False/False) submitted. Waiting for SOAR Ledger & 4/4 locks...")

    s3_ledger = find_ledger_entry(
        ledger,
        bucket,
        "RESTORED_S3_PUBLIC_ACCESS_BLOCK",
        timeout_sec=60,
        min_remediated_at=t4_start,
    )
    assert s3_ledger is not None, "TIMEOUT: No new S3 remediation entry recorded in DynamoDB Ledger!"

    remediated_s3 = False
    for _ in range(15):
        if all(get_pab_config(s3, bucket).values()):
            remediated_s3 = True
            break
        time.sleep(2)
    assert remediated_s3, "S3 Ledger updated, but Public Access Block flags are not all True!"
    assert s3_ledger is not None, "S3 restoration succeeded but audit record missing in DynamoDB Ledger!"
    print(
        f"  [PASS] Proof 4: All 4 S3 Public Access Block locks auto-restored!\n"
        f"         Control : {s3_ledger['control_id']} ({s3_ledger['severity']})\n"
        f"         Actor   : {s3_ledger['actor_arn']}\n"
        f"         Drift At: {s3_ledger['drift_detected_at']}\n"
        f"         Fixed At: {s3_ledger['remediated_at']}\n"
        f"         MTTR    : {s3_ledger['mttr_seconds']}s\n"
    )

    # --- PROOF 5: SOAR DLQ Health Check ---
    dlq_attrs = sqs.get_queue_attributes(
        QueueUrl=dlq_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    dlq_depth = int(dlq_attrs["ApproximateNumberOfMessages"]) + int(dlq_attrs["ApproximateNumberOfMessagesNotVisible"])
    assert dlq_depth == 0, f"Unexpected failed remediation events in SOAR DLQ: {dlq_depth}"
    print(f"[PASS] SOAR DLQ Depth: {dlq_depth} (0 failed/dropped remediation events)")

    print("\n=== ALL 4 LIVE HARDENED SOAR & BYPASS-DEFENSE PROOFS PASSED ===")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[FAIL] {exc}")
        sys.exit(1)
