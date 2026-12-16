"""
Live Configuration Drift Injection & Autonomous SOAR Verification Suite (Phase 2).

Runs 3 real-world tests against deployed AWS infrastructure:
1. Zero False Positives: Adds a compliant private HTTPS rule (10.50.1.0/24:443)
   and verifies SOAR leaves it intact.
2. Live CIS-AWS-5.2 Drift: Opens SSH (port 22) to 0.0.0.0/0 and proves autonomous
   revocation + DynamoDB Compliance Ledger MTTR logging.
3. Live CIS-AWS-2.1.4 Drift: Weakens S3 Public Access Block and proves autonomous
   restoration of all 4 protections + DynamoDB Compliance Ledger MTTR logging.
"""

import os
import sys
import time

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


def find_ledger_entry(ledger_table, resource_id: str, action_taken: str, timeout_sec: int = 30) -> dict | None:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        items = ledger_table.scan().get("Items", [])
        matches = [
            it for it in items
            if it.get("resource_id") == resource_id and it.get("action_taken") == action_taken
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

    ec2 = boto3.client("ec2", region_name=region)
    s3 = boto3.client("s3", region_name=region)
    ledger = boto3.resource("dynamodb", region_name=region).Table(ledger_name)

    print("=== Phase 2: Live Configuration Drift & Autonomous SOAR Proofs ===\n")

    # --- PROOF 1: Zero False Positives (Benign Private Rule) ---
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

    # --- PROOF 2: Live Public SSH Drift (CIS-AWS-5.2) ---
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
    for _ in range(30):  # up to 60s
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

    # --- PROOF 3: Live S3 Public Access Block Drift (CIS-AWS-2.1.4) ---
    print(f"[TEST 3] Injecting HIGH drift: weakening S3 Public Access Block on {bucket}...")
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    cfg_before = get_pab_config(s3, bucket)
    assert cfg_before["BlockPublicAcls"] is False, "Failed to inject S3 drift"
    print("  [DRIFT LIVE] BlockPublicAcls=False & IgnorePublicAcls=False confirmed. Waiting for SOAR Lambda...")

    remediated_s3 = False
    for _ in range(30):  # up to 60s
        cfg_now = get_pab_config(s3, bucket)
        if all(cfg_now.values()):
            remediated_s3 = True
            break
        time.sleep(2)
    assert remediated_s3, "TIMEOUT: SOAR Lambda did not restore S3 Public Access Block within 60 seconds!"

    s3_ledger = find_ledger_entry(ledger, bucket, "RESTORED_S3_PUBLIC_ACCESS_BLOCK")
    assert s3_ledger is not None, "S3 restoration succeeded but audit record missing in DynamoDB Ledger!"
    print(
        f"  [PASS] Proof 3: All 4 S3 Public Access Block locks auto-restored!\n"
        f"         Control : {s3_ledger['control_id']} ({s3_ledger['severity']})\n"
        f"         Actor   : {s3_ledger['actor_arn']}\n"
        f"         Drift At: {s3_ledger['drift_detected_at']}\n"
        f"         Fixed At: {s3_ledger['remediated_at']}\n"
        f"         MTTR    : {s3_ledger['mttr_seconds']}s\n"
    )

    print("=== ALL 3 LIVE AUTONOMOUS SOAR & MTTR PROOFS PASSED ===")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[FAIL] {exc}")
        sys.exit(1)
