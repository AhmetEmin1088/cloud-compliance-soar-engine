"""
Offline Automated SOAR Auto-Remediation Unit Test Suite (Phase 4 CI).

Tests the real production Lambda handler (cloud/remediator/handler.py) against
mocked EC2, S3, and DynamoDB clients so CI verifies every security boundary
with zero live AWS credentials.
"""

import importlib.util
import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Set safe dummy environment variables before importing the production Lambda handler
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ["GOVERNED_SG_ID"] = "sg-unit-governed-01"
os.environ["GOVERNED_BUCKET_NAME"] = "unit-governed-app-bucket"
os.environ["COMPLIANCE_LEDGER_TABLE"] = "unit-compliance-ledger"
os.environ["SOAR_ROLE_NAME"] = "cloud-compliance-soar-unit-remediator-role"

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("remediator_handler", ROOT / "cloud/remediator/handler.py")
remediator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(remediator)


class FakeEC2Client:
    def __init__(self):
        self.revoked_calls: list[dict] = []

    def revoke_security_group_ingress(self, GroupId: str, IpPermissions: list[dict]):
        self.revoked_calls.append({"GroupId": GroupId, "IpPermissions": IpPermissions})


class FakeS3Client:
    def __init__(self):
        self.pab_calls: list[dict] = []

    def put_public_access_block(self, Bucket: str, PublicAccessBlockConfiguration: dict):
        self.pab_calls.append({"Bucket": Bucket, "Config": PublicAccessBlockConfiguration})


class FakeLedgerTable:
    def __init__(self):
        self.items: list[dict] = []

    def put_item(self, Item: dict):
        self.items.append(Item)


def recent_event_time(seconds_ago: int = 5) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_cloudtrail_event(
    event_name: str,
    req_params: dict,
    actor_arn: str = "arn:aws:iam::123456789012:user/developer-test",
    event_id: str = "evt-unit-001",
) -> dict:
    return {
        "detail": {
            "eventID": event_id,
            "eventName": event_name,
            "eventTime": recent_event_time(5),
            "sourceIPAddress": "203.0.113.10",
            "userIdentity": {"arn": actor_arn},
            "requestParameters": req_params,
        }
    }


class TestSOARAutoRemediation(unittest.TestCase):
    def setUp(self):
        self.fake_ec2 = FakeEC2Client()
        self.fake_s3 = FakeS3Client()
        self.fake_ledger = FakeLedgerTable()

        remediator.ec2 = self.fake_ec2
        remediator.s3 = self.fake_s3
        remediator.LEDGER_TABLE = self.fake_ledger

    def test_1_public_ssh_revoked_and_logged_with_masked_account(self):
        event = make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-unit-governed-01",
                "ipPermissions": {
                    "items": [{
                        "ipProtocol": "tcp",
                        "fromPort": 22,
                        "toPort": 22,
                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                    }]
                },
            },
            event_id="evt-ssh-01",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(res["control_id"], "CIS-AWS-5.2")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 1)
        self.assertEqual(len(self.fake_ledger.items), 1)
        self.assertEqual(self.fake_ledger.items[0]["actor_arn"], "arn:aws:iam::************:user/developer-test")
        self.assertGreaterEqual(float(self.fake_ledger.items[0]["mttr_seconds"]), 0.0)

    def test_2_public_ipv6_rdp_revoked_cis_5_3(self):
        event = make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-unit-governed-01",
                "ipPermissions": {
                    "items": [{
                        "ipProtocol": "tcp",
                        "fromPort": 3389,
                        "toPort": 3389,
                        "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]},
                    }]
                },
            },
            event_id="evt-rdp-02",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(res["control_id"], "CIS-AWS-5.3")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 1)
        self.assertEqual(self.fake_ec2.revoked_calls[0]["IpPermissions"][0]["Ipv6Ranges"], [{"CidrIpv6": "::/0"}])

    def test_3_benign_private_rule_left_intact_zero_false_positives(self):
        event = make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-unit-governed-01",
                "ipPermissions": {
                    "items": [{
                        "ipProtocol": "tcp",
                        "fromPort": 443,
                        "toPort": 443,
                        "ipRanges": {"items": [{"cidrIp": "10.50.1.0/24"}]},
                    }]
                },
            },
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "compliant_no_action")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)

    def test_4_mixed_ingress_surgically_revokes_only_public_ssh(self):
        event = make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-unit-governed-01",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 443,
                            "toPort": 443,
                            "ipRanges": {"items": [{"cidrIp": "10.50.1.0/24"}]},
                        },
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 22,
                            "toPort": 22,
                            "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                        },
                    ]
                },
            },
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        revoked_perms = self.fake_ec2.revoked_calls[0]["IpPermissions"]
        self.assertEqual(len(revoked_perms), 1)
        self.assertEqual(revoked_perms[0]["FromPort"], 22)

    def test_5_weakened_s3_public_access_block_restored(self):
        event = make_cloudtrail_event(
            "PutBucketPublicAccessBlock",
            {
                "bucketName": "unit-governed-app-bucket",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(res["control_id"], "CIS-AWS-2.1.4")
        self.assertEqual(len(self.fake_s3.pab_calls), 1)
        self.assertTrue(all(self.fake_s3.pab_calls[0]["Config"].values()))
        self.assertEqual(self.fake_ledger.items[0]["action_taken"], "RESTORED_S3_PUBLIC_ACCESS_BLOCK")

    def test_6_deleted_s3_public_access_block_restored(self):
        event = make_cloudtrail_event(
            "DeleteBucketPublicAccessBlock",
            {"bucketName": "unit-governed-app-bucket"},
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(len(self.fake_s3.pab_calls), 1)
        self.assertIn("ALL_DELETED", self.fake_ledger.items[0]["details"])

    def test_7_anti_recursion_ignores_own_soar_role(self):
        event = make_cloudtrail_event(
            "PutBucketPublicAccessBlock",
            {"bucketName": "unit-governed-app-bucket"},
            actor_arn="arn:aws:sts::123456789012:assumed-role/cloud-compliance-soar-unit-remediator-role/lambda-run",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "skipped_self")
        self.assertEqual(len(self.fake_s3.pab_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)

    def test_8_out_of_scope_resource_ignored(self):
        event = make_cloudtrail_event(
            "AuthorizeSecurityGroupIngress",
            {
                "groupId": "sg-unrelated-other-app",
                "ipPermissions": {
                    "items": [{
                        "ipProtocol": "tcp",
                        "fromPort": 22,
                        "toPort": 22,
                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                    }]
                },
            },
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "ignored_out_of_scope")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
