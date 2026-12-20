"""
Offline Automated SOAR Auto-Remediation Unit Test Suite (Phase 4 CI).

Tests the real production Lambda handler (cloud/remediator/handler.py) against
mocked EC2, S3, and DynamoDB clients so CI verifies every security boundary,
bypass defense, idempotency guard, and DLQ error-propagation rule with zero
live AWS credentials.
"""

import importlib.util
import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from botocore.exceptions import ClientError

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
        self.raise_error_code: str | None = None

    def revoke_security_group_ingress(
        self,
        GroupId: str,
        IpPermissions: list[dict] | None = None,
        SecurityGroupRuleIds: list[str] | None = None,
    ):
        if self.raise_error_code:
            raise ClientError(
                {"Error": {"Code": self.raise_error_code, "Message": "Simulated EC2 error"}},
                "RevokeSecurityGroupIngress",
            )
        call = {"GroupId": GroupId}
        if IpPermissions is not None:
            call["IpPermissions"] = IpPermissions
        if SecurityGroupRuleIds is not None:
            call["SecurityGroupRuleIds"] = SecurityGroupRuleIds
        self.revoked_calls.append(call)


class FakeS3Client:
    def __init__(self):
        self.pab_calls: list[dict] = []

    def put_public_access_block(self, Bucket: str, PublicAccessBlockConfiguration: dict):
        self.pab_calls.append({"Bucket": Bucket, "Config": PublicAccessBlockConfiguration})


class FakeLedgerTable:
    """Simulates DynamoDB atomic Conditional Write (attribute_not_exists(incident_id))."""

    def __init__(self):
        self.items: list[dict] = []
        self.items_by_id: dict[str, dict] = {}

    def put_item(self, Item: dict, ConditionExpression: str | None = None):
        incident_id = Item["incident_id"]
        if ConditionExpression == "attribute_not_exists(incident_id)" and incident_id in self.items_by_id:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Duplicate incident_id"}},
                "PutItem",
            )
        self.items.append(Item)
        self.items_by_id[incident_id] = Item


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

    def test_01_public_ssh_revoked_and_logged_with_masked_account(self):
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

    def test_02_public_ipv6_rdp_revoked_cis_5_3(self):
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

    def test_03_benign_private_rule_left_intact_zero_false_positives(self):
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

    def test_04_mixed_ingress_surgically_revokes_only_public_ssh(self):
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

    def test_05_modify_sg_rules_bypass_revoked_by_rule_id(self):
        event = make_cloudtrail_event(
            "ModifySecurityGroupRules",
            {
                "ModifySecurityGroupRulesRequest": {
                    "GroupId": "sg-unit-governed-01",
                    "SecurityGroupRule": {
                        "item": [{
                            "SecurityGroupRuleId": "sgr-bypass-01",
                            "SecurityGroupRule": {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "CidrIpv4": "0.0.0.0/0",
                            },
                        }]
                    },
                }
            },
            event_id="evt-modify-05",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(res["control_id"], "CIS-AWS-5.2")
        self.assertEqual(self.fake_ec2.revoked_calls[0]["SecurityGroupRuleIds"], ["sgr-bypass-01"])
        self.assertEqual(self.fake_ledger.items[0]["action_taken"], "REVOKED_MODIFIED_PUBLIC_RULE")

    def test_06_modify_sg_rules_private_change_left_intact(self):
        event = make_cloudtrail_event(
            "ModifySecurityGroupRules",
            {
                "ModifySecurityGroupRulesRequest": {
                    "GroupId": "sg-unit-governed-01",
                    "SecurityGroupRule": {
                        "item": [{
                            "SecurityGroupRuleId": "sgr-private-02",
                            "SecurityGroupRule": {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "CidrIpv4": "10.50.2.10/32",
                            },
                        }]
                    },
                }
            },
            event_id="evt-modify-06",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "compliant_no_action")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)

    def test_07_weakened_s3_public_access_block_restored(self):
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
            event_id="evt-s3-07",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(res["control_id"], "CIS-AWS-2.1.4")
        self.assertEqual(len(self.fake_s3.pab_calls), 1)
        self.assertTrue(all(self.fake_s3.pab_calls[0]["Config"].values()))
        self.assertEqual(self.fake_ledger.items[0]["action_taken"], "RESTORED_S3_PUBLIC_ACCESS_BLOCK")

    def test_08_deleted_s3_public_access_block_restored(self):
        event = make_cloudtrail_event(
            "DeleteBucketPublicAccessBlock",
            {"bucketName": "unit-governed-app-bucket"},
            event_id="evt-s3-08",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "remediated")
        self.assertEqual(len(self.fake_s3.pab_calls), 1)
        self.assertIn("ALL_DELETED", self.fake_ledger.items[0]["details"])

    def test_09_anti_recursion_ignores_own_soar_role(self):
        event = make_cloudtrail_event(
            "PutBucketPublicAccessBlock",
            {"bucketName": "unit-governed-app-bucket"},
            actor_arn="arn:aws:sts::123456789012:assumed-role/cloud-compliance-soar-unit-remediator-role/lambda-run",
            event_id="evt-self-09",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "skipped_self")
        self.assertEqual(len(self.fake_s3.pab_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)

    def test_10_out_of_scope_resource_ignored(self):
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
            event_id="evt-scope-10",
        )
        res = remediator.lambda_handler(event, None)

        self.assertEqual(res["status"], "ignored_out_of_scope")
        self.assertEqual(len(self.fake_ec2.revoked_calls), 0)
        self.assertEqual(len(self.fake_ledger.items), 0)

    def test_11_idempotent_duplicate_delivery_and_already_revoked_handled(self):
        # 11a. Duplicate EventBridge delivery for same S3 eventID must not overwrite ledger
        s3_event = make_cloudtrail_event(
            "DeleteBucketPublicAccessBlock",
            {"bucketName": "unit-governed-app-bucket"},
            event_id="evt-dup-11a",
        )
        first = remediator.lambda_handler(s3_event, None)
        second = remediator.lambda_handler(s3_event, None)
        self.assertEqual(first["status"], "remediated")
        self.assertEqual(second["status"], "already_remediated")
        self.assertEqual(len(self.fake_ledger.items), 1)

        # 11b. Duplicate EC2 delivery when rule is already gone returns already_remediated cleanly
        self.fake_ec2.raise_error_code = "InvalidPermission.NotFound"
        sg_event = make_cloudtrail_event(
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
            event_id="evt-dup-11b",
        )
        dup_sg = remediator.lambda_handler(sg_event, None)
        self.assertEqual(dup_sg["status"], "already_remediated")

    def test_12_transient_aws_error_propagates_to_soar_dlq(self):
        self.fake_ec2.raise_error_code = "RequestLimitExceeded"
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
            event_id="evt-transient-12",
        )
        with self.assertRaises(ClientError):
            remediator.lambda_handler(event, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
