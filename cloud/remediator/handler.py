"""
Event-Driven Cloud Compliance & Autonomous SOAR Engine (AWS Lambda).

Reacts in real time to AWS CloudTrail management events routed via EventBridge:
1. CIS AWS 5.2 / 5.3 (EC2 Security Group Drift):
   Surgically revokes ONLY public (0.0.0.0/0 or ::/0) ingress rules exposing
   SSH (22), RDP (3389), or all traffic (-1). Leaves private/compliant rules intact.
2. CIS AWS 2.1.4 (S3 Public Access Block Drift):
   Immediately restores all 4 S3 Public Access Block flags to True if weakened or deleted.
3. Compliance Ledger & MTTR:
   Calculates exact MTTR (eventTime -> remediatedAt) and writes an audit record
   to the KMS-encrypted DynamoDB Compliance Ledger.
"""

import json
import os
import re
from datetime import datetime, timezone
from decimal import Decimal

import boto3

ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")

GOVERNED_SG_ID = os.environ["GOVERNED_SG_ID"]
GOVERNED_BUCKET_NAME = os.environ["GOVERNED_BUCKET_NAME"]
LEDGER_TABLE = dynamodb.Table(os.environ["COMPLIANCE_LEDGER_TABLE"])
SOAR_ROLE_NAME = os.environ.get("SOAR_ROLE_NAME", "")

RESTRICTED_PORTS = {22: "CIS-AWS-5.2", 3389: "CIS-AWS-5.3"}
PUBLIC_CIDRS_V4 = {"0.0.0.0/0"}
PUBLIC_CIDRS_V6 = {"::/0"}
PAB_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def mask_account_id(text: str) -> str:
    return re.sub(r":\d{12}:", ":************:", text)


def _to_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def _compute_mttr_seconds(event_time_str: str | None, remediated_dt: datetime) -> Decimal:
    if not event_time_str:
        return Decimal("0.0")
    drift_dt = datetime.fromisoformat(event_time_str.replace("Z", "+00:00"))
    delta = max(0.0, (remediated_dt - drift_dt).total_seconds())
    return Decimal(f"{delta:.2f}")


def _extract_ingress_items(req_params: dict) -> list[dict]:
    """Normalize both nested (ipPermissions.items) and flat CloudTrail EC2 formats."""
    ip_perms = req_params.get("ipPermissions")
    if isinstance(ip_perms, dict) and isinstance(ip_perms.get("items"), list):
        return ip_perms["items"]
    if isinstance(ip_perms, list):
        return ip_perms

    # Legacy flat CLI parameters fallback
    if req_params.get("cidrIp") or req_params.get("ipProtocol"):
        item = {
            "ipProtocol": req_params.get("ipProtocol", "tcp"),
            "fromPort": req_params.get("fromPort"),
            "toPort": req_params.get("toPort"),
            "ipRanges": {"items": [{"cidrIp": req_params["cidrIp"]}]} if req_params.get("cidrIp") else {},
        }
        return [item]
    return []


def _find_offending_sg_permissions(req_params: dict) -> tuple[list[dict], list[str]]:
    """Return ONLY public SSH/RDP/all-traffic IpPermissions to revoke + matched CIS control IDs."""
    offending = []
    controls = set()

    for item in _extract_ingress_items(req_params):
        proto = str(item.get("ipProtocol", "")).lower()
        from_port = item.get("fromPort")
        to_port = item.get("toPort")

        matched_controls = set()
        if proto in ("-1", "all"):
            matched_controls.update(["CIS-AWS-5.2", "CIS-AWS-5.3"])
        elif from_port is not None and to_port is not None:
            fp, tp = int(from_port), int(to_port)
            for port, control_id in RESTRICTED_PORTS.items():
                if fp <= port <= tp:
                    matched_controls.add(control_id)

        if not matched_controls:
            continue

        raw_v4 = item.get("ipRanges", {})
        v4_items = raw_v4.get("items", []) if isinstance(raw_v4, dict) else (raw_v4 if isinstance(raw_v4, list) else [])
        bad_v4 = [{"CidrIp": r["cidrIp"]} for r in v4_items if r.get("cidrIp") in PUBLIC_CIDRS_V4]

        raw_v6 = item.get("ipv6Ranges", {})
        v6_items = raw_v6.get("items", []) if isinstance(raw_v6, dict) else (raw_v6 if isinstance(raw_v6, list) else [])
        bad_v6 = [{"CidrIpv6": r["cidrIpv6"]} for r in v6_items if r.get("cidrIpv6") in PUBLIC_CIDRS_V6]

        if not bad_v4 and not bad_v6:
            continue

        revoke_perm = {"IpProtocol": proto}
        if proto not in ("-1", "all"):
            revoke_perm["FromPort"] = int(from_port)
            revoke_perm["ToPort"] = int(to_port)
        if bad_v4:
            revoke_perm["IpRanges"] = bad_v4
        if bad_v6:
            revoke_perm["Ipv6Ranges"] = bad_v6

        offending.append(revoke_perm)
        controls.update(matched_controls)

    return offending, sorted(controls)


def _is_s3_pab_weakened(event_name: str, req_params: dict) -> tuple[bool, list[str]]:
    """Return (is_violation, weakened_flag_names) for S3 Public Access Block changes."""
    if event_name == "DeleteBucketPublicAccessBlock":
        return True, ["ALL_DELETED"]

    # CloudTrail keys may vary in casing across SDKs/Console
    config = None
    for key, val in req_params.items():
        if key.lower() == "publicaccessblockconfiguration" and isinstance(val, dict):
            config = val
            break

    if not config:
        return True, ["MISSING_CONFIGURATION"]

    lower_cfg = {k.lower(): _to_bool(v) for k, v in config.items()}
    weakened = [flag for flag in PAB_KEYS if not lower_cfg.get(flag.lower(), False)]
    return bool(weakened), weakened


def _record_ledger(
    incident_id: str,
    event_time: str | None,
    remediated_dt: datetime,
    control_id: str,
    severity: str,
    event_name: str,
    resource_id: str,
    actor_arn: str,
    source_ip: str,
    action_taken: str,
    details: str,
) -> dict:
    mttr = _compute_mttr_seconds(event_time, remediated_dt)
    item = {
        "incident_id": incident_id,
        "drift_detected_at": event_time or remediated_dt.isoformat(),
        "remediated_at": remediated_dt.isoformat(),
        "mttr_seconds": mttr,
        "control_id": control_id,
        "severity": severity,
        "event_name": event_name,
        "resource_id": resource_id,
        "actor_arn": mask_account_id(actor_arn),
        "source_ip": source_ip,
        "action_taken": action_taken,
        "status": "REMEDIATED",
        "details": details,
    }
    LEDGER_TABLE.put_item(Item=item)
    return item


def lambda_handler(event, context):
    detail = event.get("detail") or {}
    event_name = detail.get("eventName", "")
    event_id = detail.get("eventID", f"manual-{int(datetime.now(timezone.utc).timestamp())}")
    event_time = detail.get("eventTime")
    req_params = detail.get("requestParameters") or {}
    actor_arn = (detail.get("userIdentity") or {}).get("arn", "unknown")
    source_ip = detail.get("sourceIPAddress", "unknown")

    # Defense-in-depth anti-recursion check (backup to EventBridge filter)
    if SOAR_ROLE_NAME and f":assumed-role/{SOAR_ROLE_NAME}/" in actor_arn:
        print(f"[SKIP-SELF] Ignoring remediation API call by SOAR role ({event_name})")
        return {"status": "skipped_self"}

    # --- CASE 1: EC2 Security Group Public SSH/RDP Drift (CIS 5.2 / 5.3) ---
    if event_name == "AuthorizeSecurityGroupIngress":
        group_id = req_params.get("groupId")
        if group_id != GOVERNED_SG_ID:
            return {"status": "ignored_out_of_scope", "group_id": group_id}

        offending_perms, controls = _find_offending_sg_permissions(req_params)
        if not offending_perms:
            print(f"[COMPLIANT] Benign ingress rule on {group_id} left intact (zero false positives).")
            return {"status": "compliant_no_action", "group_id": group_id}

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=offending_perms,
        )
        remediated_dt = datetime.now(timezone.utc)
        ledger_item = _record_ledger(
            incident_id=event_id,
            event_time=event_time,
            remediated_dt=remediated_dt,
            control_id="/".join(controls),
            severity="CRITICAL",
            event_name=event_name,
            resource_id=group_id,
            actor_arn=actor_arn,
            source_ip=source_ip,
            action_taken="REVOKED_PUBLIC_INGRESS",
            details=json.dumps(offending_perms),
        )
        print(
            f"[REMEDIATED] {ledger_item['control_id']} on {group_id} | "
            f"MTTR={ledger_item['mttr_seconds']}s | actor={ledger_item['actor_arn']}"
        )
        return {
            "status": "remediated",
            "control_id": ledger_item["control_id"],
            "mttr_seconds": float(ledger_item["mttr_seconds"]),
        }

    # --- CASE 2: S3 Public Access Block Drift (CIS 2.1.4) ---
    if event_name in ("PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"):
        bucket_name = req_params.get("bucketName")
        if bucket_name != GOVERNED_BUCKET_NAME:
            return {"status": "ignored_out_of_scope", "bucket_name": bucket_name}

        is_violation, weakened_flags = _is_s3_pab_weakened(event_name, req_params)
        if not is_violation:
            print(f"[COMPLIANT] S3 Public Access Block on {bucket_name} already fully enforced.")
            return {"status": "compliant_no_action", "bucket_name": bucket_name}

        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        remediated_dt = datetime.now(timezone.utc)
        ledger_item = _record_ledger(
            incident_id=event_id,
            event_time=event_time,
            remediated_dt=remediated_dt,
            control_id="CIS-AWS-2.1.4",
            severity="HIGH",
            event_name=event_name,
            resource_id=bucket_name,
            actor_arn=actor_arn,
            source_ip=source_ip,
            action_taken="RESTORED_S3_PUBLIC_ACCESS_BLOCK",
            details=f"Restored all 4 flags after weakening: {', '.join(weakened_flags)}",
        )
        print(
            f"[REMEDIATED] CIS-AWS-2.1.4 on {bucket_name} | "
            f"MTTR={ledger_item['mttr_seconds']}s | actor={ledger_item['actor_arn']}"
        )
        return {
            "status": "remediated",
            "control_id": "CIS-AWS-2.1.4",
            "mttr_seconds": float(ledger_item["mttr_seconds"]),
        }

    print(f"[IGNORED] Unhandled event_name={event_name}")
    return {"status": "ignored", "event_name": event_name}
