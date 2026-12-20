"""
Event-Driven Cloud Compliance & Autonomous SOAR Engine (AWS Lambda).

Reacts in real time to AWS CloudTrail management events routed via EventBridge:
1. CIS AWS 5.2 / 5.3 (AuthorizeSecurityGroupIngress Drift):
   Surgically revokes ONLY public (0.0.0.0/0 or ::/0) ingress rules exposing
   SSH (22), RDP (3389), or all traffic (-1). Leaves private/compliant rules intact.
2. CIS AWS 5.2 / 5.3 (ModifySecurityGroupRules Bypass Defense):
   Catches attackers who first create a benign private rule and later widen it
   to 0.0.0.0/0 or ::/0 via ModifySecurityGroupRules; revokes by SecurityGroupRuleId.
3. CIS AWS 2.1.4 (S3 Public Access Block Drift):
   Immediately restores all 4 S3 Public Access Block flags to True if weakened or deleted.
4. Idempotent Compliance Ledger & DLQ Safety:
   - Uses ConditionExpression='attribute_not_exists(incident_id)' so duplicate EventBridge
     deliveries never overwrite the original audit record or MTTR.
   - Treats InvalidPermission.NotFound / InvalidSecurityGroupRuleId.NotFound as safe
     idempotent skips; re-raises transient errors so failed events route to the SOAR DLQ.
"""

import json
import os
import re
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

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
ALREADY_REVOKED_CODES = {
    "InvalidPermission.NotFound",
    "InvalidSecurityGroupRuleId.NotFound",
}


def mask_account_id(text: str) -> str:
    return re.sub(r":\d{12}:", ":************:", text)


def _case_get(mapping: dict, target_key: str, default=None):
    target_lower = target_key.lower()
    for key, val in mapping.items():
        if key.lower() == target_lower:
            return val
    return default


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


def _matched_controls_for_rule(proto: str, from_port, to_port) -> set[str]:
    matched = set()
    if proto in ("-1", "all"):
        matched.update(["CIS-AWS-5.2", "CIS-AWS-5.3"])
    elif from_port is not None and to_port is not None:
        fp, tp = int(from_port), int(to_port)
        for port, control_id in RESTRICTED_PORTS.items():
            if fp <= port <= tp:
                matched.add(control_id)
    return matched


def _extract_ingress_items(req_params: dict) -> list[dict]:
    """Normalize both nested (ipPermissions.items) and flat CloudTrail EC2 formats."""
    ip_perms = req_params.get("ipPermissions")
    if isinstance(ip_perms, dict) and isinstance(ip_perms.get("items"), list):
        return ip_perms["items"]
    if isinstance(ip_perms, list):
        return ip_perms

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

        matched_controls = _matched_controls_for_rule(proto, from_port, to_port)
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


def _extract_modify_sg_request(req_params: dict) -> tuple[str | None, list[dict]]:
    """Normalize CloudTrail ModifySecurityGroupRules payloads across CLI/SDK variants."""
    wrapper = _case_get(req_params, "ModifySecurityGroupRulesRequest")
    root = wrapper if isinstance(wrapper, dict) else req_params

    group_id = _case_get(root, "GroupId")
    raw_rules = _case_get(root, "SecurityGroupRule")
    if raw_rules is None:
        raw_rules = _case_get(root, "SecurityGroupRules")

    if isinstance(raw_rules, dict):
        nested_items = _case_get(raw_rules, "item")
        if nested_items is None:
            nested_items = _case_get(raw_rules, "items")
        if isinstance(nested_items, list):
            rules = nested_items
        elif isinstance(nested_items, dict):
            rules = [nested_items]
        else:
            rules = [raw_rules]
    elif isinstance(raw_rules, list):
        rules = raw_rules
    else:
        rules = []

    return group_id, rules


def _find_offending_modified_rules(rules: list[dict]) -> tuple[list[str], list[str], list[dict]]:
    """Return (rule_ids_to_revoke, cis_control_ids, audit_details) for ModifySecurityGroupRules."""
    offending_ids = []
    controls = set()
    details = []

    for entry in rules:
        if not isinstance(entry, dict):
            continue
        rule_id = _case_get(entry, "SecurityGroupRuleId")
        rule_spec = _case_get(entry, "SecurityGroupRule")
        if not isinstance(rule_spec, dict):
            rule_spec = entry

        proto = str(_case_get(rule_spec, "IpProtocol", "")).lower()
        from_port = _case_get(rule_spec, "FromPort")
        to_port = _case_get(rule_spec, "ToPort")

        matched_controls = _matched_controls_for_rule(proto, from_port, to_port)
        if not matched_controls:
            continue

        cidr_v4 = _case_get(rule_spec, "CidrIpv4")
        cidr_v6 = _case_get(rule_spec, "CidrIpv6")
        if cidr_v4 not in PUBLIC_CIDRS_V4 and cidr_v6 not in PUBLIC_CIDRS_V6:
            continue

        if rule_id:
            offending_ids.append(str(rule_id))
            controls.update(matched_controls)
            details.append({
                "security_group_rule_id": str(rule_id),
                "ip_protocol": proto,
                "from_port": from_port,
                "to_port": to_port,
                "cidr": cidr_v4 if cidr_v4 in PUBLIC_CIDRS_V4 else cidr_v6,
            })

    return offending_ids, sorted(controls), details


def _is_s3_pab_weakened(event_name: str, req_params: dict) -> tuple[bool, list[str]]:
    """Return (is_violation, weakened_flag_names) for S3 Public Access Block changes."""
    if event_name == "DeleteBucketPublicAccessBlock":
        return True, ["ALL_DELETED"]

    config = _case_get(req_params, "publicAccessBlockConfiguration")
    if not isinstance(config, dict):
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
) -> tuple[dict, bool]:
    """Write once to the Compliance Ledger (idempotent — never overwrites an existing incident)."""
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
    try:
        LEDGER_TABLE.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(incident_id)",
        )
        return item, True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            print(f"[IDEMPOTENT-SKIP] Compliance Ledger already contains incident_id={incident_id}")
            return item, False
        raise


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

    # --- CASE 1: AuthorizeSecurityGroupIngress Drift (CIS 5.2 / 5.3) ---
    if event_name == "AuthorizeSecurityGroupIngress":
        group_id = req_params.get("groupId")
        if group_id != GOVERNED_SG_ID:
            return {"status": "ignored_out_of_scope", "group_id": group_id}

        offending_perms, controls = _find_offending_sg_permissions(req_params)
        if not offending_perms:
            print(f"[COMPLIANT] Benign ingress rule on {group_id} left intact (zero false positives).")
            return {"status": "compliant_no_action", "group_id": group_id}

        try:
            ec2.revoke_security_group_ingress(
                GroupId=group_id,
                IpPermissions=offending_perms,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ALREADY_REVOKED_CODES:
                print(f"[IDEMPOTENT-SKIP] Rule already revoked on {group_id} (event_id={event_id})")
                return {"status": "already_remediated", "control_id": "/".join(controls)}
            raise

        remediated_dt = datetime.now(timezone.utc)
        ledger_item, is_new = _record_ledger(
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
        if not is_new:
            return {"status": "already_remediated", "control_id": ledger_item["control_id"]}

        print(
            f"[REMEDIATED] {ledger_item['control_id']} on {group_id} | "
            f"MTTR={ledger_item['mttr_seconds']}s | actor={ledger_item['actor_arn']}"
        )
        return {
            "status": "remediated",
            "control_id": ledger_item["control_id"],
            "mttr_seconds": float(ledger_item["mttr_seconds"]),
        }

    # --- CASE 2: ModifySecurityGroupRules Bypass Defense (CIS 5.2 / 5.3) ---
    if event_name == "ModifySecurityGroupRules":
        group_id, rules = _extract_modify_sg_request(req_params)
        if group_id != GOVERNED_SG_ID:
            return {"status": "ignored_out_of_scope", "group_id": group_id}

        offending_ids, controls, audit_details = _find_offending_modified_rules(rules)
        if not offending_ids:
            print(f"[COMPLIANT] Modified rule(s) on {group_id} stayed non-public/compliant.")
            return {"status": "compliant_no_action", "group_id": group_id}

        try:
            ec2.revoke_security_group_ingress(
                GroupId=group_id,
                SecurityGroupRuleIds=offending_ids,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ALREADY_REVOKED_CODES:
                print(f"[IDEMPOTENT-SKIP] Modified rule(s) already revoked on {group_id} (event_id={event_id})")
                return {"status": "already_remediated", "control_id": "/".join(controls)}
            raise

        remediated_dt = datetime.now(timezone.utc)
        ledger_item, is_new = _record_ledger(
            incident_id=event_id,
            event_time=event_time,
            remediated_dt=remediated_dt,
            control_id="/".join(controls),
            severity="CRITICAL",
            event_name=event_name,
            resource_id=group_id,
            actor_arn=actor_arn,
            source_ip=source_ip,
            action_taken="REVOKED_MODIFIED_PUBLIC_RULE",
            details=json.dumps(audit_details),
        )
        if not is_new:
            return {"status": "already_remediated", "control_id": ledger_item["control_id"]}

        print(
            f"[REMEDIATED-BYPASS] {ledger_item['control_id']} on {group_id} (rules={offending_ids}) | "
            f"MTTR={ledger_item['mttr_seconds']}s | actor={ledger_item['actor_arn']}"
        )
        return {
            "status": "remediated",
            "control_id": ledger_item["control_id"],
            "mttr_seconds": float(ledger_item["mttr_seconds"]),
        }

    # --- CASE 3: S3 Public Access Block Drift (CIS 2.1.4) ---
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
        ledger_item, is_new = _record_ledger(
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
        if not is_new:
            return {"status": "already_remediated", "control_id": "CIS-AWS-2.1.4"}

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
