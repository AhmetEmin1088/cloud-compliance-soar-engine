"""Starter stub for Phase 1 infrastructure verification (upgraded to full SOAR in Phase 2)."""
import json
import os


def lambda_handler(event, context):
    detail = event.get("detail", {})
    print(
        json.dumps({
            "status": "phase1-soar-wiring-online",
            "event_name": detail.get("eventName", "manual-smoke-test"),
            "ledger_table": os.environ.get("COMPLIANCE_LEDGER_TABLE"),
        })
    )
    return {
        "status": "phase1-soar-wiring-online",
        "ledger_configured": bool(os.environ.get("COMPLIANCE_LEDGER_TABLE")),
        "sg_configured": bool(os.environ.get("GOVERNED_SG_ID")),
        "bucket_configured": bool(os.environ.get("GOVERNED_BUCKET_NAME")),
    }
