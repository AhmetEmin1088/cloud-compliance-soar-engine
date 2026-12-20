# Event-Driven Cloud Compliance & Auto-Remediation Engine (CSPM + SOAR)

**Prevent cloud misconfigurations before deployment — and automatically fix live security drift in under 7 seconds.**

## What Problem Does This Solve?
Even when an AWS environment starts out secure, mistakes happen over time. A developer debugging an issue might accidentally open **SSH (port 22) to the entire internet (`0.0.0.0/0`)** or turn off **S3 Public Access Block** in the AWS Console and forget to revert it. This is called **Configuration Drift**, and automated internet scanners find exposed cloud resources within minutes.

This project solves configuration drift using **two automated layers of defense** aligned with **CIS AWS Benchmarks**:

1. **Preventive Layer (Before Deployment — Policy-as-Code):** Before Terraform deploys anything to AWS, **OPA / Conftest** scans the Terraform plan against 5 security policies. Any code trying to expose public SSH/RDP, weaken S3 locks, disable KMS key rotation, misconfigure CloudTrail, or grant wildcard IAM permissions (`*`) is **blocked automatically**.
2. **Reactive Layer (Live in AWS — Autonomous SOAR):** If someone bypasses Terraform and makes a risky manual change in the AWS Console or CLI, **AWS CloudTrail** records it, **AWS EventBridge** triggers a Python **AWS Lambda** function in real time, and Lambda **automatically reverses the dangerous change in seconds**. Every incident—including who made the change and the exact **MTTR** (Mean Time to Remediate)—is saved to an encrypted **DynamoDB Compliance Ledger**.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Preventive["Layer 1: Preventive (Before Deployment)"]
        TF["Terraform Plan JSON"] --> OPA["OPA / Conftest<br/>(5 CIS Rego Policies)"]
        OPA -->|"Violation Found"| BLK["Blocked Before Deploy<br/>(Exit Code 1)"]
        OPA -->|"Compliant"| OK["Safe to Apply"]
    end

    subgraph Reactive["Layer 2: Reactive (Live AWS Auto-Remediation)"]
        DRIFT["Manual Console / CLI Drift<br/>(Public SSH, ModifySG Bypass, S3 Block)"] --> CT["AWS CloudTrail<br/>(Multi-Region, Validated, KMS)"]
        CT --> EB["AWS EventBridge<br/>(3 Rules + Anti-Recursion Filter)"]
        EB --> LAM["SOAR Lambda (Python 3.12)<br/>(Zero-Wildcard IAM + Idempotent)"]
        LAM -->|"Revoke Public Rule Only"| SG["Governed Security Group"]
        LAM -->|"Restore All 4 Locks"| S3["Governed S3 Bucket"]
        LAM -->|"Write Once (PITR Enabled)"| DDB[("DynamoDB Compliance Ledger<br/>(KMS Encrypted)")]
        LAM -.->|"On Async Failure"| DLQ["SOAR Dead-Letter Queue<br/>(KMS Encrypted SQS)"]
    end
```

---

## Key Security & Engineering Decisions
* **Surgical Fixes With Zero False Positives:** When a Security Group changes, the SOAR Lambda inspects each rule individually. It revokes *only* public (`0.0.0.0/0` or `::/0`) rules exposing SSH (`22`), RDP (`3389`), or all traffic (`-1`), leaving safe private rules (such as internal `10.50.1.0/24:443`) completely untouched.
* **Defense Against `ModifySecurityGroupRules` Bypasses:** Basic monitors only watch for newly added rules. An attacker can bypass them by creating a safe private rule first (`10.50.1.5/32:22`) and later widening it to `0.0.0.0/0` using `ModifySecurityGroupRules`. This engine catches that bypass and revokes the rule by `SecurityGroupRuleId`—without needing wildcard `ec2:DescribeSecurityGroupRules` permissions.
* **No Infinite Loops (Double Anti-Recursion):** Fixing an S3 bucket calls the same API (`PutBucketPublicAccessBlock`) that triggers remediation. Both the EventBridge rules (`anything-but` ARN prefix filter) and the Python Lambda code ignore actions taken by the SOAR role itself.
* **Zero-Wildcard Least-Privilege IAM:** The SOAR Lambda IAM role has zero `Resource: "*"` permissions. It can act *only* on the exact governed Security Group, governed S3 Bucket, Compliance Ledger table, SOAR DLQ, and compliance KMS key.
* **Duplicate-Safe Audit Ledger & Failure Recovery:** Because EventBridge can deliver an event more than once, DynamoDB writes use `attribute_not_exists(incident_id)` so duplicate events never overwrite the original audit record or MTTR, and **Point-in-Time Recovery (PITR)** protects table history. Already-revoked EC2 errors are skipped cleanly, while transient AWS failures route to a KMS-encrypted **SQS Dead-Letter Queue (DLQ)** so no security event is silently lost.
* **Accurate Terraform Plan Checking (`after_unknown`):** On fresh `create` plans, computed references (such as CloudTrail pointing to a newly created KMS key ARN) appear as `null` in `change.after` with `change.after_unknown.kms_key_id = true`. The Rego policy handles `after_unknown` explicitly so valid KMS references pass while truly unencrypted trails fail.
* **Masked Logs & Ledger Entries:** 12-digit AWS account IDs inside `actor_arn` are automatically masked (`************`) before logging to CloudWatch or DynamoDB.

---

## Live AWS Auto-Remediation Results (Phase 2)
Verified against live AWS resources using `tests/test_live_soar_remediation.py`:

| # | Live Test Scenario | CIS Control | What Happened | Measured MTTR |
| :--- | :--- | :--- | :--- | :--- |
| **1** | Safe private HTTPS rule (`10.50.1.0/24` → TCP `443`) | Zero False Positives | Rule left **100% intact** (no unnecessary rollback) | N/A (Compliant) |
| **2** | Public SSH opened (`0.0.0.0/0` → TCP `22` via `AuthorizeSecurityGroupIngress`) | **CIS-AWS-5.2** (CRITICAL) | Opened at `15:35:46Z` → auto-revoked at `15:35:48.47Z` & logged | **2.47s** |
| **3** | Bypass attack (`10.50.1.5/32:22` private rule widened to `0.0.0.0/0:22` via `ModifySecurityGroupRules`) | **CIS-AWS-5.2** (CRITICAL) | Private rule kept intact; widened at `15:36:00Z` → auto-revoked by `SecurityGroupRuleId` at `15:36:03.92Z` | **3.92s** |
| **4** | Weakened S3 Public Access Block (`BlockPublicAcls=False`, `IgnorePublicAcls=False`) | **CIS-AWS-2.1.4** (HIGH) | Weakened at `15:36:05Z` → all 4 locks auto-restored at `15:36:11.58Z` | **6.58s** |
| **5** | Encrypted SOAR DLQ Audit | Reliability | Checked after full live test run: **0** failed or dropped events | N/A (`0` errors) |

---

## Pre-Deployment Policy-as-Code Rules (Phase 3 — OPA / Conftest)
Written in **Rego v1** (`policies/cis_compliance.rego`) and evaluated before `terraform apply`:

| Rule | CIS Control ID | What It Blocks Before Deployment |
| :--- | :--- | :--- |
| **1** | **CIS-AWS-5.2 / 5.3** | Security Groups or rules exposing port `22`, port `3389`, or all traffic (`-1`) to `0.0.0.0/0` or `::/0` |
| **2** | **CIS-AWS-2.1.4** | S3 Public Access Blocks with any of the 4 flags set to `false`, or S3 buckets missing a block |
| **3** | **CIS-AWS-3.6** | KMS keys without automatic yearly rotation (`enable_key_rotation = true`) |
| **4** | **CIS-AWS-3.1 / 3.2 / 3.7** | CloudTrail trails missing multi-region logging, log file integrity validation, or KMS encryption |
| **5** | **CIS-AWS-1.16** | IAM policies granting wildcard `Action: "*"` or `Resource: "*"` |

**Verification Results:**
* **Policy Unit Tests (`conftest verify -p policies/`):** `7 / 7` passed (`0` failures).
* **Live AWS Terraform Plan (`conftest test tfplan.json -p policies/`):** `10 / 10` policy checks passed (`0` failures across all governed resources).
* **Simulated Insecure PR (`tests/fixtures/insecure_tfplan.json`):** Blocked with **10 CIS violations** across all 5 rule groups.

---

## Hardened DevSecOps CI/CD Pipeline (Phase 4)
Every push and pull request runs a 3-job, zero-credential workflow (`.github/workflows/soar-devsecops-ci.yml`):
* **Supply-Chain Hardening:** All GitHub Actions are pinned to immutable 40-character commit SHAs instead of version tags. Default token rights are stripped (`permissions: {}`), jobs receive only `contents: read`, and **0 AWS keys or GitHub Secrets** are stored.
* **Job 1 — Terraform Validate & Trivy IaC Scan:** Checks Terraform formatting, runs offline `terraform validate`, and scans `./terraform` with **Trivy** (`HIGH` and `CRITICAL` issues fail the build).
* **Job 2 — OPA / Conftest Policy Gate:** Runs all 7 Rego unit tests (`conftest verify`) and proves `tests/fixtures/insecure_tfplan.json` is rejected with 10 CIS violations.
* **Job 3 — Automated SOAR Unit Tests:** Runs **12** offline Python unit tests (`tests/test_unit_soar.py`) testing public SSH/IPv6 RDP revocation, zero false positives, mixed-rule precision, `ModifySecurityGroupRules` bypass defense, S3 restoration (weakened & deleted), anti-recursion, scope isolation, idempotent duplicate delivery, and DLQ error propagation.

---

## Known Boundaries & Design Trade-offs
* **Zero-Credential Public CI vs. Live Plan Scanning:** To avoid storing static AWS keys and keep CI permanently green after `terraform destroy`, GitHub Actions scans `./terraform` directly with **Trivy**, runs all 7 Rego unit tests, and tests `insecure_tfplan.json`. Scanning a live AWS `terraform plan` JSON with Conftest runs pre-apply locally (and in an enterprise pipeline would pair with short-lived AWS OIDC roles).
* **Scoped Blast Radius:** By design, IAM permissions and auto-remediation apply only to this lab's governed Security Group and S3 bucket rather than scanning an entire AWS account, preventing accidental impact on unrelated workloads.
* **Alerting Extension Point:** Failed async SOAR invocations are captured in the KMS-encrypted DLQ (`14-day` retention). In a multi-team production environment, attaching an SNS or PagerDuty alarm when `ApproximateNumberOfMessagesVisible > 0` provides immediate SOC alerting.

---

## Repository Structure
```text
cloud-compliance-soar-engine/
├── .github/workflows/
│   └── soar-devsecops-ci.yml            # SHA-pinned 3-job CI (Trivy, Conftest OPA, 12 SOAR unit tests)
├── README.md
├── requirements.txt                     # Local test dependency (boto3)
├── cloud/
│   └── remediator/
│       └── handler.py                   # Idempotent SOAR Lambda (CIS 5.2/5.3, ModifySG bypass, CIS 2.1.4)
├── policies/
│   ├── cis_compliance.rego              # 5 CIS AWS Benchmark Policy-as-Code rules (Rego v1)
│   └── cis_compliance_test.rego         # 7 native OPA/Conftest unit tests
├── terraform/
│   ├── providers.tf                     # AWS, Random, and Archive providers with governance tags
│   ├── variables.tf                     # Region and project naming variables
│   ├── governance_kms_trail.tf          # Rotating KMS CMK, Multi-Region CloudTrail, DynamoDB Ledger (PITR)
│   ├── governed_targets.tf              # Isolated Lab VPC, Governed Security Group, Hardened S3 Bucket
│   ├── soar_engine.tf                   # Zero-wildcard IAM, Lambda + KMS DLQ, 3 anti-recursion EventBridge rules
│   └── outputs.tf                       # Exports governed SG ID, bucket, ledger, Lambda, and SOAR DLQ URL
└── tests/
    ├── fixtures/
    │   └── insecure_tfplan.json         # Intentionally insecure plan violating all 5 CIS rule groups
    ├── test_live_soar_remediation.py    # 4 live AWS drift/bypass proofs + DLQ depth check
    └── test_unit_soar.py                # 12 offline automated CI unit tests for the SOAR engine
```

---

## How to Deploy, Test & Clean Up

### 1. Run Local Policy & Unit Tests (No AWS Needed)
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

conftest verify -p policies/
python3 -m unittest discover -s tests -p "test_unit_*.py" -v
```

### 2. Deploy Governed AWS Lab & Scan Live Plan
```bash
cd terraform
terraform init
terraform plan -out=../tfplan.tfplan
terraform show -json ../tfplan.tfplan > ../tfplan.json
conftest test ../tfplan.json -p ../policies/
terraform apply ../tfplan.tfplan
rm -f ../tfplan.tfplan ../tfplan.json
```

### 3. Run Live Drift, Bypass & MTTR Proofs
```bash
cd ..
export AWS_REGION="us-east-1"
export GOVERNED_SG_ID=$(cd terraform && terraform output -raw governed_sg_id)
export GOVERNED_BUCKET_NAME=$(cd terraform && terraform output -raw governed_bucket_name)
export COMPLIANCE_LEDGER_TABLE=$(cd terraform && terraform output -raw compliance_ledger_table)
export SOAR_DLQ_URL=$(cd terraform && terraform output -raw soar_dlq_url)

python3 tests/test_live_soar_remediation.py
```

### 4. Tear Down AWS Resources
```bash
cd terraform
terraform destroy
```
*(Schedules the KMS CMK for deletion in 7 days and stops AWS KMS billing immediately.)*

---

## Tech Stack
**AWS & SecOps (CSPM + SOAR):** CloudTrail (Multi-Region + Log Validation), EventBridge, Lambda (Python 3.12), SQS (KMS DLQ), DynamoDB (PITR + Conditional Writes), KMS (CMK), EC2 (VPC & Security Groups), S3, IAM  
**Policy-as-Code & DevSecOps:** Terraform, OPA / Conftest (Rego v1), Trivy IaC Scanner, GitHub Actions (SHA-Pinned), Python 3.12 (Boto3)
