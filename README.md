# Event-Driven Cloud Compliance & Auto-Remediation Engine (CSPM + SOAR)

**Shift-Left OPA/Rego Policy-as-Code. Autonomous Sub-7s AWS SOAR Remediation (Including Bypass Defense). Zero-Wildcard IAM. Supply-Chain Hardened CI/CD.**

## Project Overview
This project addresses **Configuration Drift** in AWS using two automated layers of defense mapped to **CIS AWS Benchmarks**:

1. **Preventive Layer (Shift-Left Policy-as-Code):** Before infrastructure deploys, **OPA / Conftest** evaluates Terraform plan JSON against 5 CIS Rego compliance rules—blocking public SSH/RDP, weakened S3 public blocks, unrotated KMS keys, non-compliant CloudTrail setups, and wildcard IAM policies.
2. **Reactive Layer (Runtime Event-Driven SOAR):** If someone bypasses Terraform and introduces manual drift via the AWS Console or CLI—including widening an existing private rule via `ModifySecurityGroupRules`—**AWS CloudTrail** logs the API call, **AWS EventBridge** triggers a least-privilege **AWS Lambda** remediator in real time, the offending change is automatically reverted within seconds, and an idempotent audit record with exact **MTTR** (Mean Time to Remediate) is written to a KMS-encrypted **DynamoDB Compliance Ledger**.

---

## Key Engineering Decisions
* **Surgical Remediation & Bypass Defense (Zero False Positives):** When `AuthorizeSecurityGroupIngress` fires, the SOAR engine revokes *only* public (`0.0.0.0/0` or `::/0`) rules exposing SSH (`22`), RDP (`3389`), or all traffic (`-1`)—leaving compliant private rules (such as `10.50.1.0/24:443`) intact. It also intercepts `ModifySecurityGroupRules` bypasses (where a private rule is later widened to `0.0.0.0/0`) and revokes by `SecurityGroupRuleId` without needing wildcard `ec2:DescribeSecurityGroupRules` permissions.
* **Idempotent Ledger & Encrypted SOAR DLQ:** EventBridge delivers events at-least-once. DynamoDB writes enforce `ConditionExpression="attribute_not_exists(incident_id)"` with **Point-in-Time Recovery (PITR)** enabled so duplicate deliveries never overwrite the original audit record or MTTR. Already-revoked EC2 errors (`InvalidPermission.NotFound`) are skipped cleanly, while transient AWS errors propagate so failed async invocations route to a KMS-encrypted **SQS Dead-Letter Queue (DLQ)** instead of disappearing silently.
* **Defense-in-Depth Anti-Recursion:** Both the EventBridge rules (`anything-but` ARN prefix filter) and the Python Lambda handler explicitly exclude the SOAR role ARN so S3 remediation calls never trigger an infinite loop.
* **Zero-Wildcard Least-Privilege IAM:** The SOAR Lambda IAM role contains zero `Resource: "*"` statements. Permissions are locked strictly to the exact governed Security Group ARN, governed S3 Bucket ARN, Compliance Ledger table ARN, SOAR DLQ ARN, and compliance KMS CMK ARN.
* **Terraform `after_unknown` Policy Accuracy:** During fresh `create` plans, computed references (such as `aws_cloudtrail.kms_key_id = aws_kms_key.compliance_key.arn`) appear as `null` in `change.after` with `change.after_unknown.kms_key_id = true`. The Rego rule explicitly handles `after_unknown` so valid KMS references pass while unencrypted trails fail.
* **Log & Ledger Hygiene:** 12-digit AWS account IDs in `actor_arn` are masked (`************`) before writing to DynamoDB or printing to CloudWatch logs.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Preventive["Layer 1: Preventive (Shift-Left Policy-as-Code)"]
        TF["Terraform Plan JSON"] --> OPA["OPA / Conftest<br/>(5 CIS Rego Policies)"]
        OPA -->|"Violation"| BLK["Blocked Before Deploy<br/>(Exit Code 1)"]
        OPA -->|"Compliant"| OK["Approved to Apply"]
    end

    subgraph Reactive["Layer 2: Reactive (Event-Driven Runtime SOAR)"]
        DRIFT["Manual Console/CLI Drift<br/>(SSH 22, ModifySG Bypass, S3 Block)"] --> CT["AWS CloudTrail<br/>(Multi-Region, Validated, KMS)"]
        CT --> EB["AWS EventBridge<br/>(3 Rules + Anti-Recursion Filter)"]
        EB --> LAM["SOAR Lambda (Python 3.12)<br/>(Zero-Wildcard IAM + Idempotent)"]
        LAM -->|"Revoke Public Rule / RuleId"| SG["Governed Security Group"]
        LAM -->|"Restore All 4 Locks"| S3["Governed S3 Bucket"]
        LAM -->|"Conditional PutItem (PITR)"| DDB[("DynamoDB Compliance Ledger<br/>(KMS CMK Encrypted)")]
        LAM -.->|"On Async Failure"| DLQ["SOAR SQS DLQ<br/>(KMS CMK Encrypted)"]
    end
```

---

## Live Runtime Auto-Remediation & MTTR Proofs (Phase 2)
Executed against live AWS infrastructure via `tests/test_live_soar_remediation.py`:

| # | Live Test Scenario | CIS Control | Before Drift Fix | After Autonomous SOAR | Measured MTTR |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Compliant private HTTPS rule (`10.50.1.0/24` → TCP `443`) | Zero False Positives | Rule added to governed SG | Rule left **100% intact** (no unnecessary revocation) | N/A (Compliant) |
| **2** | Public SSH exposure (`0.0.0.0/0` → TCP `22` via `AuthorizeSecurityGroupIngress`) | **CIS-AWS-5.2** (CRITICAL) | Opened at `15:35:46Z` | Auto-revoked at `15:35:48.47Z` & logged in DynamoDB Ledger | **2.47s** |
| **3** | Bypass attack (`10.50.1.5/32:22` private rule widened to `0.0.0.0/0:22` via `ModifySecurityGroupRules`) | **CIS-AWS-5.2** (CRITICAL) | Private rule kept intact; widened at `15:36:00Z` | Auto-revoked by `SecurityGroupRuleId` at `15:36:03.92Z` | **3.92s** |
| **4** | Weakened S3 Public Access Block (`BlockPublicAcls=False`, `IgnorePublicAcls=False`) | **CIS-AWS-2.1.4** (HIGH) | Weakened at `15:36:05Z` | All 4 public access locks auto-restored at `15:36:11.58Z` | **6.58s** |
| **5** | Encrypted SOAR DLQ Audit | Reliability | Checked after full live run | **0** failed/dropped remediation events in DLQ | N/A (`0` errors) |

---

## Shift-Left Policy-as-Code Coverage (Phase 3 — OPA / Conftest)
Defined in `policies/cis_compliance.rego` (Rego v1) and verified with `conftest`:

| Rule | CIS Control ID | Policy Enforcement |
| :--- | :--- | :--- |
| **1** | **CIS-AWS-5.2 / 5.3** | Denies Security Groups or rules exposing port `22`, port `3389`, or protocol `-1`/`all` to `0.0.0.0/0` or `::/0` |
| **2** | **CIS-AWS-2.1.4** | Denies any S3 Public Access Block with any of the 4 flags set to `false`, or S3 buckets missing a block |
| **3** | **CIS-AWS-3.6** | Denies any KMS CMK without automatic yearly key rotation (`enable_key_rotation = true`) |
| **4** | **CIS-AWS-3.1 / 3.2 / 3.7** | Denies CloudTrail trails missing multi-region logging, log file validation, or KMS CMK encryption |
| **5** | **CIS-AWS-1.16** | Denies IAM policies granting wildcard `Action: "*"` or `Resource: "*"` |

**Verified Local & Fixture Results:**
* **Native Rego Unit Tests (`conftest verify -p policies/`):** `7 / 7` passed (`0` failures).
* **Live AWS Terraform Plan (`conftest test tfplan.json -p policies/`):** `10 / 10` passed (`0` failures across all governed resources, including the KMS-encrypted SOAR DLQ).
* **Simulated Insecure PR (`tests/fixtures/insecure_tfplan.json`):** Blocked with **10 / 10** expected CIS violations across all 5 rule groups.

---

## Supply-Chain Hardened DevSecOps CI/CD (Phase 4)
Every push and pull request runs a 3-job, zero-credential workflow (`.github/workflows/soar-devsecops-ci.yml`):
* **Full Commit SHA Pinning & Minimal Tokens:** Every GitHub Action is pinned to an immutable 40-character Git commit SHA. Workflow defaults to `permissions: {}` with job-level `contents: read` only (**0 AWS keys** and **0 GitHub Secrets** stored).
* **Job 1 — Terraform Validate & Trivy IaC Scan:** Runs `terraform fmt -check`, offline `terraform validate`, and **Trivy** (`severity: HIGH,CRITICAL`, `exit-code: 1`) against `./terraform`.
* **Job 2 — Shift-Left OPA / Conftest CIS Policy Gate:** Runs all 7 native Rego unit tests (`conftest verify`) and verifies that `tests/fixtures/insecure_tfplan.json` is rejected with all 10 CIS failures.
* **Job 3 — Automated SOAR Engine Unit Tests:** Runs **12** offline Python unit tests (`tests/test_unit_soar.py`) covering public SSH/IPv6 RDP revocation, zero false positives, mixed-rule surgical precision, `ModifySecurityGroupRules` bypass defense, S3 restoration (weakened & deleted), anti-recursion, out-of-scope isolation, idempotent duplicate delivery, and transient error propagation to the SOAR DLQ.

---

## Known Boundaries & Design Trade-offs
* **Zero-Credential CI vs. Live `terraform plan` Scanning:** To keep the public CI pipeline free of long-lived AWS credentials and permanently green after `terraform destroy`, GitHub Actions runs **Trivy** directly against `./terraform`, executes all 7 Rego unit tests, and validates rejection of `insecure_tfplan.json`. Evaluating a fresh AWS `terraform plan` JSON with Conftest runs pre-apply locally (and in enterprise pipelines would pair with AWS OIDC short-lived credentials).
* **Single-Target Blast-Radius Scoping:** By design, IAM permissions and remediation target only this lab's governed Security Group and S3 bucket rather than scanning the entire AWS account, preventing unintended impact on unrelated workloads.
* **Alerting Extension Point:** Failed async invocations are durably captured in the KMS-encrypted SOAR DLQ (`14-day` retention). In a multi-team production environment, attaching an SNS/PagerDuty alarm on `ApproximateNumberOfMessagesVisible > 0` provides immediate SOC paging.

---

## Repository Structure
```text
cloud-compliance-soar-engine/
├── .github/workflows/
│   └── soar-devsecops-ci.yml            # SHA-pinned 3-job CI (Trivy, Conftest OPA, 12 SOAR unit tests)
├── README.md
├── requirements.txt                     # Minimal local test dependency (boto3)
├── cloud/
│   └── remediator/
│       └── handler.py                   # Idempotent SOAR Lambda (CIS 5.2/5.3, ModifySG bypass, CIS 2.1.4)
├── policies/
│   ├── cis_compliance.rego              # 5 CIS AWS Benchmark Policy-as-Code rules (Rego v1)
│   └── cis_compliance_test.rego         # 7 native OPA/Conftest unit tests
├── terraform/
│   ├── providers.tf                     # AWS, Random, and Archive providers with governance default tags
│   ├── variables.tf                     # Region and project naming variables
│   ├── governance_kms_trail.tf          # Rotating KMS CMK, Multi-Region CloudTrail, DynamoDB Ledger (PITR)
│   ├── governed_targets.tf              # Isolated Lab VPC, Governed Security Group, Hardened S3 Bucket
│   ├── soar_engine.tf                   # Zero-wildcard IAM, Lambda + KMS DLQ, 3 anti-recursion EventBridge rules
│   └── outputs.tf                       # Exports governed SG ID, bucket, ledger, Lambda, and SOAR DLQ URL
└── tests/
    ├── fixtures/
    │   └── insecure_tfplan.json         # Intentionally non-compliant plan violating all 5 CIS rule groups
    ├── test_live_soar_remediation.py    # 4 live AWS drift/bypass proofs + DLQ depth check
    └── test_unit_soar.py                # 12 offline automated CI unit tests for the SOAR engine
```

---

## How to Deploy, Test & Clean Up

### 1. Run Local Shift-Left Policy & Unit Checks (No AWS Required)
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

conftest verify -p policies/
python3 -m unittest discover -s tests -p "test_unit_*.py" -v
```

### 2. Deploy Governed AWS Infrastructure & Validate Live Plan
```bash
cd terraform
terraform init
terraform plan -out=../tfplan.tfplan
terraform show -json ../tfplan.tfplan > ../tfplan.json
conftest test ../tfplan.json -p ../policies/
terraform apply ../tfplan.tfplan
rm -f ../tfplan.tfplan ../tfplan.json
```

### 3. Run Live Configuration Drift, Bypass & Auto-Remediation MTTR Proofs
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
*(Schedules the KMS CMK for deletion in 7 days and immediately stops AWS KMS billing.)*

---

## Tech Stack
**Cloud & SecOps (CSPM + SOAR):** AWS CloudTrail (Multi-Region + Log Validation), AWS EventBridge, AWS Lambda (Python 3.12), AWS SQS (KMS DLQ), AWS DynamoDB (PITR + Conditional Writes), AWS KMS (CMK), AWS EC2 (VPC & Security Groups), AWS S3, AWS IAM  
**Policy-as-Code & DevSecOps:** Terraform, OPA / Conftest (Rego v1), Trivy IaC Scanner, GitHub Actions (SHA-Pinned), Python 3.12 (Boto3)
