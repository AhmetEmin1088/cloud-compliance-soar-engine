# Event-Driven Cloud Compliance & Auto-Remediation Engine (CSPM + SOAR)

**Shift-Left OPA/Rego Policy-as-Code. Autonomous Sub-10s AWS SOAR Remediation. Zero-Wildcard IAM. Supply-Chain Hardened CI/CD.**

## Project Overview
This project addresses **Configuration Drift** in AWS using two automated layers of defense mapped to **CIS AWS Benchmarks**:

1. **Preventive Layer (Shift-Left Policy-as-Code):** Before infrastructure deploys, **OPA / Conftest** evaluates Terraform plan JSON against 5 CIS Rego compliance rules—blocking public SSH/RDP, weakened S3 public blocks, unrotated KMS keys, non-compliant CloudTrail setups, and wildcard IAM policies.
2. **Reactive Layer (Runtime Event-Driven SOAR):** If someone bypasses Terraform and introduces manual drift via the AWS Console or CLI, **AWS CloudTrail** logs the API call, **AWS EventBridge** triggers a least-privilege **AWS Lambda** remediator in real time, the offending change is automatically reverted within seconds, and an audit record with exact **MTTR** (Mean Time to Remediate) is written to a KMS-encrypted **DynamoDB Compliance Ledger**.

---

## Key Engineering Decisions
* **Surgical Remediation (Zero False Positives):** When `AuthorizeSecurityGroupIngress` fires, the SOAR engine inspects every rule individually. It revokes *only* public (`0.0.0.0/0` or `::/0`) rules exposing SSH (`22`), RDP (`3389`), or all traffic (`-1`)—leaving compliant private rules (such as internal `10.50.1.0/24:443`) completely intact.
* **Defense-in-Depth Anti-Recursion:** Fixing S3 Public Access Block calls the same API (`PutBucketPublicAccessBlock`) that triggers remediation. Both the EventBridge rule (`anything-but` ARN prefix filter) and the Python Lambda handler explicitly exclude the SOAR role ARN so remediation never enters an infinite loop.
* **Zero-Wildcard Least-Privilege IAM:** The SOAR Lambda IAM role contains zero `Resource: "*"` statements. It can act *only* on the exact governed Security Group ARN, the exact governed S3 Bucket ARN, the Compliance Ledger table ARN, and the compliance KMS CMK ARN.
* **Terraform `after_unknown` Policy Accuracy:** During fresh `create` plans, computed resource references (such as `aws_cloudtrail.kms_key_id = aws_kms_key.compliance_key.arn`) appear as `null` in `change.after` with `change.after_unknown.kms_key_id = true`. The Rego rule explicitly handles `after_unknown` so valid KMS references pass while genuinely unencrypted trails fail.
* **Log & Ledger Hygiene:** 12-digit AWS account IDs in `actor_arn` are masked (`************`) before writing to the DynamoDB Compliance Ledger or printing to CloudWatch logs.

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
        DRIFT["Manual Console/CLI Drift<br/>(Public SSH 22 or Weak S3 Block)"] --> CT["AWS CloudTrail<br/>(Multi-Region, Validated, KMS)"]
        CT --> EB["AWS EventBridge<br/>(Anti-Recursion Role Filter)"]
        EB --> LAM["SOAR Lambda (Python 3.12)<br/>(Zero-Wildcard IAM Role)"]
        LAM -->|"Revoke 0.0.0.0/0:22 Only"| SG["Governed Security Group"]
        LAM -->|"Restore All 4 Locks"| S3["Governed S3 Bucket"]
        LAM -->|"Record Actor, Control & MTTR"| DDB[("DynamoDB Compliance Ledger<br/>(KMS CMK Encrypted)")]
    end
```

---

## Live Runtime Auto-Remediation & MTTR Proofs (Phase 2)
Executed against live AWS infrastructure via `tests/test_live_soar_remediation.py`:

| # | Live Test Scenario | CIS Control | Before Drift Fix | After Autonomous SOAR | Measured MTTR |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | Compliant private HTTPS rule (`10.50.1.0/24` → TCP `443`) | Zero False Positives | Rule added to governed SG | Rule left **100% intact** (no unnecessary revocation) | N/A (Compliant) |
| **2** | Public SSH exposure (`0.0.0.0/0` → TCP `22`) | **CIS-AWS-5.2** (CRITICAL) | Opened at `19:44:38Z` | Auto-revoked at `19:44:44.34Z` & logged in DynamoDB Ledger | **6.34s** |
| **3** | Weakened S3 Public Access Block (`BlockPublicAcls=False`, `IgnorePublicAcls=False`) | **CIS-AWS-2.1.4** (HIGH) | Weakened at `19:44:45Z` | All 4 public access locks auto-restored at `19:44:52.85Z` & logged | **7.85s** |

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
* **Live AWS Terraform Plan (`conftest test tfplan.json -p policies/`):** `10 / 10` passed (`0` failures across all 26 resources).
* **Simulated Insecure PR (`tests/fixtures/insecure_tfplan.json`):** Blocked with **10 / 10** expected CIS violations across all 5 rule groups.

---

## Supply-Chain Hardened DevSecOps CI/CD (Phase 4)
Every push and pull request runs a 3-job, zero-credential workflow (`.github/workflows/soar-devsecops-ci.yml`):
* **Full Commit SHA Pinning & Minimal Tokens:** Every GitHub Action is pinned to an immutable 40-character Git commit SHA. Workflow defaults to `permissions: {}` with job-level `contents: read` only (**0 AWS keys** and **0 GitHub Secrets** stored).
* **Job 1 — Terraform Validate & Trivy IaC Scan:** Runs `terraform fmt -check`, offline `terraform validate`, and **Trivy** (`severity: HIGH,CRITICAL`, `exit-code: 1`) against `./terraform`.
* **Job 2 — Shift-Left OPA / Conftest CIS Policy Gate:** Runs all 7 native Rego unit tests (`conftest verify`) and verifies that `tests/fixtures/insecure_tfplan.json` is rejected with all 10 CIS failures.
* **Job 3 — Automated SOAR Engine Unit Tests:** Runs 8 offline Python unit tests (`tests/test_unit_soar.py`) testing public SSH/IPv6 RDP revocation, zero false positives, mixed-rule surgical precision, S3 restoration (weakened & deleted), anti-recursion self-skip, and out-of-scope resource isolation.

---

## Repository Structure
```text
cloud-compliance-soar-engine/
├── .github/workflows/
│   └── soar-devsecops-ci.yml            # SHA-pinned 3-job CI (Trivy, Conftest OPA, 8 SOAR unit tests)
├── README.md
├── requirements.txt                     # Minimal local test dependency (boto3)
├── cloud/
│   └── remediator/
│       └── handler.py                   # Autonomous SOAR Lambda (CIS 5.2/5.3, CIS 2.1.4, MTTR ledger)
├── policies/
│   ├── cis_compliance.rego              # 5 CIS AWS Benchmark Policy-as-Code rules (Rego v1)
│   └── cis_compliance_test.rego         # 7 native OPA/Conftest unit tests
├── terraform/
│   ├── providers.tf                     # AWS, Random, and Archive providers with governance default tags
│   ├── variables.tf                     # Region and project naming variables
│   ├── governance_kms_trail.tf          # Rotating KMS CMK, Multi-Region CloudTrail, DynamoDB Ledger
│   ├── governed_targets.tf              # Isolated Lab VPC, Governed Security Group, Hardened S3 Bucket
│   ├── soar_engine.tf                   # Zero-wildcard SOAR IAM role, Lambda, anti-recursion EventBridge rules
│   └── outputs.tf                       # Exports governed SG ID, bucket name, ledger table, and Lambda name
└── tests/
    ├── fixtures/
    │   └── insecure_tfplan.json         # Intentionally non-compliant plan violating all 5 CIS rule groups
    ├── test_live_soar_remediation.py    # 3 live AWS drift injection & MTTR verification proofs
    └── test_unit_soar.py                # 8 offline automated CI unit tests for the SOAR engine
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

### 3. Run Live Configuration Drift & Auto-Remediation MTTR Proofs
```bash
cd ..
export AWS_REGION="us-east-1"
export GOVERNED_SG_ID=$(cd terraform && terraform output -raw governed_sg_id)
export GOVERNED_BUCKET_NAME=$(cd terraform && terraform output -raw governed_bucket_name)
export COMPLIANCE_LEDGER_TABLE=$(cd terraform && terraform output -raw compliance_ledger_table)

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
**Cloud & SecOps (CSPM + SOAR):** AWS CloudTrail (Multi-Region + Log Validation), AWS EventBridge, AWS Lambda (Python 3.12), AWS DynamoDB, AWS KMS (CMK), AWS EC2 (VPC & Security Groups), AWS S3, AWS IAM  
**Policy-as-Code & DevSecOps:** Terraform, OPA / Conftest (Rego v1), Trivy IaC Scanner, GitHub Actions (SHA-Pinned), Python 3.12 (Boto3)
