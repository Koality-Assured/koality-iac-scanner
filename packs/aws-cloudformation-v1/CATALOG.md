# Rule Catalog: `aws-cloudformation-v1` (v1.0.0)

Slice 2 CloudFormation rule pack v1 — **12 deterministic, stable-ID CloudFormation rules** (`KIAC-CFN-001` through `KIAC-CFN-012`) mapping core AWS CIS v3.0 controls into the shared Findings Envelope v0 shape.

> Rule IDs use the `KIAC-` prefix owned by `koality-iac-scanner`. They are **not** interchangeable with Checkov `CKV_*` or Trivy `AVD-*` IDs.

## Evaluation Semantics

- **`pass`** — explicitly configured securely (no finding emitted).
- **`fail`** — explicitly misconfigured (emits `confidence: "high"`, triggers exit code `1`).
- **`unknown`** — required property omitted, or value uses an unresolved CloudFormation intrinsic function (`!Ref`, `!Sub`, `!GetAtt`, `!Join`, `!If`, `!Select`, `!FindInMap`, `!Split`, `!Base64`, `!Cidr`, `!ImportValue`, `!Equals`, `!And`, `!Or`, `!Not`, `!Condition`, `!GetAZs`, `!Transform`). Emits `confidence: "low"` and does **not** fail exit code.

## Checkov / Trivy Cross-Run Status

- Checkov and Trivy binaries are **not installed** in this development host environment; automated cross-run comparison was not executed and no upstream results are fabricated.

## Rules

| Rule ID | Version | Severity | Title | CloudFormation Resource Type(s) | Terraform Equivalent | CIS AWS v3.0 |
| --- | --- | --- | --- | --- | --- | --- |
| `KIAC-CFN-001` | `1.0.0` | `medium` | S3 bucket versioning enabled | `AWS::S3::Bucket` | `KIAC-AWS-001` | 2.1.4 |
| `KIAC-CFN-002` | `1.0.0` | `high` | S3 bucket public access block enabled | `AWS::S3::Bucket` | `KIAC-AWS-002` | 2.1.1 |
| `KIAC-CFN-003` | `1.0.0` | `high` | S3 bucket server-side encryption configured | `AWS::S3::Bucket` | `KIAC-AWS-003` | 2.1.3 |
| `KIAC-CFN-004` | `1.0.0` | `high` | S3 bucket ACL not public | `AWS::S3::Bucket` | `KIAC-AWS-004` | 2.1.1 |
| `KIAC-CFN-005` | `1.0.0` | `high` | EBS volume encryption enabled | `AWS::EC2::Volume` | `KIAC-AWS-005` | 2.2.1 |
| `KIAC-CFN-006` | `1.0.0` | `high` | Security group ingress restricts SSH (22) | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` | `KIAC-AWS-006` | 5.1 |
| `KIAC-CFN-007` | `1.0.0` | `high` | Security group ingress restricts RDP (3389) | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` | `KIAC-AWS-007` | 5.2 |
| `KIAC-CFN-008` | `1.0.0` | `medium` | CloudTrail log file validation enabled | `AWS::CloudTrail::Trail` | `KIAC-AWS-009` | 3.1 |
| `KIAC-CFN-009` | `1.0.0` | `high` | CloudTrail multi-region trail enabled | `AWS::CloudTrail::Trail` | `KIAC-AWS-010` | 3.1 |
| `KIAC-CFN-010` | `1.0.0` | `critical` | IAM policy disallows wildcard Allow action | `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy`, `AWS::IAM::Role`, `AWS::IAM::User`, `AWS::IAM::Group` | `KIAC-AWS-011` | 1.16 |
| `KIAC-CFN-011` | `1.0.0` | `high` | RDS DB instance encryption at rest enabled | `AWS::RDS::DBInstance` | `KIAC-AWS-012` | N/A |
| `KIAC-CFN-012` | `1.0.0` | `medium` | S3 bucket policy denies insecure HTTP transport | `AWS::S3::BucketPolicy` | `KIAC-AWS-013` | 2.1.2 |
