# Rule Catalog: `aws-terraform-v1` (v1.0.0)

Slice 1 POC subset — **12 deterministic, stable-ID Terraform rules** (`KIAC-AWS-001` through `KIAC-AWS-012`) targeting AWS provider resources.

> Rule IDs use the `KIAC-` prefix owned by `koality-iac-scanner`. They are **not** interchangeable with Checkov `CKV_*` or Trivy `AVD-*` IDs. Cross-references below are informational only and reflect the seed mapping in `references/iac/terraform/security-baselines.md` (CIS AWS Foundations Benchmark v3.0).

## Evaluation Semantics

- Every rule is evaluated **per matching resource**. Multiple resources of the same type each produce their own finding (with distinct `resource_address`, line range, and `finding_id`).
- **`pass`** — explicitly configured securely (no finding emitted).
- **`fail`** — explicitly misconfigured (emits `confidence: "high"`, triggers exit code `1`).
- **`unknown`** — required attribute omitted, unresolvable HCL expression (`var.*`, `local.*`, `data.*`, `jsonencode(...)`), or non-JSON policy string (emits `confidence: "low"`, does **not** fail exit code).

## Rules

| Rule ID | Version | Severity | Title | Terraform Resource Type(s) | CIS AWS v3.0 | Checkov Seed Ref | Trivy Ref |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `KIAC-AWS-001` | `1.0.0` | `medium` | S3 bucket versioning enabled | `aws_s3_bucket_versioning` | 2.1.4 | `CKV_AWS_214` | Pending Slice 4 |
| `KIAC-AWS-002` | `1.0.0` | `high` | S3 bucket public access block enabled | `aws_s3_bucket_public_access_block` | 2.1.1 | `CKV_AWS_53`, `CKV_AWS_54` | Pending Slice 4 |
| `KIAC-AWS-003` | `1.0.0` | `high` | S3 bucket server-side encryption configured | `aws_s3_bucket_server_side_encryption_configuration` | 2.1.3 | `CKV_AWS_19` (`CKV_AWS_145` CMK) | Pending Slice 4 |
| `KIAC-AWS-004` | `1.0.0` | `high` | S3 bucket ACL not public | `aws_s3_bucket`, `aws_s3_bucket_acl` | 2.1.1 (related) | Not listed in seed baseline | Pending Slice 4 |
| `KIAC-AWS-005` | `1.0.0` | `high` | EBS volume encryption enabled | `aws_ebs_volume` | 2.2.1 | `CKV_AWS_3` (`CKV_AWS_135` CMK) | Pending Slice 4 |
| `KIAC-AWS-006` | `1.0.0` | `high` | Security group ingress restricts SSH (22) | `aws_security_group`, `aws_security_group_rule` | 5.1 | `CKV_AWS_24` | Pending Slice 4 |
| `KIAC-AWS-007` | `1.0.0` | `high` | Security group ingress restricts RDP (3389) | `aws_security_group`, `aws_security_group_rule` | 5.2 | `CKV_AWS_25` | Pending Slice 4 |
| `KIAC-AWS-008` | `1.0.0` | `high` | EC2 instance requires IMDSv2 | `aws_instance` | N/A (Compute hardening) | `CKV_AWS_79` | Pending Slice 4 |
| `KIAC-AWS-009` | `1.0.0` | `medium` | CloudTrail log file validation enabled | `aws_cloudtrail` | 3.1 | `CKV_AWS_36`, `CKV_AWS_35` (grouped row — see note) | Pending Slice 4 |
| `KIAC-AWS-010` | `1.0.0` | `high` | CloudTrail multi-region trail enabled | `aws_cloudtrail` | 3.1 | `CKV_AWS_36`, `CKV_AWS_35` (grouped row — see note) | Pending Slice 4 |
| `KIAC-AWS-011` | `1.0.0` | `critical` | IAM policy disallows wildcard Allow action or Allow + NotAction | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` | 1.16 | `CKV_AWS_109`, `CKV_AWS_111` | Pending Slice 4 |
| `KIAC-AWS-012` | `1.0.0` | `high` | RDS DB instance encryption at rest enabled | `aws_db_instance` | N/A (not in seed baseline) | Not listed in seed baseline | Pending Slice 4 |

## Cross-Reference Notes

- **No fabricated IDs:** Only Checkov IDs explicitly listed in `references/iac/terraform/security-baselines.md` appear above. Trivy `AVD-*` mappings and fixture-run agreement/divergence verification are scheduled for the full Slice 1/Slice 4 crosswalk pass.
- **CloudTrail CIS 3.1 note:** The seed baseline table lists `CKV_AWS_36` and `CKV_AWS_35` on the single CIS 3.1 row covering both `is_multi_region_trail` and `enable_log_file_validation`. Individual upstream ID confirmation is deferred to Slice 4.
- **S3 public access block note:** In addition to `CKV_AWS_53` and `CKV_AWS_54` in the mapping table, the seed baseline HCL example cites `CKV_AWS_55` and `CKV_AWS_56` across the four `aws_s3_bucket_public_access_block` boolean flags.
