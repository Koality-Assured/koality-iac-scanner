# Rule Catalog: `aws-terraform-v1` (v1.1.0)

Slice 1 Terraform rule pack v1 — **50 deterministic, stable-ID Terraform rules** (`KIAC-AWS-001` through `KIAC-AWS-050`) targeting AWS provider resources (`aws >= 5.0`).

> Rule IDs use the `KIAC-` prefix owned by `koality-iac-scanner`. They are **not** interchangeable with Checkov `CKV_*` or Trivy `AVD-*` IDs. Cross-references below are informational only and reflect the seed mapping in `references/iac/terraform/security-baselines.md` (CIS AWS Foundations Benchmark v3.0).

## Evaluation Semantics

- Every rule is evaluated **per matching resource**. Multiple resources of the same type each produce their own finding (with distinct `resource_address`, line range, canonical snippet `evidence_hash`, and `finding_id`).
- **`pass`** — explicitly configured securely (no finding emitted).
- **`fail`** — explicitly misconfigured (emits `confidence: "high"`, triggers exit code `1`).
- **`unknown`** — required attribute omitted (provider default in question), unresolvable HCL expression (`var.*`, `local.*`, `data.*`, `jsonencode(...)`), duplicate-key or invalid JSON policy string (emits `confidence: "low"`, does **not** fail exit code).

## Compatibility Note

- Rules `KIAC-AWS-001` through `KIAC-AWS-012` retain their exact IDs, rule version (`1.0.0`), resource types, severities, and evaluation semantics from pack `1.0.0`.
- Rules `KIAC-AWS-013` through `KIAC-AWS-050` were added in pack `1.1.0` (each starting at rule version `1.0.0`).

## Checkov / Trivy Cross-Run Status

- Checkov and Trivy binaries are **not installed** in this development/CI environment, so an automated cross-run agreement/divergence comparison over the fixture corpus was **not executed**. No upstream results have been fabricated.
- Trivy `AVD-*` cross-references and executed cross-run divergence notes are deferred until a runner with Checkov/Trivy installed executes the Slice 1/Slice 4 crosswalk pass.

## Rules

| Rule ID | Version | Severity | Title | Terraform Resource Type(s) | CIS AWS v3.0 | Checkov Seed Ref | Trivy Ref |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `KIAC-AWS-001` | `1.0.0` | `medium` | S3 bucket versioning enabled | `aws_s3_bucket_versioning` | 2.1.4 | `CKV_AWS_214` | Pending (binary unavailable) |
| `KIAC-AWS-002` | `1.0.0` | `high` | S3 bucket public access block enabled | `aws_s3_bucket_public_access_block` | 2.1.1 | `CKV_AWS_53`, `CKV_AWS_54` | Pending (binary unavailable) |
| `KIAC-AWS-003` | `1.0.0` | `high` | S3 bucket server-side encryption configured | `aws_s3_bucket_server_side_encryption_configuration` | 2.1.3 | `CKV_AWS_19` (`CKV_AWS_145` CMK) | Pending (binary unavailable) |
| `KIAC-AWS-004` | `1.0.0` | `high` | S3 bucket ACL not public | `aws_s3_bucket`, `aws_s3_bucket_acl` | 2.1.1 (related) | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-005` | `1.0.0` | `high` | EBS volume encryption enabled | `aws_ebs_volume` | 2.2.1 | `CKV_AWS_3` (`CKV_AWS_135` CMK) | Pending (binary unavailable) |
| `KIAC-AWS-006` | `1.0.0` | `high` | Security group ingress restricts SSH (22) | `aws_security_group`, `aws_security_group_rule` | 5.1 | `CKV_AWS_24` | Pending (binary unavailable) |
| `KIAC-AWS-007` | `1.0.0` | `high` | Security group ingress restricts RDP (3389) | `aws_security_group`, `aws_security_group_rule` | 5.2 | `CKV_AWS_25` | Pending (binary unavailable) |
| `KIAC-AWS-008` | `1.0.0` | `high` | EC2 instance requires IMDSv2 | `aws_instance` | N/A (Compute hardening) | `CKV_AWS_79` | Pending (binary unavailable) |
| `KIAC-AWS-009` | `1.0.0` | `medium` | CloudTrail log file validation enabled | `aws_cloudtrail` | 3.1 | `CKV_AWS_36`, `CKV_AWS_35` (grouped row — see note) | Pending (binary unavailable) |
| `KIAC-AWS-010` | `1.0.0` | `high` | CloudTrail multi-region trail enabled | `aws_cloudtrail` | 3.1 | `CKV_AWS_36`, `CKV_AWS_35` (grouped row — see note) | Pending (binary unavailable) |
| `KIAC-AWS-011` | `1.0.0` | `critical` | IAM policy disallows wildcard Allow action or Allow + NotAction | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` | 1.16 | `CKV_AWS_109`, `CKV_AWS_111` | Pending (binary unavailable) |
| `KIAC-AWS-012` | `1.0.0` | `high` | RDS DB instance encryption at rest enabled | `aws_db_instance` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-013` | `1.0.0` | `medium` | S3 bucket policy denies insecure HTTP transport | `aws_s3_bucket_policy` | 2.1.2 | `CKV_AWS_21` | Pending (binary unavailable) |
| `KIAC-AWS-014` | `1.0.0` | `medium` | S3 bucket server-side encryption uses KMS | `aws_s3_bucket_server_side_encryption_configuration` | 2.1.3 | `CKV_AWS_145` | Pending (binary unavailable) |
| `KIAC-AWS-015` | `1.0.0` | `medium` | S3 bucket enforces BucketOwnerEnforced ownership | `aws_s3_bucket_ownership_controls` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-016` | `1.0.0` | `high` | S3 account public access block enabled | `aws_s3_account_public_access_block` | 2.1.1 | `CKV_AWS_53`, `CKV_AWS_54` | Pending (binary unavailable) |
| `KIAC-AWS-017` | `1.0.0` | `medium` | S3 bucket access logging configured | `aws_s3_bucket_logging` | N/A | `CKV_AWS_18` | Pending (binary unavailable) |
| `KIAC-AWS-018` | `1.0.0` | `low` | S3 bucket versioning MFA delete enabled | `aws_s3_bucket_versioning` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-019` | `1.0.0` | `high` | EBS default encryption enabled | `aws_ebs_encryption_by_default` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-020` | `1.0.0` | `medium` | EBS volume specifies KMS key | `aws_ebs_volume` | 2.2.1 | `CKV_AWS_135` | Pending (binary unavailable) |
| `KIAC-AWS-021` | `1.0.0` | `medium` | EC2 instance IMDSv2 hop limit at most 1 | `aws_instance` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-022` | `1.0.0` | `high` | EC2 launch template requires IMDSv2 | `aws_launch_template` | N/A (Compute hardening) | `CKV_AWS_79` | Pending (binary unavailable) |
| `KIAC-AWS-023` | `1.0.0` | `high` | EC2 instance does not assign public IP address | `aws_instance` | N/A | `CKV_AWS_88` | Pending (binary unavailable) |
| `KIAC-AWS-024` | `1.0.0` | `high` | Default VPC security group restricts all traffic | `aws_default_security_group` | 5.4 | `CKV_AWS_104` | Pending (binary unavailable) |
| `KIAC-AWS-025` | `1.0.0` | `critical` | Security group ingress disallows unrestricted all-traffic rule | `aws_security_group`, `aws_security_group_rule` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-026` | `1.0.0` | `high` | Network ACL ingress restricts SSH (22) | `aws_network_acl`, `aws_network_acl_rule` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-027` | `1.0.0` | `high` | Network ACL ingress restricts RDP (3389) | `aws_network_acl`, `aws_network_acl_rule` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-028` | `1.0.0` | `medium` | VPC Flow Log captures ALL traffic | `aws_flow_log` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-029` | `1.0.0` | `high` | CloudTrail log encryption uses KMS key | `aws_cloudtrail` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-030` | `1.0.0` | `medium` | CloudTrail delivers logs to CloudWatch Logs | `aws_cloudtrail` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-031` | `1.0.0` | `medium` | CloudTrail includes global service events | `aws_cloudtrail` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-032` | `1.0.0` | `medium` | KMS key automatic rotation enabled | `aws_kms_key` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-033` | `1.0.0` | `high` | IAM policy disallows Allow with wildcard Resource | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` | 1.16 | `CKV_AWS_111` | Pending (binary unavailable) |
| `KIAC-AWS-034` | `1.0.0` | `high` | IAM role trust policy restricts wildcard Principal | `aws_iam_role` | 1.17 | `CKV_AWS_60` | Pending (binary unavailable) |
| `KIAC-AWS-035` | `1.0.0` | `medium` | IAM password policy minimum length at least 14 | `aws_iam_account_password_policy` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-036` | `1.0.0` | `medium` | IAM password policy prevents reuse of last 24 passwords | `aws_iam_account_password_policy` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-037` | `1.0.0` | `medium` | IAM password policy enforces character complexity | `aws_iam_account_password_policy` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-038` | `1.0.0` | `medium` | IAM password policy max password age at most 90 days | `aws_iam_account_password_policy` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-039` | `1.0.0` | `high` | IAM access key specifies PGP key | `aws_iam_access_key` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-040` | `1.0.0` | `medium` | IAM user login profile requires password reset | `aws_iam_user_login_profile` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-041` | `1.0.0` | `critical` | RDS DB instance is not publicly accessible | `aws_db_instance` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-042` | `1.0.0` | `medium` | RDS DB instance backup retention at least 7 days | `aws_db_instance` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-043` | `1.0.0` | `medium` | RDS DB instance deletion protection enabled | `aws_db_instance` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-044` | `1.0.0` | `medium` | CloudWatch log group KMS key configured | `aws_cloudwatch_log_group` | 3.7 | `CKV_AWS_123`, `CKV_AWS_158` (grouped row — see note) | Pending (binary unavailable) |
| `KIAC-AWS-045` | `1.0.0` | `medium` | CloudWatch log group retention at least 365 days | `aws_cloudwatch_log_group` | 3.7 | `CKV_AWS_123`, `CKV_AWS_158` (grouped row — see note) | Pending (binary unavailable) |
| `KIAC-AWS-046` | `1.0.0` | `medium` | SNS topic encrypted with KMS key | `aws_sns_topic` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-047` | `1.0.0` | `medium` | SQS queue encrypted with KMS key | `aws_sqs_queue` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-048` | `1.0.0` | `medium` | Lambda function environment encryption uses KMS key | `aws_lambda_function` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-049` | `1.0.0` | `medium` | ECR repository enables image scan on push | `aws_ecr_repository` | N/A | Not listed in seed baseline | Pending (binary unavailable) |
| `KIAC-AWS-050` | `1.0.0` | `high` | EKS cluster disables public API endpoint | `aws_eks_cluster` | N/A | Not listed in seed baseline | Pending (binary unavailable) |

## Cross-Reference Notes

- **No fabricated IDs:** Only CIS AWS v3.0 control numbers and Checkov IDs explicitly listed in `references/iac/terraform/security-baselines.md` appear above. All other rules list `N/A` / `Not listed in seed baseline` pending authoritative Slice 4 crosswalk verification.
- **CloudTrail CIS 3.1 note:** The seed baseline table lists `CKV_AWS_36` and `CKV_AWS_35` on the single CIS 3.1 row covering both `is_multi_region_trail` and `enable_log_file_validation`. Individual upstream ID confirmation is deferred to Slice 4.
- **CloudWatch Logs CIS 3.7 note:** The seed baseline table lists `CKV_AWS_123` and `CKV_AWS_158` on the single CIS 3.7 row covering both KMS encryption and `retention_in_days >= 365`. Individual upstream ID confirmation is deferred to Slice 4.
- **S3 public access block note:** In addition to `CKV_AWS_53` and `CKV_AWS_54` in the mapping table, the seed baseline HCL example cites `CKV_AWS_55` and `CKV_AWS_56` across the four `aws_s3_bucket_public_access_block` boolean flags.
- **IAM MFA note:** Account-level IAM console/root MFA enforcement is a live AWS account state control not directly represented by a single Terraform resource attribute. `KIAC-AWS-018` covers S3 versioning `mfa_delete`, and `KIAC-AWS-040` covers `aws_iam_user_login_profile.password_reset_required`.
- **Literal KMS/ARN references:** `attr_non_empty` checks (e.g., `kms_key_id`, `kms_master_key_id`, `kms_key_arn`, `target_bucket`, `cloud_watch_logs_group_arn`, `pgp_key`) intentionally emit `unknown` on unresolved HCL expressions (`var.*`, `local.*`, resource references such as `aws_kms_key.main.arn`) because static HCL evaluation without `terraform plan` cannot confirm the resolved value is non-empty.
