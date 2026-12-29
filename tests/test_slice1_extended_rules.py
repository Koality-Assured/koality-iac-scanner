"""Extended Slice 1 tests for rules KIAC-AWS-013 .. KIAC-AWS-050 and new check kinds."""

from __future__ import annotations

import pytest

from iac_scanner.engine import (
    EXIT_CLEAN,
    EXIT_FINDINGS,
    evaluate_model,
    evaluate_resource,
)
from iac_scanner.envelope import validate_envelope
from iac_scanner.models import DeclarativeRule, IaCModel, Resource
from iac_scanner.pack import default_pack_dir, load_rule_pack
from iac_scanner.parsers.terraform import parse_hcl_text
from iac_scanner.rules import RuleSchemaError, compile_declarative_rules


def _rules_by_id() -> dict[str, DeclarativeRule]:
    pack = load_rule_pack(default_pack_dir())
    assert pack.name == "aws-terraform-v1"
    assert pack.version == "1.1.0"
    return {r.id: r for r in pack.rules if isinstance(r, DeclarativeRule)}


def _parse_single_hcl(hcl_text: str) -> Resource:
    resources = parse_hcl_text(hcl_text, "test.tf")
    assert len(resources) == 1
    return resources[0]


EXTENDED_RULE_CASES: list[tuple[str, str, str, str]] = [
    # KIAC-AWS-013: S3 bucket policy denies insecure HTTP transport
    (
        "KIAC-AWS-013",
        "pass",
        "deny_insecure_transport",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
          policy = <<-EOF
            {
              "Version": "2012-10-17",
              "Statement": [{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": ["arn:aws:s3:::synthetic", "arn:aws:s3:::synthetic/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}}
              }]
            }
          EOF
        }
        """,
    ),
    (
        "KIAC-AWS-013",
        "pass",
        "deny_bool_false_principal_dict",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
          policy = <<-EOF
            {
              "Version": "2012-10-17",
              "Statement": [{
                "Effect": "Deny",
                "Principal": {"AWS": ["*"]},
                "Action": ["s3:*"],
                "Resource": "arn:aws:s3:::synthetic/*",
                "Condition": {"Bool": {"aws:SecureTransport": false}}
              }]
            }
          EOF
        }
        """,
    ),
    (
        "KIAC-AWS-013",
        "fail",
        "allow_only",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":\\"*\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"arn:aws:s3:::synthetic/*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-013",
        "fail",
        "deny_scoped_principal",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
          policy = <<-EOF
            {
              "Version": "2012-10-17",
              "Statement": [{
                "Effect": "Deny",
                "Principal": {"AWS": "arn:aws:iam::000000000000:user/synthetic"},
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::synthetic/*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}}
              }]
            }
          EOF
        }
        """,
    ),
    (
        "KIAC-AWS-013",
        "unknown",
        "omitted",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-013",
        "unknown",
        "data_ref",
        """
        resource "aws_s3_bucket_policy" "p" {
          bucket = "synthetic"
          policy = data.aws_iam_policy_document.tls.json
        }
        """,
    ),
    # KIAC-AWS-014: S3 SSE uses KMS
    (
        "KIAC-AWS-014",
        "pass",
        "aws_kms",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "aws:kms"
            }
          }
        }
        """,
    ),
    (
        "KIAC-AWS-014",
        "fail",
        "aes256_only",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "AES256"
            }
          }
        }
        """,
    ),
    (
        "KIAC-AWS-014",
        "unknown",
        "omitted_rule",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-015: S3 ownership controls BucketOwnerEnforced
    (
        "KIAC-AWS-015",
        "pass",
        "enforced",
        """
        resource "aws_s3_bucket_ownership_controls" "o" {
          bucket = "synthetic"
          rule {
            object_ownership = "BucketOwnerEnforced"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-015",
        "fail",
        "preferred",
        """
        resource "aws_s3_bucket_ownership_controls" "o" {
          bucket = "synthetic"
          rule {
            object_ownership = "BucketOwnerPreferred"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-015",
        "unknown",
        "omitted",
        """
        resource "aws_s3_bucket_ownership_controls" "o" {
          bucket = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-016: S3 account public access block
    (
        "KIAC-AWS-016",
        "pass",
        "all_true",
        """
        resource "aws_s3_account_public_access_block" "p" {
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """,
    ),
    (
        "KIAC-AWS-016",
        "fail",
        "one_false",
        """
        resource "aws_s3_account_public_access_block" "p" {
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = false
        }
        """,
    ),
    (
        "KIAC-AWS-016",
        "unknown",
        "omitted_flag",
        """
        resource "aws_s3_account_public_access_block" "p" {
          block_public_acls   = true
          block_public_policy = true
          ignore_public_acls  = true
        }
        """,
    ),
    # KIAC-AWS-017: S3 bucket access logging configured
    (
        "KIAC-AWS-017",
        "pass",
        "literal_bucket",
        """
        resource "aws_s3_bucket_logging" "l" {
          bucket        = "synthetic"
          target_bucket = "synthetic-logs"
          target_prefix = "logs/"
        }
        """,
    ),
    (
        "KIAC-AWS-017",
        "fail",
        "empty_bucket",
        """
        resource "aws_s3_bucket_logging" "l" {
          bucket        = "synthetic"
          target_bucket = ""
          target_prefix = "logs/"
        }
        """,
    ),
    (
        "KIAC-AWS-017",
        "unknown",
        "omitted",
        """
        resource "aws_s3_bucket_logging" "l" {
          bucket = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-018: S3 bucket versioning MFA delete enabled
    (
        "KIAC-AWS-018",
        "pass",
        "enabled",
        """
        resource "aws_s3_bucket_versioning" "v" {
          bucket = "synthetic"
          versioning_configuration {
            status     = "Enabled"
            mfa_delete = "Enabled"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-018",
        "fail",
        "disabled",
        """
        resource "aws_s3_bucket_versioning" "v" {
          bucket = "synthetic"
          versioning_configuration {
            status     = "Enabled"
            mfa_delete = "Disabled"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-018",
        "unknown",
        "omitted",
        """
        resource "aws_s3_bucket_versioning" "v" {
          bucket = "synthetic"
          versioning_configuration {
            status = "Enabled"
          }
        }
        """,
    ),
    # KIAC-AWS-019: EBS default encryption enabled
    (
        "KIAC-AWS-019",
        "pass",
        "true",
        """
        resource "aws_ebs_encryption_by_default" "e" {
          enabled = true
        }
        """,
    ),
    (
        "KIAC-AWS-019",
        "fail",
        "false",
        """
        resource "aws_ebs_encryption_by_default" "e" {
          enabled = false
        }
        """,
    ),
    (
        "KIAC-AWS-019",
        "unknown",
        "omitted",
        """
        resource "aws_ebs_encryption_by_default" "e" {}
        """,
    ),
    # KIAC-AWS-020: EBS volume specifies KMS key
    (
        "KIAC-AWS-020",
        "pass",
        "literal_alias",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          kms_key_id        = "alias/synthetic-ebs"
        }
        """,
    ),
    (
        "KIAC-AWS-020",
        "fail",
        "empty_key",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          kms_key_id        = ""
        }
        """,
    ),
    (
        "KIAC-AWS-020",
        "unknown",
        "omitted",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          encrypted         = true
        }
        """,
    ),
    # KIAC-AWS-021: EC2 instance IMDSv2 hop limit <= 1
    (
        "KIAC-AWS-021",
        "pass",
        "hop_1",
        """
        resource "aws_instance" "i" {
          ami = "ami-00000000000000000"
          metadata_options {
            http_put_response_hop_limit = 1
          }
        }
        """,
    ),
    (
        "KIAC-AWS-021",
        "fail",
        "hop_2",
        """
        resource "aws_instance" "i" {
          ami = "ami-00000000000000000"
          metadata_options {
            http_put_response_hop_limit = 2
          }
        }
        """,
    ),
    (
        "KIAC-AWS-021",
        "unknown",
        "omitted",
        """
        resource "aws_instance" "i" {
          ami = "ami-00000000000000000"
        }
        """,
    ),
    # KIAC-AWS-022: EC2 launch template requires IMDSv2
    (
        "KIAC-AWS-022",
        "pass",
        "required",
        """
        resource "aws_launch_template" "lt" {
          name_prefix = "synthetic-"
          metadata_options {
            http_tokens = "required"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-022",
        "fail",
        "optional",
        """
        resource "aws_launch_template" "lt" {
          name_prefix = "synthetic-"
          metadata_options {
            http_tokens = "optional"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-022",
        "unknown",
        "omitted",
        """
        resource "aws_launch_template" "lt" {
          name_prefix = "synthetic-"
        }
        """,
    ),
    # KIAC-AWS-023: EC2 instance does not assign public IP address
    (
        "KIAC-AWS-023",
        "pass",
        "false",
        """
        resource "aws_instance" "i" {
          ami                         = "ami-00000000000000000"
          associate_public_ip_address = false
        }
        """,
    ),
    (
        "KIAC-AWS-023",
        "fail",
        "true",
        """
        resource "aws_instance" "i" {
          ami                         = "ami-00000000000000000"
          associate_public_ip_address = true
        }
        """,
    ),
    (
        "KIAC-AWS-023",
        "unknown",
        "omitted",
        """
        resource "aws_instance" "i" {
          ami = "ami-00000000000000000"
        }
        """,
    ),
    # KIAC-AWS-024: Default VPC security group restricts all traffic
    (
        "KIAC-AWS-024",
        "pass",
        "empty_lists",
        """
        resource "aws_default_security_group" "d" {
          vpc_id  = "vpc-00000000"
          ingress = []
          egress  = []
        }
        """,
    ),
    (
        "KIAC-AWS-024",
        "fail",
        "has_ingress",
        """
        resource "aws_default_security_group" "d" {
          vpc_id = "vpc-00000000"
          ingress {
            from_port   = 443
            to_port     = 443
            protocol    = "tcp"
            cidr_blocks = ["10.0.0.0/8"]
          }
          egress = []
        }
        """,
    ),
    (
        "KIAC-AWS-024",
        "unknown",
        "omitted_egress",
        """
        resource "aws_default_security_group" "d" {
          vpc_id  = "vpc-00000000"
          ingress = []
        }
        """,
    ),
    # KIAC-AWS-025: Security group ingress disallows unrestricted all-traffic rule
    (
        "KIAC-AWS-025",
        "pass",
        "scoped_port",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 443
            to_port     = 443
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-025",
        "pass",
        "restricted_cidr_all_proto",
        """
        resource "aws_security_group_rule" "r" {
          type        = "ingress"
          from_port   = 0
          to_port     = 0
          protocol    = "-1"
          cidr_blocks = ["10.0.0.0/8"]
        }
        """,
    ),
    (
        "KIAC-AWS-025",
        "fail",
        "all_proto_open",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 0
            to_port     = 0
            protocol    = "-1"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-025",
        "fail",
        "full_port_range_open",
        """
        resource "aws_security_group_rule" "r" {
          type             = "ingress"
          from_port        = 0
          to_port          = 65535
          protocol         = "tcp"
          ipv6_cidr_blocks = ["::/0"]
        }
        """,
    ),
    (
        "KIAC-AWS-025",
        "unknown",
        "omitted_ingress",
        """
        resource "aws_security_group" "sg" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-026: Network ACL ingress restricts SSH (22)
    (
        "KIAC-AWS-026",
        "pass",
        "deny_rule",
        """
        resource "aws_network_acl" "n" {
          vpc_id = "vpc-00000000"
          ingress {
            protocol   = "tcp"
            rule_no    = 100
            action     = "deny"
            cidr_block = "0.0.0.0/0"
            from_port  = 22
            to_port    = 22
          }
        }
        """,
    ),
    (
        "KIAC-AWS-026",
        "pass",
        "egress_nacl_rule",
        """
        resource "aws_network_acl_rule" "r" {
          egress      = true
          protocol    = "tcp"
          rule_action = "allow"
          cidr_block  = "0.0.0.0/0"
          from_port   = 22
          to_port     = 22
        }
        """,
    ),
    (
        "KIAC-AWS-026",
        "fail",
        "allow_ipv4_22",
        """
        resource "aws_network_acl" "n" {
          vpc_id = "vpc-00000000"
          ingress {
            protocol   = "tcp"
            rule_no    = 100
            action     = "allow"
            cidr_block = "0.0.0.0/0"
            from_port  = 22
            to_port    = 22
          }
        }
        """,
    ),
    (
        "KIAC-AWS-026",
        "fail",
        "allow_nacl_rule_all_proto",
        """
        resource "aws_network_acl_rule" "r" {
          egress      = false
          protocol    = "-1"
          rule_action = "allow"
          cidr_block  = "0.0.0.0/0"
        }
        """,
    ),
    (
        "KIAC-AWS-026",
        "unknown",
        "omitted_ingress",
        """
        resource "aws_network_acl" "n" {
          vpc_id = "vpc-00000000"
        }
        """,
    ),
    # KIAC-AWS-027: Network ACL ingress restricts RDP (3389)
    (
        "KIAC-AWS-027",
        "pass",
        "restricted_cidr",
        """
        resource "aws_network_acl" "n" {
          vpc_id = "vpc-00000000"
          ingress {
            protocol   = "tcp"
            rule_no    = 100
            action     = "allow"
            cidr_block = "10.0.0.0/8"
            from_port  = 3389
            to_port    = 3389
          }
        }
        """,
    ),
    (
        "KIAC-AWS-027",
        "fail",
        "allow_ipv6_3389",
        """
        resource "aws_network_acl_rule" "r" {
          egress          = false
          protocol        = "tcp"
          rule_action     = "allow"
          ipv6_cidr_block = "::/0"
          from_port       = 3389
          to_port         = 3389
        }
        """,
    ),
    (
        "KIAC-AWS-027",
        "unknown",
        "var_cidr",
        """
        resource "aws_network_acl" "n" {
          vpc_id = "vpc-00000000"
          ingress {
            protocol   = "tcp"
            rule_no    = 100
            action     = "allow"
            cidr_block = var.admin_cidr
            from_port  = 3389
            to_port    = 3389
          }
        }
        """,
    ),
    # KIAC-AWS-028: VPC Flow Log captures ALL traffic
    (
        "KIAC-AWS-028",
        "pass",
        "all",
        """
        resource "aws_flow_log" "f" {
          vpc_id       = "vpc-00000000"
          traffic_type = "ALL"
        }
        """,
    ),
    (
        "KIAC-AWS-028",
        "fail",
        "accept_only",
        """
        resource "aws_flow_log" "f" {
          vpc_id       = "vpc-00000000"
          traffic_type = "ACCEPT"
        }
        """,
    ),
    (
        "KIAC-AWS-028",
        "unknown",
        "omitted",
        """
        resource "aws_flow_log" "f" {
          vpc_id = "vpc-00000000"
        }
        """,
    ),
    # KIAC-AWS-029: CloudTrail KMS encryption
    (
        "KIAC-AWS-029",
        "pass",
        "literal_arn",
        """
        resource "aws_cloudtrail" "t" {
          name       = "synthetic"
          kms_key_id = "alias/synthetic-trail"
        }
        """,
    ),
    (
        "KIAC-AWS-029",
        "fail",
        "empty",
        """
        resource "aws_cloudtrail" "t" {
          name       = "synthetic"
          kms_key_id = ""
        }
        """,
    ),
    (
        "KIAC-AWS-029",
        "unknown",
        "omitted",
        """
        resource "aws_cloudtrail" "t" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-030: CloudTrail CloudWatch Logs delivery
    (
        "KIAC-AWS-030",
        "pass",
        "literal_arn",
        """
        resource "aws_cloudtrail" "t" {
          name                       = "synthetic"
          cloud_watch_logs_group_arn = "arn:aws:logs:us-east-1:000000000000:log-group:/synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-030",
        "fail",
        "empty",
        """
        resource "aws_cloudtrail" "t" {
          name                       = "synthetic"
          cloud_watch_logs_group_arn = ""
        }
        """,
    ),
    (
        "KIAC-AWS-030",
        "unknown",
        "omitted",
        """
        resource "aws_cloudtrail" "t" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-031: CloudTrail global service events
    (
        "KIAC-AWS-031",
        "pass",
        "true",
        """
        resource "aws_cloudtrail" "t" {
          name                          = "synthetic"
          include_global_service_events = true
        }
        """,
    ),
    (
        "KIAC-AWS-031",
        "fail",
        "false",
        """
        resource "aws_cloudtrail" "t" {
          name                          = "synthetic"
          include_global_service_events = false
        }
        """,
    ),
    (
        "KIAC-AWS-031",
        "unknown",
        "omitted",
        """
        resource "aws_cloudtrail" "t" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-032: KMS key automatic rotation enabled
    (
        "KIAC-AWS-032",
        "pass",
        "true",
        """
        resource "aws_kms_key" "k" {
          enable_key_rotation = true
        }
        """,
    ),
    (
        "KIAC-AWS-032",
        "fail",
        "false",
        """
        resource "aws_kms_key" "k" {
          enable_key_rotation = false
        }
        """,
    ),
    (
        "KIAC-AWS-032",
        "unknown",
        "omitted",
        """
        resource "aws_kms_key" "k" {
          description = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-033: IAM policy disallows Allow with wildcard Resource
    (
        "KIAC-AWS-033",
        "pass",
        "scoped_resource",
        """
        resource "aws_iam_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"arn:aws:s3:::synthetic/*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-033",
        "pass",
        "deny_wildcard_resource",
        """
        resource "aws_iam_role_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Deny\\",\\"Action\\":\\"s3:*\\",\\"Resource\\":\\"*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-033",
        "fail",
        "allow_star_resource",
        """
        resource "aws_iam_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-033",
        "fail",
        "allow_not_resource",
        """
        resource "aws_iam_user_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:GetObject\\",\\"NotResource\\":\\"arn:aws:s3:::safe/*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-033",
        "unknown",
        "omitted",
        """
        resource "aws_iam_policy" "p" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-034: IAM role trust policy restricts wildcard Principal
    (
        "KIAC-AWS-034",
        "pass",
        "specific_service",
        """
        resource "aws_iam_role" "r" {
          name               = "synthetic"
          assume_role_policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":{\\"Service\\":\\"ec2.amazonaws.com\\"},\\"Action\\":\\"sts:AssumeRole\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-034",
        "pass",
        "wildcard_with_condition",
        """
        resource "aws_iam_role" "r" {
          name               = "synthetic"
          assume_role_policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":{\\"AWS\\":\\"*\\"},\\"Action\\":\\"sts:AssumeRole\\",\\"Condition\\":{\\"StringEquals\\":{\\"sts:ExternalId\\":\\"synthetic\\"}}}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-034",
        "fail",
        "wildcard_without_condition",
        """
        resource "aws_iam_role" "r" {
          name               = "synthetic"
          assume_role_policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":\\"*\\",\\"Action\\":\\"sts:AssumeRole\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-034",
        "unknown",
        "omitted",
        """
        resource "aws_iam_role" "r" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-035: IAM password policy min length >= 14
    (
        "KIAC-AWS-035",
        "pass",
        "len_14",
        """
        resource "aws_iam_account_password_policy" "p" {
          minimum_password_length = 14
        }
        """,
    ),
    (
        "KIAC-AWS-035",
        "fail",
        "len_8",
        """
        resource "aws_iam_account_password_policy" "p" {
          minimum_password_length = 8
        }
        """,
    ),
    (
        "KIAC-AWS-035",
        "unknown",
        "omitted",
        """
        resource "aws_iam_account_password_policy" "p" {}
        """,
    ),
    # KIAC-AWS-036: IAM password policy reuse prevention >= 24
    (
        "KIAC-AWS-036",
        "pass",
        "reuse_24",
        """
        resource "aws_iam_account_password_policy" "p" {
          password_reuse_prevention = 24
        }
        """,
    ),
    (
        "KIAC-AWS-036",
        "fail",
        "reuse_5",
        """
        resource "aws_iam_account_password_policy" "p" {
          password_reuse_prevention = 5
        }
        """,
    ),
    (
        "KIAC-AWS-036",
        "unknown",
        "omitted",
        """
        resource "aws_iam_account_password_policy" "p" {}
        """,
    ),
    # KIAC-AWS-037: IAM password policy complexity flags
    (
        "KIAC-AWS-037",
        "pass",
        "all_true",
        """
        resource "aws_iam_account_password_policy" "p" {
          require_uppercase_characters = true
          require_lowercase_characters = true
          require_numbers              = true
          require_symbols              = true
        }
        """,
    ),
    (
        "KIAC-AWS-037",
        "fail",
        "symbols_false",
        """
        resource "aws_iam_account_password_policy" "p" {
          require_uppercase_characters = true
          require_lowercase_characters = true
          require_numbers              = true
          require_symbols              = false
        }
        """,
    ),
    (
        "KIAC-AWS-037",
        "unknown",
        "omitted_flag",
        """
        resource "aws_iam_account_password_policy" "p" {
          require_uppercase_characters = true
          require_lowercase_characters = true
          require_numbers              = true
        }
        """,
    ),
    # KIAC-AWS-038: IAM password policy max age <= 90
    (
        "KIAC-AWS-038",
        "pass",
        "age_90",
        """
        resource "aws_iam_account_password_policy" "p" {
          max_password_age = 90
        }
        """,
    ),
    (
        "KIAC-AWS-038",
        "fail",
        "age_180",
        """
        resource "aws_iam_account_password_policy" "p" {
          max_password_age = 180
        }
        """,
    ),
    (
        "KIAC-AWS-038",
        "unknown",
        "omitted",
        """
        resource "aws_iam_account_password_policy" "p" {}
        """,
    ),
    # KIAC-AWS-039: IAM access key specifies PGP key
    (
        "KIAC-AWS-039",
        "pass",
        "keybase_ref",
        """
        resource "aws_iam_access_key" "k" {
          user    = "synthetic"
          pgp_key = "keybase:synthetic_user"
        }
        """,
    ),
    (
        "KIAC-AWS-039",
        "fail",
        "empty",
        """
        resource "aws_iam_access_key" "k" {
          user    = "synthetic"
          pgp_key = ""
        }
        """,
    ),
    (
        "KIAC-AWS-039",
        "unknown",
        "omitted",
        """
        resource "aws_iam_access_key" "k" {
          user = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-040: IAM user login profile requires password reset
    (
        "KIAC-AWS-040",
        "pass",
        "true",
        """
        resource "aws_iam_user_login_profile" "l" {
          user                    = "synthetic"
          password_reset_required = true
        }
        """,
    ),
    (
        "KIAC-AWS-040",
        "fail",
        "false",
        """
        resource "aws_iam_user_login_profile" "l" {
          user                    = "synthetic"
          password_reset_required = false
        }
        """,
    ),
    (
        "KIAC-AWS-040",
        "unknown",
        "omitted",
        """
        resource "aws_iam_user_login_profile" "l" {
          user = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-041: RDS DB instance not publicly accessible
    (
        "KIAC-AWS-041",
        "pass",
        "false",
        """
        resource "aws_db_instance" "db" {
          identifier          = "synthetic"
          publicly_accessible = false
        }
        """,
    ),
    (
        "KIAC-AWS-041",
        "fail",
        "true",
        """
        resource "aws_db_instance" "db" {
          identifier          = "synthetic"
          publicly_accessible = true
        }
        """,
    ),
    (
        "KIAC-AWS-041",
        "unknown",
        "omitted",
        """
        resource "aws_db_instance" "db" {
          identifier = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-042: RDS DB instance backup retention >= 7
    (
        "KIAC-AWS-042",
        "pass",
        "days_7",
        """
        resource "aws_db_instance" "db" {
          identifier              = "synthetic"
          backup_retention_period = 7
        }
        """,
    ),
    (
        "KIAC-AWS-042",
        "fail",
        "days_1",
        """
        resource "aws_db_instance" "db" {
          identifier              = "synthetic"
          backup_retention_period = 1
        }
        """,
    ),
    (
        "KIAC-AWS-042",
        "unknown",
        "omitted",
        """
        resource "aws_db_instance" "db" {
          identifier = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-043: RDS DB instance deletion protection enabled
    (
        "KIAC-AWS-043",
        "pass",
        "true",
        """
        resource "aws_db_instance" "db" {
          identifier          = "synthetic"
          deletion_protection = true
        }
        """,
    ),
    (
        "KIAC-AWS-043",
        "fail",
        "false",
        """
        resource "aws_db_instance" "db" {
          identifier          = "synthetic"
          deletion_protection = false
        }
        """,
    ),
    (
        "KIAC-AWS-043",
        "unknown",
        "omitted",
        """
        resource "aws_db_instance" "db" {
          identifier = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-044: CloudWatch log group KMS key configured
    (
        "KIAC-AWS-044",
        "pass",
        "literal_alias",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name       = "/synthetic/app"
          kms_key_id = "alias/synthetic-logs"
        }
        """,
    ),
    (
        "KIAC-AWS-044",
        "fail",
        "empty",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name       = "/synthetic/app"
          kms_key_id = ""
        }
        """,
    ),
    (
        "KIAC-AWS-044",
        "unknown",
        "omitted",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name = "/synthetic/app"
        }
        """,
    ),
    # KIAC-AWS-045: CloudWatch log group retention >= 365 days
    (
        "KIAC-AWS-045",
        "pass",
        "days_365",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name              = "/synthetic/app"
          retention_in_days = 365
        }
        """,
    ),
    (
        "KIAC-AWS-045",
        "fail",
        "days_30",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name              = "/synthetic/app"
          retention_in_days = 30
        }
        """,
    ),
    (
        "KIAC-AWS-045",
        "unknown",
        "omitted",
        """
        resource "aws_cloudwatch_log_group" "lg" {
          name = "/synthetic/app"
        }
        """,
    ),
    # KIAC-AWS-046: SNS topic encrypted with KMS
    (
        "KIAC-AWS-046",
        "pass",
        "literal_alias",
        """
        resource "aws_sns_topic" "t" {
          name              = "synthetic"
          kms_master_key_id = "alias/synthetic-sns"
        }
        """,
    ),
    (
        "KIAC-AWS-046",
        "fail",
        "empty",
        """
        resource "aws_sns_topic" "t" {
          name              = "synthetic"
          kms_master_key_id = ""
        }
        """,
    ),
    (
        "KIAC-AWS-046",
        "unknown",
        "omitted",
        """
        resource "aws_sns_topic" "t" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-047: SQS queue encrypted with KMS
    (
        "KIAC-AWS-047",
        "pass",
        "literal_alias",
        """
        resource "aws_sqs_queue" "q" {
          name              = "synthetic"
          kms_master_key_id = "alias/synthetic-sqs"
        }
        """,
    ),
    (
        "KIAC-AWS-047",
        "fail",
        "empty",
        """
        resource "aws_sqs_queue" "q" {
          name              = "synthetic"
          kms_master_key_id = ""
        }
        """,
    ),
    (
        "KIAC-AWS-047",
        "unknown",
        "omitted",
        """
        resource "aws_sqs_queue" "q" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-048: Lambda environment encryption uses KMS key
    (
        "KIAC-AWS-048",
        "pass",
        "literal_arn",
        """
        resource "aws_lambda_function" "fn" {
          function_name = "synthetic"
          kms_key_arn   = "arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000"
        }
        """,
    ),
    (
        "KIAC-AWS-048",
        "fail",
        "empty",
        """
        resource "aws_lambda_function" "fn" {
          function_name = "synthetic"
          kms_key_arn   = ""
        }
        """,
    ),
    (
        "KIAC-AWS-048",
        "unknown",
        "omitted",
        """
        resource "aws_lambda_function" "fn" {
          function_name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-049: ECR repository enables scan on push
    (
        "KIAC-AWS-049",
        "pass",
        "true",
        """
        resource "aws_ecr_repository" "r" {
          name = "synthetic"
          image_scanning_configuration {
            scan_on_push = true
          }
        }
        """,
    ),
    (
        "KIAC-AWS-049",
        "fail",
        "false",
        """
        resource "aws_ecr_repository" "r" {
          name = "synthetic"
          image_scanning_configuration {
            scan_on_push = false
          }
        }
        """,
    ),
    (
        "KIAC-AWS-049",
        "unknown",
        "omitted",
        """
        resource "aws_ecr_repository" "r" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-050: EKS cluster disables public API endpoint
    (
        "KIAC-AWS-050",
        "pass",
        "false",
        """
        resource "aws_eks_cluster" "c" {
          name = "synthetic"
          vpc_config {
            endpoint_public_access = false
          }
        }
        """,
    ),
    (
        "KIAC-AWS-050",
        "fail",
        "true",
        """
        resource "aws_eks_cluster" "c" {
          name = "synthetic"
          vpc_config {
            endpoint_public_access = true
          }
        }
        """,
    ),
    (
        "KIAC-AWS-050",
        "unknown",
        "omitted",
        """
        resource "aws_eks_cluster" "c" {
          name = "synthetic"
        }
        """,
    ),
]


@pytest.mark.parametrize("rule_id,expected,case_name,hcl", EXTENDED_RULE_CASES)
def test_extended_rule_pass_fail_unknown(
    rule_id: str,
    expected: str,
    case_name: str,
    hcl: str,
) -> None:
    rule = _rules_by_id()[rule_id]
    resource = _parse_single_hcl(hcl)
    assert rule.evaluate_resource(resource) == expected, f"{rule_id}/{case_name}"

    model = IaCModel(resources=(resource,), files_scanned=("test.tf",))
    assert rule.evaluate(model) == expected, f"{rule_id}/{case_name} model wrapper"

    direct = evaluate_resource(resource, (rule,))
    assert direct == ((rule, expected),)

    envelope, rc = evaluate_model(
        model, (rule,), pack_name="aws-terraform-v1", pack_version="1.1.0"
    )
    assert validate_envelope(envelope) == []
    if expected == "pass":
        assert rc == EXIT_CLEAN
        assert envelope["findings"] == []
    elif expected == "unknown":
        assert rc == EXIT_CLEAN
        assert len(envelope["findings"]) == 1
        assert envelope["findings"][0]["ext_iac_status"] == "unknown"
        assert envelope["findings"][0]["confidence"] == "low"
    else:
        assert rc == EXIT_FINDINGS
        assert len(envelope["findings"]) == 1
        assert envelope["findings"][0]["ext_iac_status"] == "fail"
        assert envelope["findings"][0]["confidence"] == "high"


def test_new_check_edge_cases_and_hardening() -> None:
    rules = _rules_by_id()

    # Duplicate JSON key in S3 bucket policy cannot bypass KIAC-AWS-013.
    dup_s3 = _parse_single_hcl(
        """
        resource "aws_s3_bucket_policy" "dup" {
          bucket = "synthetic"
          policy = <<-EOF
            {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
          EOF
        }
        """
    )
    assert rules["KIAC-AWS-013"].evaluate_resource(dup_s3) == "unknown"

    # Escaped $${aws:username} in IAM Resource is preserved cleanly, while $$${var.x} stays unknown.
    escaped_res = _parse_single_hcl(
        """
        resource "aws_iam_policy" "esc" {
          name = "synthetic"
          policy = <<-EOF
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::synthetic/$${aws:username}/*"}]}
          EOF
        }
        """
    )
    assert rules["KIAC-AWS-033"].evaluate_resource(escaped_res) == "pass"

    odd_res = _parse_single_hcl(
        """
        resource "aws_iam_policy" "odd" {
          name = "synthetic"
          policy = <<-EOF
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::synthetic/$$${var.p}/*"}]}
          EOF
        }
        """
    )
    assert rules["KIAC-AWS-033"].evaluate_resource(odd_res) == "unknown"

    # Bool must not be coerced to int for threshold checks (attr_gte / attr_lte).
    bool_retention = Resource(
        provider="aws",
        resource_type="aws_db_instance",
        name="bool_ret",
        address="aws_db_instance.bool_ret",
        attributes={"backup_retention_period": True},
        file_path="db.tf",
        start_line=1,
        end_line=3,
    )
    assert rules["KIAC-AWS-042"].evaluate_resource(bool_retention) == "unknown"

    # Resource reference in attr_non_empty emits unknown (unresolvable without plan).
    ref_kms = _parse_single_hcl(
        """
        resource "aws_sns_topic" "ref" {
          name              = "synthetic"
          kms_master_key_id = aws_kms_key.main.arn
        }
        """
    )
    assert rules["KIAC-AWS-046"].evaluate_resource(ref_kms) == "unknown"

    # IAM trust policy wildcard list with non-string sibling still fails (fail > unknown).
    mixed_principal = _parse_single_hcl(
        """
        resource "aws_iam_role" "mix" {
          name               = "synthetic"
          assume_role_policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":{\\"AWS\\":[123,\\"*\\"]},\\"Action\\":\\"sts:AssumeRole\\"}]}"
        }
        """
    )
    assert rules["KIAC-AWS-034"].evaluate_resource(mixed_principal) == "fail"

    # Schema validation rejects malformed parameters on new check kinds.
    for bad_check in (
        {"kind": "attr_gte", "params": {"path": ["a"], "min_value": True}},
        {"kind": "attr_lte", "params": {"path": ["a"], "max_value": "90"}},
        {"kind": "attr_non_empty", "params": {"path": []}},
        {"kind": "blocks_empty", "params": {"attrs": []}},
        {"kind": "sg_no_open_all_ingress", "params": {"extra": 1}},
        {"kind": "nacl_no_open_ingress_port", "params": {"port": 0}},
    ):
        with pytest.raises(RuleSchemaError):
            compile_declarative_rules(
                [
                    {
                        "check": bad_check,
                        "id": "KIAC-AWS-999",
                        "provider": "aws",
                        "resource_types": ["aws_s3_bucket"],
                        "severity": "medium",
                        "version": "1.0.0",
                    }
                ]
            )
