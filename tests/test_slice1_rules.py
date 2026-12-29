"""Slice 1 tests: 50 stable-ID KIAC-AWS-* rules (pass/fail/unknown), per-resource evaluation, and demo fixture."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from iac_scanner import cli
from iac_scanner.engine import (
    EXIT_CLEAN,
    EXIT_FINDINGS,
    evaluate_model,
    evaluate_resource,
)
from iac_scanner.envelope import strict_json_loads, validate_envelope
from iac_scanner.models import DeclarativeRule, IaCModel, Resource, ResourceRule, Rule
from iac_scanner.pack import PackError, default_pack_dir, load_rule_pack
from iac_scanner.parsers.terraform import parse_hcl_text
from iac_scanner.rules import RuleSchemaError, compile_declarative_rules

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
DEMO_DIR = FIXTURES_DIR / "tf_misconfigured_demo"

EXPECTED_RULE_IDS = tuple(f"KIAC-AWS-{i:03d}" for i in range(1, 51))


def _rules_by_id() -> dict[str, DeclarativeRule]:
    pack = load_rule_pack(default_pack_dir())
    assert pack.name == "aws-terraform-v1"
    assert pack.version == "1.1.0"
    assert tuple(r.id for r in pack.rules) == EXPECTED_RULE_IDS
    result: dict[str, DeclarativeRule] = {}
    for rule in pack.rules:
        assert isinstance(rule, DeclarativeRule)
        assert isinstance(rule, ResourceRule)
        assert isinstance(rule, Rule)
        result[rule.id] = rule
    return result


def _parse_single_hcl(hcl_text: str) -> Resource:
    resources = parse_hcl_text(hcl_text, "test.tf")
    assert len(resources) == 1
    return resources[0]


# ---------------------------------------------------------------------------
# Pass / Fail / Unknown matrix for EVERY rule KIAC-AWS-001 .. KIAC-AWS-012
# ---------------------------------------------------------------------------

RULE_CASES: list[tuple[str, str, str, str]] = [
    # KIAC-AWS-001: S3 bucket versioning enabled
    (
        "KIAC-AWS-001",
        "pass",
        "enabled",
        """
        resource "aws_s3_bucket_versioning" "b" {
          bucket = "synthetic"
          versioning_configuration {
            status = "Enabled"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-001",
        "fail",
        "suspended",
        """
        resource "aws_s3_bucket_versioning" "b" {
          bucket = "synthetic"
          versioning_configuration {
            status = "Suspended"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-001",
        "unknown",
        "var_ref",
        """
        resource "aws_s3_bucket_versioning" "b" {
          bucket = "synthetic"
          versioning_configuration {
            status = var.versioning_status
          }
        }
        """,
    ),
    (
        "KIAC-AWS-001",
        "unknown",
        "omitted_block",
        """
        resource "aws_s3_bucket_versioning" "b" {
          bucket = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-002: S3 bucket public access block (all 4 flags true)
    (
        "KIAC-AWS-002",
        "pass",
        "all_true",
        """
        resource "aws_s3_bucket_public_access_block" "p" {
          bucket                  = "synthetic"
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """,
    ),
    (
        "KIAC-AWS-002",
        "fail",
        "one_false",
        """
        resource "aws_s3_bucket_public_access_block" "p" {
          bucket                  = "synthetic"
          block_public_acls       = true
          block_public_policy     = false
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """,
    ),
    (
        "KIAC-AWS-002",
        "fail",
        "false_beats_unknown",
        """
        resource "aws_s3_bucket_public_access_block" "p" {
          bucket                  = "synthetic"
          block_public_acls       = false
          block_public_policy     = var.block_policy
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """,
    ),
    (
        "KIAC-AWS-002",
        "unknown",
        "omitted_flag",
        """
        resource "aws_s3_bucket_public_access_block" "p" {
          bucket                  = "synthetic"
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
        }
        """,
    ),
    (
        "KIAC-AWS-002",
        "unknown",
        "var_ref",
        """
        resource "aws_s3_bucket_public_access_block" "p" {
          bucket                  = "synthetic"
          block_public_acls       = true
          block_public_policy     = var.block_policy
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """,
    ),
    # KIAC-AWS-003: S3 bucket server-side encryption configured
    (
        "KIAC-AWS-003",
        "pass",
        "aes256",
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
        "KIAC-AWS-003",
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
        "KIAC-AWS-003",
        "fail",
        "invalid_alg",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = "none"
            }
          }
        }
        """,
    ),
    (
        "KIAC-AWS-003",
        "unknown",
        "omitted_rule",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-003",
        "unknown",
        "local_ref",
        """
        resource "aws_s3_bucket_server_side_encryption_configuration" "e" {
          bucket = "synthetic"
          rule {
            apply_server_side_encryption_by_default {
              sse_algorithm = local.sse_alg
            }
          }
        }
        """,
    ),
    # KIAC-AWS-004: S3 bucket ACL not public-read / public-read-write
    (
        "KIAC-AWS-004",
        "pass",
        "bucket_private",
        """
        resource "aws_s3_bucket" "b" {
          bucket = "synthetic"
          acl    = "private"
        }
        """,
    ),
    (
        "KIAC-AWS-004",
        "pass",
        "acl_resource_private",
        """
        resource "aws_s3_bucket_acl" "a" {
          bucket = "synthetic"
          acl    = "private"
        }
        """,
    ),
    (
        "KIAC-AWS-004",
        "fail",
        "public_read",
        """
        resource "aws_s3_bucket" "b" {
          bucket = "synthetic"
          acl    = "public-read"
        }
        """,
    ),
    (
        "KIAC-AWS-004",
        "fail",
        "public_read_write_acl_res",
        """
        resource "aws_s3_bucket_acl" "a" {
          bucket = "synthetic"
          acl    = "public-read-write"
        }
        """,
    ),
    (
        "KIAC-AWS-004",
        "unknown",
        "omitted_acl",
        """
        resource "aws_s3_bucket" "b" {
          bucket = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-004",
        "unknown",
        "var_ref",
        """
        resource "aws_s3_bucket_acl" "a" {
          bucket = "synthetic"
          acl    = var.bucket_acl
        }
        """,
    ),
    # KIAC-AWS-005: EBS volume encryption enabled
    (
        "KIAC-AWS-005",
        "pass",
        "encrypted_true",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = true
        }
        """,
    ),
    (
        "KIAC-AWS-005",
        "fail",
        "encrypted_false",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = false
        }
        """,
    ),
    (
        "KIAC-AWS-005",
        "unknown",
        "omitted",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          size              = 10
        }
        """,
    ),
    (
        "KIAC-AWS-005",
        "unknown",
        "var_ref",
        """
        resource "aws_ebs_volume" "v" {
          availability_zone = "us-east-1a"
          size              = 10
          encrypted         = var.ebs_encrypted
        }
        """,
    ),
    # KIAC-AWS-006: Security group ingress must not allow SSH (22) from 0.0.0.0/0 or ::/0
    (
        "KIAC-AWS-006",
        "pass",
        "restricted_cidr",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["10.0.0.0/8"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-006",
        "pass",
        "different_port_open",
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
        "KIAC-AWS-006",
        "pass",
        "egress_rule",
        """
        resource "aws_security_group_rule" "r" {
          type        = "egress"
          from_port   = 22
          to_port     = 22
          protocol    = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """,
    ),
    (
        "KIAC-AWS-006",
        "fail",
        "ipv4_open",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-006",
        "fail",
        "ipv6_open_rule",
        """
        resource "aws_security_group_rule" "r" {
          type             = "ingress"
          from_port        = 20
          to_port          = 25
          protocol         = "tcp"
          ipv6_cidr_blocks = ["::/0"]
        }
        """,
    ),
    (
        "KIAC-AWS-006",
        "fail",
        "all_protocols_open",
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
        "KIAC-AWS-006",
        "unknown",
        "omitted_ingress",
        """
        resource "aws_security_group" "sg" {
          name = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-006",
        "unknown",
        "var_cidrs",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = var.ssh_cidrs
          }
        }
        """,
    ),
    # KIAC-AWS-007: Security group ingress must not allow RDP (3389) from 0.0.0.0/0 or ::/0
    (
        "KIAC-AWS-007",
        "pass",
        "restricted_cidr",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port   = 3389
            to_port     = 3389
            protocol    = "tcp"
            cidr_blocks = ["192.168.0.0/16"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-007",
        "fail",
        "ipv4_open",
        """
        resource "aws_security_group_rule" "r" {
          type        = "ingress"
          from_port   = 3389
          to_port     = 3389
          protocol    = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """,
    ),
    (
        "KIAC-AWS-007",
        "fail",
        "ipv6_open",
        """
        resource "aws_security_group" "sg" {
          ingress {
            from_port        = 0
            to_port          = 65535
            protocol         = "tcp"
            ipv6_cidr_blocks = ["::/0"]
          }
        }
        """,
    ),
    (
        "KIAC-AWS-007",
        "unknown",
        "local_cidrs",
        """
        resource "aws_security_group_rule" "r" {
          type        = "ingress"
          from_port   = 3389
          to_port     = 3389
          protocol    = "tcp"
          cidr_blocks = local.admin_cidrs
        }
        """,
    ),
    # KIAC-AWS-008: EC2 instance requires IMDSv2
    (
        "KIAC-AWS-008",
        "pass",
        "required",
        """
        resource "aws_instance" "i" {
          ami           = "ami-00000000000000000"
          instance_type = "t3.micro"
          metadata_options {
            http_tokens = "required"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-008",
        "fail",
        "optional",
        """
        resource "aws_instance" "i" {
          ami           = "ami-00000000000000000"
          instance_type = "t3.micro"
          metadata_options {
            http_tokens = "optional"
          }
        }
        """,
    ),
    (
        "KIAC-AWS-008",
        "unknown",
        "omitted_block",
        """
        resource "aws_instance" "i" {
          ami           = "ami-00000000000000000"
          instance_type = "t3.micro"
        }
        """,
    ),
    (
        "KIAC-AWS-008",
        "unknown",
        "var_ref",
        """
        resource "aws_instance" "i" {
          ami           = "ami-00000000000000000"
          instance_type = "t3.micro"
          metadata_options {
            http_tokens = var.http_tokens
          }
        }
        """,
    ),
    # KIAC-AWS-009: CloudTrail log file validation enabled
    (
        "KIAC-AWS-009",
        "pass",
        "true",
        """
        resource "aws_cloudtrail" "t" {
          name                       = "synthetic"
          enable_log_file_validation = true
        }
        """,
    ),
    (
        "KIAC-AWS-009",
        "fail",
        "false",
        """
        resource "aws_cloudtrail" "t" {
          name                       = "synthetic"
          enable_log_file_validation = false
        }
        """,
    ),
    (
        "KIAC-AWS-009",
        "unknown",
        "omitted",
        """
        resource "aws_cloudtrail" "t" {
          name = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-009",
        "unknown",
        "var_ref",
        """
        resource "aws_cloudtrail" "t" {
          name                       = "synthetic"
          enable_log_file_validation = var.log_validation
        }
        """,
    ),
    # KIAC-AWS-010: CloudTrail multi-region trail enabled
    (
        "KIAC-AWS-010",
        "pass",
        "true",
        """
        resource "aws_cloudtrail" "t" {
          name                  = "synthetic"
          is_multi_region_trail = true
        }
        """,
    ),
    (
        "KIAC-AWS-010",
        "fail",
        "false",
        """
        resource "aws_cloudtrail" "t" {
          name                  = "synthetic"
          is_multi_region_trail = false
        }
        """,
    ),
    (
        "KIAC-AWS-010",
        "unknown",
        "omitted",
        """
        resource "aws_cloudtrail" "t" {
          name = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-010",
        "unknown",
        "local_ref",
        """
        resource "aws_cloudtrail" "t" {
          name                  = "synthetic"
          is_multi_region_trail = local.multi_region
        }
        """,
    ),
    # KIAC-AWS-011: IAM policy does not allow wildcard Action = "*" with Effect = "Allow"
    (
        "KIAC-AWS-011",
        "pass",
        "scoped_actions",
        """
        resource "aws_iam_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":[\\"s3:GetObject\\"],\\"Resource\\":\\"arn:aws:s3:::synthetic/*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-011",
        "pass",
        "deny_wildcard",
        """
        resource "aws_iam_role_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Deny\\",\\"Action\\":\\"*\\",\\"Resource\\":\\"*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-011",
        "fail",
        "allow_star_string",
        """
        resource "aws_iam_policy" "p" {
          name   = "synthetic"
          policy = "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",\\"Resource\\":\\"*\\"}]}"
        }
        """,
    ),
    (
        "KIAC-AWS-011",
        "fail",
        "heredoc_star_list",
        """
        resource "aws_iam_policy" "p" {
          name = "synthetic"
          policy = <<-EOF
            {
              "Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": ["s3:ListBucket", "*"], "Resource": "*"}]
            }
          EOF
        }
        """,
    ),
    (
        "KIAC-AWS-011",
        "unknown",
        "var_ref",
        """
        resource "aws_iam_policy" "p" {
          name   = "synthetic"
          policy = data.aws_iam_policy_document.example.json
        }
        """,
    ),
    (
        "KIAC-AWS-011",
        "unknown",
        "omitted",
        """
        resource "aws_iam_policy" "p" {
          name = "synthetic"
        }
        """,
    ),
    # KIAC-AWS-012: RDS DB instance encryption at rest enabled
    (
        "KIAC-AWS-012",
        "pass",
        "encrypted_true",
        """
        resource "aws_db_instance" "db" {
          identifier        = "synthetic"
          storage_encrypted = true
        }
        """,
    ),
    (
        "KIAC-AWS-012",
        "fail",
        "encrypted_false",
        """
        resource "aws_db_instance" "db" {
          identifier        = "synthetic"
          storage_encrypted = false
        }
        """,
    ),
    (
        "KIAC-AWS-012",
        "unknown",
        "omitted",
        """
        resource "aws_db_instance" "db" {
          identifier = "synthetic"
        }
        """,
    ),
    (
        "KIAC-AWS-012",
        "unknown",
        "var_ref",
        """
        resource "aws_db_instance" "db" {
          identifier        = "synthetic"
          storage_encrypted = var.db_encrypted
        }
        """,
    ),
]


@pytest.mark.parametrize("rule_id,expected,case_name,hcl", RULE_CASES)
def test_rule_pass_fail_unknown(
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


def test_every_rule_has_pass_fail_and_unknown_cases() -> None:
    from test_slice1_extended_rules import EXTENDED_RULE_CASES

    seen: dict[str, set[str]] = {rid: set() for rid in EXPECTED_RULE_IDS}
    for rule_id, expected, _case_name, _hcl in [*RULE_CASES, *EXTENDED_RULE_CASES]:
        seen[rule_id].add(expected)
    for rule_id in EXPECTED_RULE_IDS:
        assert seen[rule_id] == {"pass", "fail", "unknown"}, (
            f"{rule_id} missing test statuses: {seen[rule_id]}"
        )


def test_per_resource_evaluation_emits_finding_per_resource() -> None:
    hcl = """
resource "aws_ebs_volume" "secure" {
  availability_zone = "us-east-1a"
  encrypted         = true
}
resource "aws_ebs_volume" "bad_one" {
  availability_zone = "us-east-1a"
  encrypted         = false
}
resource "aws_ebs_volume" "bad_two" {
  availability_zone = "us-east-1b"
  encrypted         = false
}
resource "aws_ebs_volume" "unknown_one" {
  availability_zone = "us-east-1c"
  encrypted         = var.enc
}
"""
    resources = parse_hcl_text(hcl, "storage.tf")
    model = IaCModel(resources=tuple(resources), files_scanned=("storage.tf",))
    rule = _rules_by_id()["KIAC-AWS-005"]

    envelope, rc = evaluate_model(
        model, (rule,), pack_name="aws-terraform-v1", pack_version="1.1.0"
    )
    assert rc == EXIT_FINDINGS
    assert validate_envelope(envelope) == []
    by_addr = {f["ext_iac_resource_address"]: f for f in envelope["findings"]}
    assert set(by_addr) == {
        "aws_ebs_volume.bad_one",
        "aws_ebs_volume.bad_two",
        "aws_ebs_volume.unknown_one",
    }
    assert by_addr["aws_ebs_volume.bad_one"]["ext_iac_status"] == "fail"
    assert by_addr["aws_ebs_volume.bad_two"]["ext_iac_status"] == "fail"
    assert by_addr["aws_ebs_volume.unknown_one"]["ext_iac_status"] == "unknown"
    finding_ids = {f["finding_id"] for f in envelope["findings"]}
    assert len(finding_ids) == 3


def test_misconfigured_demo_fixture_emits_all_50_findings_deterministically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _deny_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Network access is forbidden during scan")

    monkeypatch.setattr(socket, "create_connection", _deny_network)

    proc_a = subprocess.run(
        [sys.executable, "-m", "iac_scanner.cli", "scan", str(DEMO_DIR), "--offline"],
        capture_output=True,
        check=False,
    )
    proc_b = subprocess.run(
        [sys.executable, "-m", "iac_scanner.cli", "scan", str(DEMO_DIR), "--offline"],
        capture_output=True,
        check=False,
    )
    assert proc_a.returncode == EXIT_FINDINGS
    assert proc_b.returncode == EXIT_FINDINGS
    assert proc_a.stderr == b""
    assert proc_a.stdout == proc_b.stdout
    assert b"\r\n" not in proc_a.stdout

    envelope = strict_json_loads(proc_a.stdout.decode("utf-8"))
    assert validate_envelope(envelope) == []
    assert envelope["pack"] == {"name": "aws-terraform-v1", "version": "1.1.0"}
    assert envelope["ext_iac_pack_version"] == "1.1.0"

    found_ids = sorted(f["rule_id"] for f in envelope["findings"])
    assert found_ids == list(EXPECTED_RULE_IDS)
    assert all(f["ext_iac_status"] == "fail" for f in envelope["findings"])
    assert all(f["confidence"] == "high" for f in envelope["findings"])


def test_aws_terraform_v1_pack_tamper_detection(tmp_path: Path) -> None:
    pack_copy = tmp_path / "aws-terraform-v1"
    shutil.copytree(default_pack_dir(), pack_copy)
    (pack_copy / "CATALOG.md").write_text("# tampered\n", encoding="utf-8")
    with pytest.raises(PackError, match="SHA-256 mismatch"):
        load_rule_pack(pack_copy)


@pytest.mark.parametrize(
    "bad_rules",
    [
        [{"id": "CKV_AWS_1"}],
        "not-a-list",
        [
            {
                "check": {"kind": "exec_python", "params": {}},
                "id": "KIAC-AWS-001",
                "provider": "aws",
                "resource_types": ["aws_s3_bucket"],
                "severity": "high",
                "version": "1.0.0",
            }
        ],
        [
            {
                "check": {
                    "kind": "attr_equals",
                    "params": {"path": ["a"], "expected": True},
                },
                "id": "KIAC-AWS-001",
                "provider": "aws",
                "resource_types": ["aws_s3_bucket"],
                "severity": "extreme",
                "version": "1.0.0",
            }
        ],
        [
            {
                "check": {
                    "kind": "attr_equals",
                    "params": {"path": ["a"], "expected": True},
                },
                "id": "KIAC-AWS-001",
                "provider": "aws",
                "resource_types": ["aws_s3_bucket"],
                "severity": "high",
                "version": "1.0.0",
            },
            {
                "check": {
                    "kind": "attr_equals",
                    "params": {"path": ["b"], "expected": True},
                },
                "id": "KIAC-AWS-001",
                "provider": "aws",
                "resource_types": ["aws_s3_bucket"],
                "severity": "high",
                "version": "1.0.0",
            },
        ],
    ],
)
def test_compile_declarative_rules_rejects_invalid_specs(bad_rules: Any) -> None:
    with pytest.raises(RuleSchemaError):
        compile_declarative_rules(bad_rules)


def test_pack_loads_valid_custom_declarative_pack(tmp_path: Path) -> None:
    raw_rules = [
        {
            "check": {
                "kind": "attr_equals",
                "params": {"expected": True, "path": ["encrypted"]},
            },
            "cis_control": "CIS AWS v3.0 2.2.1",
            "id": "KIAC-AWS-901",
            "message": "Synthetic custom rule",
            "provider": "aws",
            "resource_types": ["aws_ebs_volume"],
            "severity": "high",
            "title": "Synthetic EBS check",
            "version": "1.0.0",
        }
    ]
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps(raw_rules), encoding="utf-8")
    rules_sha = hashlib.sha256(rules_path.read_bytes()).hexdigest()

    manifest = {
        "checksums": {"rules.json": rules_sha},
        "name": "custom-pack",
        "rules": ["KIAC-AWS-901"],
        "schema_version": "0",
        "version": "0.1.0",
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    (tmp_path / "SHA256SUMS").write_text(
        f"{manifest_sha}  manifest.json\n{rules_sha}  rules.json\n",
        encoding="utf-8",
    )

    loaded = load_rule_pack(tmp_path)
    assert loaded.name == "custom-pack"
    assert len(loaded.rules) == 1
    assert loaded.rules[0].id == "KIAC-AWS-901"


def test_cli_exit_code_0_on_unknown_only_fixture(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_ebs_volume" "u" { encrypted = var.enc }\n',
        encoding="utf-8",
    )
    rc = cli.main(["scan", str(tmp_path), "--offline"])
    out = capsys.readouterr().out
    assert rc == EXIT_CLEAN
    parsed = strict_json_loads(out)
    assert validate_envelope(parsed) == []
    assert {f["rule_id"] for f in parsed["findings"]} == {
        "KIAC-AWS-005",
        "KIAC-AWS-020",
    }
    assert all(f["ext_iac_status"] == "unknown" for f in parsed["findings"])


# ---------------------------------------------------------------------------
# PR #2 antagonistic review regression tests
# ---------------------------------------------------------------------------


def test_major1_strict_json_loads_rejects_duplicate_keys() -> None:
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        strict_json_loads('{"Action": "*", "Action": "s3:GetObject"}')
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        strict_json_loads('{"a": 1, "\\u0061": 2}')


def test_major1_iam_policy_duplicate_key_cannot_bypass() -> None:
    hcl = """
resource "aws_iam_policy" "dup" {
  name = "synthetic-dup"
  policy = <<-EOF
    {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Action":"s3:GetObject","Resource":"*"}]}
  EOF
}
"""
    rule = _rules_by_id()["KIAC-AWS-011"]
    assert rule.evaluate_resource(_parse_single_hcl(hcl)) == "unknown"


def test_major1_pack_rejects_duplicate_key_manifest(tmp_path: Path) -> None:
    rules_path = tmp_path / "rules.json"
    rules_path.write_text("[]\n", encoding="utf-8")
    rules_sha = hashlib.sha256(rules_path.read_bytes()).hexdigest()
    manifest_text = (
        f'{{"checksums": {{"rules.json": "{rules_sha}"}}, '
        '"name": "a", "name": "b", "rules": [], "schema_version": "0", "version": "0.1.0"}\n'
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    (tmp_path / "SHA256SUMS").write_text(
        f"{manifest_sha}  manifest.json\n{rules_sha}  rules.json\n",
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="Duplicate JSON object key"):
        load_rule_pack(tmp_path)


def test_major2_iam_policy_escaped_dollar_variables() -> None:
    rule = _rules_by_id()["KIAC-AWS-011"]

    scoped_escaped = """
resource "aws_iam_policy" "ok" {
  name = "synthetic-ok"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::synthetic/$${aws:username}/*"
      }]
    }
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(scoped_escaped)) == "pass"

    wildcard_escaped = """
resource "aws_iam_policy" "bad" {
  name = "synthetic-bad"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "*",
        "Resource": "arn:aws:s3:::synthetic/$${aws:username}/*"
      }]
    }
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(wildcard_escaped)) == "fail"

    odd_unescaped = """
resource "aws_iam_policy" "expr" {
  name = "synthetic-expr"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::synthetic/$$${var.prefix}/*"
      }]
    }
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(odd_unescaped)) == "unknown"


def test_major3_minified_tf_json_distinct_finding_and_evidence_hashes(
    tmp_path: Path,
) -> None:
    from iac_scanner.parsers.terraform import parse_terraform_directory

    minified = (
        '{"resource":{"aws_ebs_volume":{'
        '"vol_a":{"availability_zone":"us-east-1a","encrypted":false},'
        '"vol_b":{"availability_zone":"us-east-1b","encrypted":false}'
        "}}}"
    )
    (tmp_path / "main.tf.json").write_text(minified, encoding="utf-8")
    model = parse_terraform_directory(tmp_path)
    assert [r.start_line for r in model.resources] == [1, 1]

    rule = _rules_by_id()["KIAC-AWS-005"]
    envelope, rc = evaluate_model(
        model, (rule,), pack_name="aws-terraform-v1", pack_version="1.1.0"
    )
    assert rc == EXIT_FINDINGS
    assert validate_envelope(envelope) == []
    assert len(envelope["findings"]) == 2
    assert len({f["evidence_hash"] for f in envelope["findings"]}) == 2
    assert len({f["finding_id"] for f in envelope["findings"]}) == 2


def test_major4_iam_action_list_precedence_and_not_action() -> None:
    rule = _rules_by_id()["KIAC-AWS-011"]

    mixed_fail = """
resource "aws_iam_policy" "mixed_fail" {
  name = "synthetic"
  policy = <<-EOF
    {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[123,"*"],"Resource":"*"}]}
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(mixed_fail)) == "fail"

    mixed_unknown = """
resource "aws_iam_policy" "mixed_unknown" {
  name = "synthetic"
  policy = <<-EOF
    {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[123,"s3:GetObject"],"Resource":"*"}]}
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(mixed_unknown)) == "unknown"

    allow_not_action = """
resource "aws_iam_policy" "not_action" {
  name = "synthetic"
  policy = <<-EOF
    {"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(allow_not_action)) == "fail"

    deny_not_action = """
resource "aws_iam_policy" "deny_not_action" {
  name = "synthetic"
  policy = <<-EOF
    {"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotAction":"s3:GetObject","Resource":"*"}]}
  EOF
}
"""
    assert rule.evaluate_resource(_parse_single_hcl(deny_not_action)) == "pass"


def test_minors_sg_self_protocol_and_acl_strip() -> None:
    ssh_rule = _rules_by_id()["KIAC-AWS-006"]
    acl_rule = _rules_by_id()["KIAC-AWS-004"]

    self_false = """
resource "aws_security_group" "sg" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    self      = false
  }
}
"""
    assert ssh_rule.evaluate_resource(_parse_single_hcl(self_false)) == "unknown"

    self_true = """
resource "aws_security_group" "sg" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    self      = true
  }
}
"""
    assert ssh_rule.evaluate_resource(_parse_single_hcl(self_true)) == "pass"

    bool_protocol = Resource(
        provider="aws",
        resource_type="aws_security_group_rule",
        name="bad_proto",
        address="aws_security_group_rule.bad_proto",
        attributes={
            "type": "ingress",
            "from_port": 22,
            "to_port": 22,
            "protocol": True,
            "cidr_blocks": ["0.0.0.0/0"],
        },
        file_path="sg.tf",
        start_line=1,
        end_line=6,
    )
    assert ssh_rule.evaluate_resource(bool_protocol) == "unknown"

    list_protocol = Resource(
        provider="aws",
        resource_type="aws_security_group_rule",
        name="list_proto",
        address="aws_security_group_rule.list_proto",
        attributes={
            "type": "ingress",
            "from_port": 22,
            "to_port": 22,
            "protocol": ["tcp"],
            "cidr_blocks": ["0.0.0.0/0"],
        },
        file_path="sg.tf",
        start_line=1,
        end_line=6,
    )
    assert ssh_rule.evaluate_resource(list_protocol) == "unknown"

    padded_acl = """
resource "aws_s3_bucket" "b" {
  bucket = "synthetic"
  acl    = " public-read "
}
"""
    assert acl_rule.evaluate_resource(_parse_single_hcl(padded_acl)) == "fail"
