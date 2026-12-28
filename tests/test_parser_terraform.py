"""Tests for Terraform (.tf HCL2 and .tf.json) parsing and path security."""

from __future__ import annotations

from pathlib import Path

import pytest

from iac_scanner.parsers.terraform import (
    ParseError,
    parse_hcl_text,
    parse_terraform_directory,
    parse_tf_json_text,
)
from iac_scanner.paths import (
    PathSecurityError,
    normalize_relative_posix_path,
    validate_relative_posix_path,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_parse_tf_basic_directory() -> None:
    model = parse_terraform_directory(FIXTURES_DIR / "tf_basic")
    assert model.files_scanned == ("main.tf", "storage.tf.json")
    assert [r.address for r in model.resources] == [
        "aws_s3_bucket.example_logs",
        "aws_security_group.example_app",
        "aws_ebs_volume.example_data",
    ]

    bucket = model.resources[0]
    assert bucket.provider == "aws"
    assert bucket.resource_type == "aws_s3_bucket"
    assert bucket.name == "example_logs"
    assert bucket.file_path == "main.tf"
    assert bucket.start_line == 2
    assert bucket.end_line == 10
    assert bucket.attributes["bucket"] == "synthetic-example-logs"
    assert bucket.attributes["force_destroy"] is False
    assert "__start_line__" not in bucket.attributes
    assert "__end_line__" not in bucket.attributes
    assert "__is_block__" not in bucket.attributes

    sg = model.resources[1]
    assert sg.start_line == 12
    assert sg.end_line == 22
    assert sg.attributes["ingress"][0]["from_port"] == 443
    assert "__start_line__" not in sg.attributes["ingress"][0]

    ebs = model.resources[2]
    assert ebs.provider == "aws"
    assert ebs.resource_type == "aws_ebs_volume"
    assert ebs.name == "example_data"
    assert ebs.file_path == "storage.tf.json"
    assert ebs.start_line == 4
    assert ebs.end_line == 11
    assert ebs.attributes["encrypted"] is True


def test_parse_tf_json_list_form() -> None:
    text = """{
  "resource": [
    {
      "google_storage_bucket": {
        "logs": {
          "location": "US"
        }
      }
    }
  ]
}
"""
    resources = parse_tf_json_text(text, "gcp/main.tf.json")
    assert len(resources) == 1
    res = resources[0]
    assert res.provider == "google"
    assert res.address == "google_storage_bucket.logs"
    assert res.file_path == "gcp/main.tf.json"
    assert res.start_line == 5
    assert res.end_line == 7


def test_parse_empty_hcl_returns_empty() -> None:
    assert parse_hcl_text("   \n# comment only\n", "empty.tf") == []


def test_parse_malformed_hcl_raises() -> None:
    with pytest.raises(ParseError, match="malformed HCL"):
        parse_terraform_directory(FIXTURES_DIR / "malformed_hcl")


def test_parse_malformed_json_raises() -> None:
    with pytest.raises(ParseError, match="malformed JSON"):
        parse_terraform_directory(FIXTURES_DIR / "malformed_json")


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_parse_tf_json_rejects_non_rfc8259_constants(token: str) -> None:
    text = f'{{"resource": {{"aws_s3_bucket": {{"b": {{"val": {token}}}}}}}}}'
    with pytest.raises(ParseError, match="Non-standard JSON constant"):
        parse_tf_json_text(text, "bad.tf.json")


def test_parse_tf_json_rejects_non_object_root() -> None:
    with pytest.raises(ParseError, match="top-level JSON object"):
        parse_tf_json_text("[]", "bad.tf.json")


@pytest.mark.parametrize(
    "payload",
    [
        '{"resource": {"aws_s3_bucket": {"a": {}}}, "resource": {"aws_s3_bucket": {"b": {}}}}',
        '{"resource": {"aws_s3_bucket": {"dup": {"bucket": "a"}, "dup": {"bucket": "b"}}}}',
        '{"resource": {"aws_s3_bucket": {"dup": {"bucket": "a"}, "\\u0064up": {"bucket": "b"}}}}',
    ],
)
def test_parse_tf_json_rejects_duplicate_keys(payload: str) -> None:
    with pytest.raises(ParseError, match="Duplicate JSON object key"):
        parse_tf_json_text(payload, "dup.tf.json")


def test_parse_tf_json_rejects_excessive_nesting() -> None:
    depth = 1500
    payload = '{"a":' * depth + "1" + "}" * depth
    with pytest.raises(ParseError, match="malformed JSON|excessive JSON nesting"):
        parse_tf_json_text(payload, "deep.tf.json")


def test_duplicate_resource_address_raises(tmp_path: Path) -> None:
    (tmp_path / "a.tf").write_text(
        'resource "aws_s3_bucket" "dup" { bucket = "a" }\n', encoding="utf-8"
    )
    (tmp_path / "b.tf").write_text(
        'resource "aws_s3_bucket" "dup" { bucket = "b" }\n', encoding="utf-8"
    )
    with pytest.raises(ParseError, match="Duplicate resource address"):
        parse_terraform_directory(tmp_path)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "../secret.tf",
        "sub/../../escape.tf",
        "/etc/passwd",
        "C:/Windows/System32/config",
        "//server/share/file.tf",
        "\\\\server\\share\\file.tf",
        "main.tf\x00.txt",
        ".",
    ],
)
def test_validate_relative_posix_path_rejects_unsafe(bad_path: str) -> None:
    with pytest.raises(PathSecurityError):
        validate_relative_posix_path(bad_path)


def test_normalize_relative_posix_path_rejects_escape(tmp_path: Path) -> None:
    root = tmp_path / "scan"
    root.mkdir()
    outside = tmp_path / "outside.tf"
    outside.write_text("", encoding="utf-8")
    with pytest.raises(PathSecurityError, match="escapes scan root"):
        normalize_relative_posix_path(outside, root)
