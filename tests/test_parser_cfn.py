"""Tests for CloudFormation YAML/JSON parsing, intrinsics, and adversarial hardening."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from iac_scanner.io_safe import MAX_FILE_BYTES, read_text_utf8_safe
from iac_scanner.parsers.cloudformation import (
    parse_cfn_directory,
    parse_cfn_file,
    parse_cfn_json_text,
    parse_cfn_yaml_text,
)
from iac_scanner.parsers.errors import ParseError
from iac_scanner.paths import PathSecurityError

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_parse_cfn_basic_directory() -> None:
    model = parse_cfn_directory(FIXTURES_DIR / "cfn_basic")
    assert model.files_scanned == ("stack.yaml", "storage.json")
    addresses = [r.address for r in model.resources]
    assert addresses == [
        "AWS::S3::Bucket.LogsBucket",
        "AWS::S3::BucketPolicy.LogsBucketPolicy",
        "AWS::EC2::SecurityGroup.AppSecurityGroup",
        "AWS::CloudTrail::Trail.AuditTrail",
        "AWS::RDS::DBInstance.AppDatabase",
        "AWS::EC2::Volume.DataVolume",
    ]

    bucket = model.resources[0]
    assert bucket.provider == "aws"
    assert bucket.resource_type == "AWS::S3::Bucket"
    assert bucket.name == "LogsBucket"
    assert bucket.file_path == "stack.yaml"
    assert bucket.start_line == 4
    assert bucket.end_line >= bucket.start_line

    vol = model.resources[-1]
    assert vol.file_path == "storage.json"
    assert vol.start_line == 5
    assert vol.end_line >= 11
    assert vol.attributes["Properties"]["Encrypted"] is True


def test_parse_cfn_all_intrinsic_tags_preserved_safely() -> None:
    yaml_text = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  TestBucket:
    Type: AWS::S3::Bucket
    Condition: !Condition IsProd
    Properties:
      RefVal: !Ref EnvName
      SubVal: !Sub "${EnvName}-bucket"
      GetAttDot: !GetAtt OtherBucket.Arn
      GetAttList: !GetAtt [OtherBucket, DomainName]
      JoinVal: !Join ["-", ["a", "b"]]
      IfVal: !If [IsProd, true, false]
      SelectVal: !Select [0, ["a", "b"]]
      FindInMapVal: !FindInMap [EnvMap, dev, key]
      SplitVal: !Split [",", "a,b"]
      Base64Val: !Base64 "hello"
      CidrVal: !Cidr ["10.0.0.0/16", 2, 8]
      ImportVal: !ImportValue SharedBucket
      EqualsVal: !Equals [!Ref EnvName, prod]
      AndVal: !And [!Condition CondA, !Condition CondB]
      OrVal: !Or [!Condition CondA, !Condition CondB]
      NotVal: !Not [!Condition CondA]
      GetAZsVal: !GetAZs ""
      TransformVal: !Transform {Name: "AWS::Include", Parameters: {Location: "s3://b/k"}}
"""
    resources = parse_cfn_yaml_text(yaml_text, "intrinsics.yaml")
    assert len(resources) == 1
    res = resources[0]
    assert res.attributes["Condition"] == {"Condition": "IsProd"}
    props = res.attributes["Properties"]
    assert props["RefVal"] == {"Ref": "EnvName"}
    assert props["SubVal"] == {"Fn::Sub": "${EnvName}-bucket"}
    assert props["GetAttDot"] == {"Fn::GetAtt": ["OtherBucket", "Arn"]}
    assert props["GetAttList"] == {"Fn::GetAtt": ["OtherBucket", "DomainName"]}
    assert props["JoinVal"] == {"Fn::Join": ["-", ["a", "b"]]}
    assert props["IfVal"] == {"Fn::If": ["IsProd", True, False]}
    assert props["SelectVal"] == {"Fn::Select": [0, ["a", "b"]]}
    assert props["FindInMapVal"] == {"Fn::FindInMap": ["EnvMap", "dev", "key"]}
    assert props["SplitVal"] == {"Fn::Split": [",", "a,b"]}
    assert props["Base64Val"] == {"Fn::Base64": "hello"}
    assert props["CidrVal"] == {"Fn::Cidr": ["10.0.0.0/16", 2, 8]}
    assert props["ImportVal"] == {"Fn::ImportValue": "SharedBucket"}
    assert props["EqualsVal"] == {"Fn::Equals": [{"Ref": "EnvName"}, "prod"]}
    assert props["AndVal"] == {
        "Fn::And": [{"Condition": "CondA"}, {"Condition": "CondB"}]
    }
    assert props["OrVal"] == {
        "Fn::Or": [{"Condition": "CondA"}, {"Condition": "CondB"}]
    }
    assert props["NotVal"] == {"Fn::Not": [{"Condition": "CondA"}]}
    assert props["GetAZsVal"] == {"Fn::GetAZs": ""}
    assert props["TransformVal"] == {
        "Fn::Transform": {
            "Name": "AWS::Include",
            "Parameters": {"Location": "s3://b/k"},
        }
    }


def test_parse_cfn_timestamp_kept_as_string() -> None:
    yaml_text = """AWSTemplateFormatVersion: 2010-09-09
Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: synthetic-ts
"""
    resources = parse_cfn_yaml_text(yaml_text, "ts.yaml")
    assert len(resources) == 1
    assert resources[0].name == "LogsBucket"


def test_parse_cfn_rejects_yaml_alias_bomb() -> None:
    bomb = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  A: &a ["lol", "lol", "lol", "lol"]
  B: &b [*a, *a, *a, *a]
  C: &c [*b, *b, *b, *b]
  D: &d [*c, *c, *c, *c]
"""
    with pytest.raises(ParseError, match="anchor|alias"):
        parse_cfn_yaml_text(bomb, "bomb.yaml")


def test_parse_cfn_rejects_yaml_anchor_and_merge_key() -> None:
    anchor_yaml = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Base: &base
    Type: AWS::S3::Bucket
  Copy:
    <<: *base
"""
    with pytest.raises(ParseError, match="anchor|alias|merge"):
        parse_cfn_yaml_text(anchor_yaml, "merge.yaml")


def test_parse_cfn_rejects_duplicate_yaml_keys() -> None:
    dup_yaml = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BucketA:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: one
      BucketName: two
"""
    with pytest.raises(ParseError, match="Duplicate YAML mapping key"):
        parse_cfn_yaml_text(dup_yaml, "dup.yaml")


def test_parse_cfn_rejects_python_and_custom_tags() -> None:
    evil_yaml = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bad:
    Type: AWS::S3::Bucket
    Properties:
      Payload: !!python/object/apply:os.system ["echo pwned"]
"""
    with pytest.raises(ParseError, match="Disallowed YAML tag|malformed YAML"):
        parse_cfn_yaml_text(evil_yaml, "evil.yaml")

    custom_tag = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bad:
    Type: AWS::S3::Bucket
    Properties:
      Payload: !UnknownIntrinsic foo
"""
    with pytest.raises(ParseError, match="Disallowed YAML tag"):
        parse_cfn_yaml_text(custom_tag, "custom.yaml")


@pytest.mark.parametrize("bad_float", [".nan", ".inf", "-.inf"])
def test_parse_cfn_rejects_non_finite_yaml_floats(bad_float: str) -> None:
    text = f"""AWSTemplateFormatVersion: "2010-09-09"
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      Value: {bad_float}
"""
    with pytest.raises(ParseError, match="Non-finite YAML float"):
        parse_cfn_yaml_text(text, "float.yaml")


def test_parse_cfn_rejects_non_string_yaml_key() -> None:
    text = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  B:
    Type: AWS::S3::Bucket
    Properties:
      on: true
"""
    with pytest.raises(ParseError, match="mapping key must be a string"):
        parse_cfn_yaml_text(text, "boolkey.yaml")


def test_parse_cfn_rejects_excessive_yaml_depth() -> None:
    depth = 200
    text = (
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  X: "
        + "[" * depth
        + "1"
        + "]" * depth
    )
    with pytest.raises(ParseError, match="maximum nesting depth"):
        parse_cfn_yaml_text(text, "deep.yaml")


def test_parse_cfn_json_rejects_duplicate_keys_and_non_finite() -> None:
    dup_json = '{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"A":{"Type":"AWS::S3::Bucket"},"A":{"Type":"AWS::EC2::Volume"}}}'
    with pytest.raises(ParseError, match="Duplicate JSON object key"):
        parse_cfn_json_text(dup_json, "dup.json")

    nan_json = '{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"A":{"Type":"AWS::S3::Bucket","Properties":{"X":NaN}}}}'
    with pytest.raises(ParseError, match="Non-standard JSON constant"):
        parse_cfn_json_text(nan_json, "nan.json")


def test_parse_cfn_rejects_invalid_logical_id_and_type() -> None:
    bad_id = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bad-Id:
    Type: AWS::S3::Bucket
"""
    with pytest.raises(ParseError, match="alphanumeric"):
        parse_cfn_yaml_text(bad_id, "badid.yaml")

    bad_type = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodId:
    Type: NotACfnType
"""
    with pytest.raises(ParseError, match="invalid Type"):
        parse_cfn_yaml_text(bad_type, "badtype.yaml")


def test_parse_cfn_rejects_null_byte_and_control_chars(tmp_path: Path) -> None:
    bad = tmp_path / "ctrl.yaml"
    bad.write_bytes(b'AWSTemplateFormatVersion: "2010-09-09"\x07\n')
    with pytest.raises(ParseError, match="control character"):
        parse_cfn_file(bad, tmp_path)

    nul = tmp_path / "nul.yaml"
    nul.write_bytes(b'AWSTemplateFormatVersion: "2010-09-09"\x00\n')
    with pytest.raises(ParseError, match="null byte"):
        parse_cfn_file(nul, tmp_path)


def test_read_text_safe_rejects_oversized_file(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a" * 1024)
    with pytest.raises(ValueError, match="exceeds limit"):
        read_text_utf8_safe(big, tmp_path, max_bytes=512)
    assert MAX_FILE_BYTES == 10 * 1024 * 1024


def test_parse_cfn_rejects_symlink_or_junction(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.yaml"
    secret.write_text(
        'AWSTemplateFormatVersion: "2010-09-09"\nResources: {}\n', encoding="utf-8"
    )

    scan_root = tmp_path / "scan"
    scan_root.mkdir()
    link_dir = scan_root / "linked"

    created = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_dir), str(outside)],
            capture_output=True,
            check=False,
        )
        created = proc.returncode == 0
    else:
        os.symlink(outside, link_dir, target_is_directory=True)
        created = True

    if not created:
        pytest.skip("Could not create junction/symlink in this environment")

    with pytest.raises((PathSecurityError, ParseError)):
        parse_cfn_file(link_dir / "secret.yaml", scan_root)


def test_parse_rejects_lone_surrogates_and_directory_target(tmp_path: Path) -> None:
    with pytest.raises(ParseError, match="surrogate"):
        parse_cfn_json_text(
            '{"AWSTemplateFormatVersion":"2010-09-09","Description":"\\uD800","Resources":{}}',
            "surrogate.json",
        )
    with pytest.raises(ParseError, match="surrogate"):
        parse_cfn_yaml_text(
            'AWSTemplateFormatVersion: "2010-09-09"\nDescription: "\ud800"\nResources: {}\n',
            "surrogate.yaml",
        )
    subdir = tmp_path / "subdir"
    subdir.mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        read_text_utf8_safe(subdir, tmp_path)
