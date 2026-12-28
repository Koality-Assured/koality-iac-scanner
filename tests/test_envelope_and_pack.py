"""Tests for rule interface, rule-pack verification, and envelope v0 emission."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from iac_scanner.engine import EXIT_CLEAN, EXIT_FINDINGS, evaluate_model
from iac_scanner.envelope import (
    build_finding,
    compute_evidence_hash,
    compute_finding_id,
    normalize_rfc3339_utc,
    validate_envelope,
)
from iac_scanner.models import FunctionRule, IaCModel, Resource, Rule
from iac_scanner.pack import (
    PackError,
    default_empty_pack_dir,
    load_rule_pack,
    validate_pack_source_arg,
)


def _sample_model() -> IaCModel:
    return IaCModel(
        resources=(
            Resource(
                provider="aws",
                resource_type="aws_s3_bucket",
                name="demo",
                address="aws_s3_bucket.demo",
                attributes={"bucket": "synthetic-demo"},
                file_path="main.tf",
                start_line=1,
                end_line=3,
            ),
        ),
        files_scanned=("main.tf",),
    )


def test_function_rule_satisfies_protocol() -> None:
    rule = FunctionRule(
        id="KIAC-AWS-001",
        provider="aws",
        resource_types=("aws_s3_bucket",),
        severity="high",
        version="1.0.0",
        evaluator=lambda _model: "pass",
    )
    assert isinstance(rule, Rule)


def test_evaluate_model_pass_unknown_fail() -> None:
    model = _sample_model()
    pass_rule = FunctionRule(
        id="KIAC-AWS-001",
        provider="aws",
        resource_types=("aws_s3_bucket",),
        severity="high",
        version="1.0.0",
        evaluator=lambda _m: "pass",
    )
    unknown_rule = FunctionRule(
        id="KIAC-AWS-002",
        provider="aws",
        resource_types=("aws_s3_bucket",),
        severity="medium",
        version="1.0.0",
        evaluator=lambda _m: "unknown",
        message="Attribute missing; provider default unknown",
    )
    fail_rule = FunctionRule(
        id="KIAC-AWS-003",
        provider="aws",
        resource_types=("aws_s3_bucket",),
        severity="critical",
        version="1.0.0",
        evaluator=lambda _m: "fail",
        message="Synthetic failure",
    )

    env_pass, rc_pass = evaluate_model(
        model, (pass_rule,), pack_name="test-pack", pack_version="1.2.3"
    )
    assert rc_pass == EXIT_CLEAN
    assert env_pass["findings"] == []
    assert env_pass["pack"] == {"name": "test-pack", "version": "1.2.3"}
    assert env_pass["ext_iac_pack_version"] == "1.2.3"
    assert validate_envelope(env_pass) == []

    env_unk, rc_unk = evaluate_model(
        model, (unknown_rule,), pack_name="test-pack", pack_version="1.2.3"
    )
    assert rc_unk == EXIT_CLEAN
    assert len(env_unk["findings"]) == 1
    assert env_unk["findings"][0]["confidence"] == "low"
    assert env_unk["findings"][0]["ext_iac_status"] == "unknown"
    assert env_unk["findings"][0]["ext_iac_pack_version"] == "1.2.3"
    assert validate_envelope(env_unk) == []

    env_fail, rc_fail = evaluate_model(
        model,
        (pass_rule, unknown_rule, fail_rule),
        pack_name="test-pack",
        pack_version="1.2.3",
    )
    assert rc_fail == EXIT_FINDINGS
    assert len(env_fail["findings"]) == 2
    assert validate_envelope(env_fail) == []


def test_finding_id_excludes_volatile_fields() -> None:
    loc = {"path": "main.tf", "start_line": 1, "end_line": 3}
    f1 = build_finding(
        rule_id="KIAC-AWS-001",
        rule_version="1.0.0",
        severity="high",
        status="fail",
        location=loc,
        pack_version="0.1.0",
        message="first message",
        confidence="high",
        ingested_at="1970-01-01T00:00:00Z",
    )
    f2 = build_finding(
        rule_id="KIAC-AWS-001",
        rule_version="1.0.0",
        severity="low",
        status="unknown",
        location=loc,
        pack_version="9.9.9",
        message="edited prose message",
        confidence="low",
        ingested_at="2026-12-28T12:34:56Z",
    )
    assert f1["finding_id"] == f2["finding_id"]
    assert f1["evidence_hash"] == f2["evidence_hash"]


def test_evidence_hash_prefers_snippet() -> None:
    loc = {"path": "main.tf", "start_line": 1}
    h_sig = compute_evidence_hash(snippet=None, rule_id="KIAC-AWS-001", location=loc)
    h_snip = compute_evidence_hash(
        snippet='bucket = "synthetic"', rule_id="KIAC-AWS-001", location=loc
    )
    assert h_sig != h_snip
    fid = compute_finding_id(
        scanner_name="koality-iac-scanner",
        rule_id="KIAC-AWS-001",
        rule_version="1.0.0",
        location=loc,
        evidence_hash=h_snip,
    )
    assert len(fid) == 64


def test_normalize_rfc3339_utc() -> None:
    assert normalize_rfc3339_utc("2026-12-28T07:00:00-05:00") == "2026-12-28T12:00:00Z"
    assert (
        normalize_rfc3339_utc("2026-12-28T12:00:00.500000z") == "2026-12-28T12:00:00.5Z"
    )
    with pytest.raises(ValueError):
        normalize_rfc3339_utc("2026-12-28T12:00:00")


def test_validate_envelope_rejects_invalid_extension_key() -> None:
    bad = {
        "engine": {"name": "koality-iac-scanner", "version": "0.1.0"},
        "envelope_version": "0",
        "ext-bad-key": True,
        "findings": [],
        "pack": {"name": "empty-pack", "version": "0.1.0"},
    }
    errors = validate_envelope(bad)
    assert errors


def test_load_default_empty_pack() -> None:
    pack = load_rule_pack(default_empty_pack_dir())
    assert pack.name == "empty-pack"
    assert pack.version == "0.1.0"
    assert pack.rules == ()
    assert len(pack.manifest_sha256) == 64


def test_tampered_pack_fails_checksum(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    (dst / "rules.json").write_text("[{}]\n", encoding="utf-8")
    with pytest.raises(PackError, match="SHA-256 mismatch"):
        load_rule_pack(dst)


def test_validate_envelope_rejects_end_line_before_start_line() -> None:
    bad_finding = build_finding(
        rule_id="KIAC-AWS-001",
        rule_version="1.0.0",
        severity="high",
        status="fail",
        location={"path": "main.tf", "start_line": 10, "end_line": 5},
        pack_version="0.1.0",
    )
    bad_env = {
        "engine": {"name": "koality-iac-scanner", "version": "0.1.0"},
        "envelope_version": "0",
        "findings": [bad_finding],
        "pack": {"name": "empty-pack", "version": "0.1.0"},
    }
    errors = validate_envelope(bad_env)
    assert any("end_line (5) must be >= start_line (10)" in e for e in errors)


def test_pack_requires_sha256sums(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    (dst / "SHA256SUMS").unlink()
    with pytest.raises(PackError, match="missing required SHA256SUMS"):
        load_rule_pack(dst)


def test_pack_rejects_empty_sha256sums(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    (dst / "SHA256SUMS").write_text("\n  \n", encoding="utf-8")
    with pytest.raises(PackError, match="SHA256SUMS is empty"):
        load_rule_pack(dst)


def test_pack_rejects_partial_sha256sums(tmp_path: Path) -> None:
    import hashlib

    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    manifest_sha = hashlib.sha256((dst / "manifest.json").read_bytes()).hexdigest()
    (dst / "SHA256SUMS").write_text(
        f"{manifest_sha}  manifest.json\n", encoding="utf-8"
    )
    with pytest.raises(PackError, match="missing required entries: rules.json"):
        load_rule_pack(dst)


def test_pack_rejects_duplicate_sha256sums_entry(tmp_path: Path) -> None:
    import hashlib

    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    manifest_sha = hashlib.sha256((dst / "manifest.json").read_bytes()).hexdigest()
    rules_sha = hashlib.sha256((dst / "rules.json").read_bytes()).hexdigest()
    (dst / "SHA256SUMS").write_text(
        f"{manifest_sha}  manifest.json\n"
        f"{rules_sha}  rules.json\n"
        f"{rules_sha}  rules.json\n",
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="Duplicate checksum entry"):
        load_rule_pack(dst)


def test_pack_rejects_non_hex_checksum(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    manifest = json.loads((dst / "manifest.json").read_text(encoding="utf-8"))
    manifest["checksums"]["rules.json"] = "z" * 64
    (dst / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(PackError, match="Invalid SHA-256 hex digest"):
        load_rule_pack(dst)


def test_pack_rejects_non_hex_sha256sums_line(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    (dst / "SHA256SUMS").write_text(f"{'g' * 64}  manifest.json\n", encoding="utf-8")
    with pytest.raises(PackError, match="Invalid SHA-256 hex digest"):
        load_rule_pack(dst)


@pytest.mark.parametrize(
    "uri",
    [
        "https://example.com/pack.tar.gz",
        "http://example.com/pack",
        "file:///etc/passwd",
        "s3://bucket/pack",
        "git+https://example.com/repo.git",
        "ftp://example.com/pack",
    ],
)
def test_pack_rejects_remote_urls(uri: str) -> None:
    with pytest.raises(PackError, match="Remote rule packs are not supported"):
        validate_pack_source_arg(uri)


def test_pack_allows_windows_drive_path() -> None:
    assert validate_pack_source_arg(r"C:\packs\empty-pack") == Path(
        r"C:\packs\empty-pack"
    )


def test_pack_rejects_unverified_extra_file(tmp_path: Path) -> None:
    dst = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), dst)
    (dst / "unverified.txt").write_text("sneaky\n", encoding="utf-8")
    with pytest.raises(PackError, match="unverified files"):
        load_rule_pack(dst)


def test_pack_rejects_manifest_rules_mismatch(tmp_path: Path) -> None:
    import hashlib

    rules_file = tmp_path / "rules.json"
    rules_file.write_text("[]\n", encoding="utf-8")
    digest = hashlib.sha256(rules_file.read_bytes()).hexdigest()
    manifest = {
        "checksums": {"rules.json": digest},
        "name": "fake-pack",
        "rules": ["KIAC-AWS-001"],
        "schema_version": "0",
        "version": "0.1.0",
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    manifest_digest = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
    (tmp_path / "SHA256SUMS").write_text(
        f"{manifest_digest}  manifest.json\n{digest}  rules.json\n",
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="does not match rules.json IDs"):
        load_rule_pack(tmp_path)
