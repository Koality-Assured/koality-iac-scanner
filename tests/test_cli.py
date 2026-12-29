"""CLI, golden envelope, determinism, and exit-code table tests."""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from iac_scanner import cli
from iac_scanner.envelope import strict_json_loads, validate_envelope
from iac_scanner.models import FunctionRule
from iac_scanner.pack import RulePack, default_empty_pack_dir

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
GOLDEN_DIR = TESTS_DIR / "golden"
EMPTY_PACK = str(default_empty_pack_dir())


def test_cli_matches_golden_envelope(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        ["scan", str(FIXTURES_DIR / "tf_basic"), "--pack", EMPTY_PACK, "--offline"]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""

    golden = (GOLDEN_DIR / "empty_pack_envelope.json").read_text(encoding="utf-8")
    assert captured.out == golden
    assert validate_envelope(strict_json_loads(captured.out)) == []


def test_cli_byte_identical_repeated_runs(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a.json"
    out_b = tmp_path / "run_b.json"

    rc_a = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "tf_basic"),
            "--pack",
            EMPTY_PACK,
            "--offline",
            "--out",
            str(out_a),
        ]
    )
    rc_b = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "tf_basic"),
            "--pack",
            EMPTY_PACK,
            "--offline",
            "--out",
            str(out_b),
        ]
    )
    assert rc_a == 0
    assert rc_b == 0
    assert out_a.read_bytes() == out_b.read_bytes()
    assert b"\r\n" not in out_a.read_bytes()


def test_cli_exit_code_1_on_failing_rule(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    failing_rule = FunctionRule(
        id="KIAC-AWS-001",
        provider="aws",
        resource_types=("aws_s3_bucket",),
        severity="high",
        version="1.0.0",
        evaluator=lambda _m: "fail",
        message="Synthetic gate failure",
    )
    fake_pack = RulePack(
        name="synthetic-test-pack",
        version="0.2.0",
        rules=(failing_rule,),
        manifest_sha256="0" * 64,
        pack_dir=tmp_path,
    )
    monkeypatch.setattr("iac_scanner.engine.load_rule_pack", lambda _p: fake_pack)

    rc = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "tf_basic"),
            "--ingested-at",
            "2026-12-28T12:00:00Z",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    parsed = strict_json_loads(captured.out)
    assert validate_envelope(parsed) == []
    assert parsed["pack"] == {"name": "synthetic-test-pack", "version": "0.2.0"}
    assert parsed["ext_iac_pack_version"] == "0.2.0"
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["timestamps"]["ingested_at"] == "2026-12-28T12:00:00Z"


@pytest.mark.parametrize(
    "argv,expected_rc",
    [
        (["--help"], 0),
        (["--version"], 0),
        ([], 2),
        (["unknown-cmd"], 2),
        (["scan", str(FIXTURES_DIR / "malformed_hcl")], 2),
        (["scan", str(FIXTURES_DIR / "malformed_json")], 2),
        (["scan", str(FIXTURES_DIR / "does_not_exist")], 2),
        (
            [
                "scan",
                str(FIXTURES_DIR / "tf_basic"),
                "--ingested-at",
                "not-a-timestamp",
            ],
            2,
        ),
        (
            [
                "scan",
                str(FIXTURES_DIR / "tf_basic"),
                "--pack",
                "s3://bucket/pack",
            ],
            2,
        ),
        (
            [
                "scan",
                str(FIXTURES_DIR / "tf_basic"),
                "--pack",
                "https://example.com/pack",
            ],
            2,
        ),
        (
            [
                "scan",
                str(FIXTURES_DIR / "tf_basic"),
                "--pack",
                str(FIXTURES_DIR / "missing_pack"),
            ],
            2,
        ),
    ],
)
def test_cli_exit_code_table(argv: list[str], expected_rc: int) -> None:
    assert cli.main(argv) == expected_rc


def test_cli_subprocess_stdout_is_lf_and_matches_golden() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "iac_scanner.cli",
            "scan",
            str(FIXTURES_DIR / "tf_basic"),
            "--pack",
            EMPTY_PACK,
            "--offline",
        ],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == b""
    assert b"\r\n" not in proc.stdout
    golden_bytes = (GOLDEN_DIR / "empty_pack_envelope.json").read_bytes()
    assert proc.stdout == golden_bytes


def test_cli_default_pack_is_aws_terraform_v1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli.main(["scan", str(FIXTURES_DIR / "tf_basic"), "--offline"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    parsed = strict_json_loads(captured.out)
    assert validate_envelope(parsed) == []
    assert parsed["pack"] == {"name": "aws-terraform-v1", "version": "1.1.0"}
    assert parsed["ext_iac_pack_version"] == "1.1.0"


def test_cli_exit_code_2_on_missing_sha256sums(tmp_path: Path) -> None:
    from iac_scanner.pack import default_empty_pack_dir

    pack_copy = tmp_path / "empty-pack"
    shutil.copytree(default_empty_pack_dir(), pack_copy)
    (pack_copy / "SHA256SUMS").unlink()
    rc = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "tf_basic"),
            "--pack",
            str(pack_copy),
            "--offline",
        ]
    )
    assert rc == 2


def test_cli_performs_no_network_calls(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _deny_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Network access is forbidden during scan")

    monkeypatch.setattr(socket, "create_connection", _deny_network)
    rc = cli.main(["scan", str(FIXTURES_DIR / "tf_basic"), "--offline"])
    assert rc == 0
    assert capsys.readouterr().out
