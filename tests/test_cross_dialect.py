"""Cross-dialect Envelope v0 conformance, determinism, and CLI tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from iac_scanner import cli
from iac_scanner.envelope import strict_json_loads, validate_envelope
from iac_scanner.pack import default_pack_dir_for_dialect

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / "fixtures"
GOLDEN_DIR = TESTS_DIR / "golden"


def _scan_subprocess(target: Path, dialect: str) -> tuple[int, bytes, bytes]:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "iac_scanner.cli",
            "scan",
            str(target),
            "--dialect",
            dialect,
            "--offline",
        ],
        capture_output=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_cross_dialect_identical_envelope_v0_shape() -> None:
    tf_rc, tf_out, tf_err = _scan_subprocess(
        FIXTURES_DIR / "tf_misconfigured_demo", "terraform"
    )
    cfn_rc, cfn_out, cfn_err = _scan_subprocess(
        FIXTURES_DIR / "cfn_misconfigured_demo", "cloudformation"
    )
    k8s_rc, k8s_out, k8s_err = _scan_subprocess(
        FIXTURES_DIR / "k8s_misconfigured_demo", "kubernetes"
    )

    assert (tf_rc, cfn_rc, k8s_rc) == (1, 1, 1)
    assert tf_err == cfn_err == k8s_err == b""

    for raw in (tf_out, cfn_out, k8s_out):
        assert b"\r\n" not in raw

    tf_env = strict_json_loads(tf_out.decode("utf-8"))
    cfn_env = strict_json_loads(cfn_out.decode("utf-8"))
    k8s_env = strict_json_loads(k8s_out.decode("utf-8"))

    for env in (tf_env, cfn_env, k8s_env):
        assert validate_envelope(env) == []
        assert env["findings"], "Expected demo fixture to emit findings"

    # Identical top-level Envelope v0 key set across all three dialects.
    assert set(tf_env.keys()) == set(cfn_env.keys()) == set(k8s_env.keys())

    # Identical finding object key set across all three dialects.
    tf_keys = set(tf_env["findings"][0].keys())
    for env in (cfn_env, k8s_env):
        for finding in env["findings"]:
            assert set(finding.keys()) == tf_keys
            assert set(finding["scanner"].keys()) == set(
                tf_env["findings"][0]["scanner"].keys()
            )
            assert set(finding["timestamps"].keys()) == {"ingested_at"}
            assert finding["ext_iac_pack_version"] == env["pack"]["version"]

    # Check CFN emitted both high-confidence failures and low-confidence intrinsic unknowns.
    cfn_statuses = {f["ext_iac_status"] for f in cfn_env["findings"]}
    assert {"fail", "unknown"}.issubset(cfn_statuses)
    assert cfn_out == (GOLDEN_DIR / "cfn_demo_envelope.json").read_bytes()

    # Check K8s emitted both failures and unknowns (omitted attrs).
    k8s_statuses = {f["ext_iac_status"] for f in k8s_env["findings"]}
    assert {"fail", "unknown"}.issubset(k8s_statuses)
    assert k8s_out == (GOLDEN_DIR / "k8s_demo_envelope.json").read_bytes()


@pytest.mark.parametrize(
    "fixture_name,dialect,expected_pack,expect_empty",
    [
        ("tf_basic", "terraform", "aws-terraform-v1", False),
        ("cfn_basic", "cloudformation", "aws-cloudformation-v1", True),
        ("k8s_basic", "kubernetes", "kubernetes-v1", True),
    ],
)
def test_cross_dialect_clean_fixtures_exit_0_and_deterministic(
    fixture_name: str, dialect: str, expected_pack: str, expect_empty: bool
) -> None:
    rc_a, out_a, err_a = _scan_subprocess(FIXTURES_DIR / fixture_name, dialect)
    rc_b, out_b, err_b = _scan_subprocess(FIXTURES_DIR / fixture_name, dialect)
    assert rc_a == 0 and rc_b == 0
    assert err_a == b"" and err_b == b""
    assert out_a == out_b
    assert b"\r\n" not in out_a

    env = strict_json_loads(out_a.decode("utf-8"))
    assert validate_envelope(env) == []
    assert env["pack"]["name"] == expected_pack
    if expect_empty:
        assert env["findings"] == []
    else:
        assert all(f["ext_iac_status"] == "unknown" for f in env["findings"])


def test_cross_dialect_auto_mode_with_explicit_pack(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfn_pack = str(default_pack_dir_for_dialect("cloudformation"))
    rc = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "cfn_misconfigured_demo"),
            "--pack",
            cfn_pack,
            "--offline",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    env = strict_json_loads(captured.out)
    assert validate_envelope(env) == []
    assert env["pack"]["name"] == "aws-cloudformation-v1"

    k8s_pack = str(default_pack_dir_for_dialect("kubernetes"))
    rc2 = cli.main(
        [
            "scan",
            str(FIXTURES_DIR / "k8s_misconfigured_demo"),
            "--pack",
            k8s_pack,
            "--offline",
        ]
    )
    captured2 = capsys.readouterr()
    assert rc2 == 1
    env2 = strict_json_loads(captured2.out)
    assert validate_envelope(env2) == []
    assert env2["pack"]["name"] == "kubernetes-v1"


def test_cross_dialect_cli_rejects_bad_dialect() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", str(FIXTURES_DIR / "tf_basic"), "--dialect", "pulumi"])
    assert exc.value.code == 2


def test_default_cli_auto_selects_cfn_and_k8s_packs_and_rejects_mixed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_cfn = cli.main(
        ["scan", str(FIXTURES_DIR / "cfn_misconfigured_demo"), "--offline"]
    )
    out_cfn = capsys.readouterr().out
    assert rc_cfn == 1
    env_cfn = strict_json_loads(out_cfn)
    assert env_cfn["pack"]["name"] == "aws-cloudformation-v1"
    assert any(f["ext_iac_status"] == "fail" for f in env_cfn["findings"])

    rc_k8s = cli.main(
        ["scan", str(FIXTURES_DIR / "k8s_misconfigured_demo"), "--offline"]
    )
    out_k8s = capsys.readouterr().out
    assert rc_k8s == 1
    env_k8s = strict_json_loads(out_k8s)
    assert env_k8s["pack"]["name"] == "kubernetes-v1"
    assert any(f["ext_iac_status"] == "fail" for f in env_k8s["findings"])

    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "main.tf").write_text(
        'resource "aws_ebs_volume" "v" { encrypted = false }\n', encoding="utf-8"
    )
    (mixed / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n", encoding="utf-8"
    )
    rc_mixed = cli.main(["scan", str(mixed), "--offline"])
    err_mixed = capsys.readouterr().err
    assert rc_mixed == 2
    assert "Mixed IaC dialects" in err_mixed
