"""Versioned rule-pack loader with SHA-256 checksum verification."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
from dataclasses import dataclass
from pathlib import Path

from iac_scanner.envelope import strict_json_loads
from iac_scanner.models import Rule
from iac_scanner.paths import (
    normalize_relative_posix_path,
    validate_relative_posix_path,
)
from iac_scanner.rules import RuleSchemaError, compile_declarative_rules

MANIFEST_FILENAME = "manifest.json"
SHA256SUMS_FILENAME = "SHA256SUMS"
RULES_FILENAME = "rules.json"
DEFAULT_PACK_NAME = "aws-terraform-v1"
DEFAULT_CFN_PACK_NAME = "aws-cloudformation-v1"
DEFAULT_K8S_PACK_NAME = "kubernetes-v1"
EMPTY_PACK_NAME = "empty-pack"
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


class PackError(ValueError):
    """Raised when a rule pack is missing, malformed, remote, or fails checksum verification."""


@dataclass(frozen=True)
class RulePack:
    """Loaded, checksum-verified rule pack."""

    name: str
    version: str
    rules: tuple[Rule, ...]
    manifest_sha256: str
    pack_dir: Path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_sha256_hex(digest: object, label: str) -> str:
    """Validate that a checksum value is a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest):
        raise PackError(f"Invalid SHA-256 hex digest declared for {label}")
    return digest.lower()


def _verify_sha256sums_file(pack_dir: Path, required_files: set[str]) -> None:
    sums_path = pack_dir / SHA256SUMS_FILENAME
    if not sums_path.is_file():
        raise PackError(
            f"Rule pack missing required {SHA256SUMS_FILENAME}: {sums_path}"
        )
    try:
        lines = sums_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise PackError(f"Failed to read {SHA256SUMS_FILENAME}: {exc}") from exc

    covered: set[str] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise PackError(
                f"Malformed line {lineno} in {SHA256SUMS_FILENAME}: {raw_line!r}"
            )
        expected_hash = _validate_sha256_hex(
            parts[0], f"{SHA256SUMS_FILENAME}:{lineno}"
        )
        rel_path = validate_relative_posix_path(parts[1].lstrip("*"))
        if rel_path in covered:
            raise PackError(
                f"Duplicate checksum entry for {rel_path!r} in {SHA256SUMS_FILENAME}"
            )
        target = pack_dir / rel_path
        normalize_relative_posix_path(target, pack_dir)
        if not target.is_file():
            raise PackError(
                f"Checksum target listed in {SHA256SUMS_FILENAME} not found: {rel_path}"
            )
        actual_hash = _sha256_file(target)
        if actual_hash != expected_hash:
            raise PackError(
                f"SHA-256 mismatch for {rel_path}: expected {expected_hash}, got {actual_hash}"
            )
        covered.add(rel_path)

    if not covered:
        raise PackError(f"{SHA256SUMS_FILENAME} is empty: {sums_path}")

    missing = sorted(required_files - covered)
    if missing:
        raise PackError(
            f"{SHA256SUMS_FILENAME} is missing required entries: {', '.join(missing)}"
        )

    actual_files: set[str] = set()
    for entry in pack_dir.rglob("*"):
        if not entry.is_file():
            continue
        rel = normalize_relative_posix_path(entry, pack_dir)
        if rel == SHA256SUMS_FILENAME:
            continue
        actual_files.add(rel)

    unverified = sorted(actual_files - covered)
    if unverified:
        raise PackError(
            f"Rule pack contains unverified files not listed in {SHA256SUMS_FILENAME}: "
            f"{', '.join(unverified)}"
        )


def _bundled_pack_dir(pack_name: str) -> Path:
    """Locate a bundled rule pack in a wheel installation or source checkout."""
    try:
        pkg_pack = importlib.resources.files("iac_scanner") / "packs" / pack_name
        if pkg_pack.is_dir():
            return Path(str(pkg_pack))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_pack = Path(__file__).resolve().parents[2] / "packs" / pack_name
    if repo_pack.is_dir():
        return repo_pack

    raise PackError(f"Could not locate bundled rule pack '{pack_name}'")


def default_pack_dir() -> Path:
    """Locate the default bundled rule pack (``aws-terraform-v1``)."""
    return _bundled_pack_dir(DEFAULT_PACK_NAME)


def default_empty_pack_dir() -> Path:
    """Locate the bundled empty rule pack (``empty-pack``)."""
    return _bundled_pack_dir(EMPTY_PACK_NAME)


def default_pack_dir_for_dialect(dialect: str) -> Path:
    """Locate the default bundled rule pack for the requested IaC dialect."""
    if dialect == "cloudformation":
        return _bundled_pack_dir(DEFAULT_CFN_PACK_NAME)
    if dialect == "kubernetes":
        return _bundled_pack_dir(DEFAULT_K8S_PACK_NAME)
    return _bundled_pack_dir(DEFAULT_PACK_NAME)


def validate_pack_source_arg(pack_arg: str) -> Path:
    """Reject URI-scheme pack sources and return a local filesystem Path."""
    stripped = pack_arg.strip()
    if _URI_SCHEME_RE.match(stripped):
        raise PackError(f"Remote rule packs are not supported: {pack_arg!r}")
    return Path(pack_arg)


def load_rule_pack(pack_dir: Path) -> RulePack:
    """Load and verify a local versioned rule pack directory."""
    if not pack_dir.exists() or not pack_dir.is_dir():
        raise PackError(f"Rule pack directory not found: {pack_dir}")

    manifest_path = pack_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise PackError(f"Rule pack manifest not found: {manifest_path}")

    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        manifest = strict_json_loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise PackError(f"Invalid rule pack manifest {manifest_path}: {exc}") from exc

    if not isinstance(manifest, dict):
        raise PackError(f"Rule pack manifest must be a JSON object: {manifest_path}")

    name = manifest.get("name")
    version = manifest.get("version")
    rules_raw = manifest.get("rules")
    checksums = manifest.get("checksums")

    if not isinstance(name, str) or not name.strip():
        raise PackError("Rule pack manifest missing non-empty string 'name'")
    if not isinstance(version, str) or not version.strip():
        raise PackError("Rule pack manifest missing non-empty string 'version'")
    if not isinstance(rules_raw, list):
        raise PackError("Rule pack manifest missing 'rules' array")
    if not isinstance(checksums, dict):
        raise PackError("Rule pack manifest missing 'checksums' object")

    required_sums: set[str] = {MANIFEST_FILENAME}
    if (pack_dir / RULES_FILENAME).is_file():
        required_sums.add(RULES_FILENAME)

    for raw_rel, raw_expected in checksums.items():
        rel_path = validate_relative_posix_path(raw_rel)
        expected_hash = _validate_sha256_hex(raw_expected, rel_path)
        target = pack_dir / rel_path
        normalize_relative_posix_path(target, pack_dir)
        if not target.is_file():
            raise PackError(f"Rule pack file listed in checksums not found: {rel_path}")
        actual_hash = _sha256_file(target)
        if actual_hash != expected_hash:
            raise PackError(
                f"SHA-256 mismatch for {rel_path}: expected {expected_hash}, got {actual_hash}"
            )
        required_sums.add(rel_path)

    _verify_sha256sums_file(pack_dir, required_sums)

    rules_path = pack_dir / RULES_FILENAME
    compiled_rules: tuple[Rule, ...] = ()
    if rules_path.is_file():
        try:
            raw_rules = strict_json_loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise PackError(f"Invalid {RULES_FILENAME} in {pack_dir}: {exc}") from exc
        try:
            compiled_rules = compile_declarative_rules(raw_rules)
        except RuleSchemaError as exc:
            raise PackError(
                f"Invalid rule definition in {RULES_FILENAME}: {exc}"
            ) from exc

    if not all(isinstance(item, str) and item.strip() for item in rules_raw):
        raise PackError(
            "Rule pack manifest 'rules' array must contain non-empty string rule IDs"
        )
    if len(set(rules_raw)) != len(rules_raw):
        raise PackError("Rule pack manifest 'rules' array contains duplicate rule IDs")
    manifest_rule_ids = sorted(rules_raw)
    compiled_rule_ids = sorted(rule.id for rule in compiled_rules)
    if manifest_rule_ids != compiled_rule_ids:
        raise PackError(
            f"Rule pack manifest 'rules' {manifest_rule_ids!r} does not match "
            f"{RULES_FILENAME} IDs {compiled_rule_ids!r}"
        )

    return RulePack(
        name=name,
        version=version,
        rules=compiled_rules,
        manifest_sha256=_sha256_file(manifest_path),
        pack_dir=pack_dir,
    )
