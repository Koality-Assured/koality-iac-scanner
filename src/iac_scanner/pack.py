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

MANIFEST_FILENAME = "manifest.json"
SHA256SUMS_FILENAME = "SHA256SUMS"
RULES_FILENAME = "rules.json"
DEFAULT_PACK_NAME = "empty-pack"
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


def default_empty_pack_dir() -> Path:
    """Locate the bundled empty rule pack in a wheel installation or source checkout."""
    try:
        pkg_pack = (
            importlib.resources.files("iac_scanner") / "packs" / DEFAULT_PACK_NAME
        )
        if pkg_pack.is_dir():
            return Path(str(pkg_pack))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_pack = Path(__file__).resolve().parents[2] / "packs" / DEFAULT_PACK_NAME
    if repo_pack.is_dir():
        return repo_pack

    raise PackError(f"Could not locate bundled rule pack '{DEFAULT_PACK_NAME}'")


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

    if rules_raw:
        raise PackError(
            f"Rule pack '{name}@{version}' declares {len(rules_raw)} rule(s), "
            "but Slice 0 supports empty rule packs only (Slice 1 adds rule loaders)."
        )

    return RulePack(
        name=name,
        version=version,
        rules=(),
        manifest_sha256=_sha256_file(manifest_path),
        pack_dir=pack_dir,
    )
