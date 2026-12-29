"""Findings envelope v0 emission, deterministic hashing, and Draft 2020-12 validation.

Conforms to the frozen v0 schema vendored from
Koality-Assured/koality-findings-normalizer@fb3e585.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from iac_scanner import (
    DIALECT_VERSION,
    ENGINE_NAME,
    ENVELOPE_VERSION,
    EPOCH_SENTINEL,
    OUTPUT_DIALECT,
    __version__,
)

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate object keys in JSON (including Unicode-escaped collisions)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key not allowed: {key!r}")
        result[key] = value
    return result


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259, rejecting non-standard constants and duplicate keys."""
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def compute_evidence_hash(
    *,
    snippet: str | None = None,
    rule_id: str,
    location: dict[str, Any],
) -> str:
    """Compute SHA-256 hex hash of cited evidence snippet or deterministic signature."""
    if snippet is not None and snippet != "":
        return sha256_hex(snippet)

    signature_payload: dict[str, Any] = {
        "location": {
            key: location[key]
            for key in _LOCATION_HASH_FIELDS
            if key in location and location[key] is not None
        },
        "rule_id": rule_id,
    }
    return sha256_hex(canonical_json(signature_payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id over canonical tuple.

    Strictly excludes timestamps, ext_* fields, scanner.version, message, severity,
    confidence, and fingerprint.
    """
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_finding(
    *,
    rule_id: str,
    rule_version: str | None,
    severity: str,
    status: str,
    location: dict[str, Any],
    pack_version: str,
    message: str = "",
    snippet: str | None = None,
    confidence: str = "high",
    ingested_at: str = EPOCH_SENTINEL,
    resource_address: str | None = None,
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
) -> dict[str, Any]:
    """Build a schema-valid v0 finding with deterministic IDs and pack metadata."""
    normalized_ingested = normalize_rfc3339_utc(ingested_at)
    evidence_hash = compute_evidence_hash(
        snippet=snippet,
        rule_id=rule_id,
        location=location,
    )
    finding_id = compute_finding_id(
        scanner_name=engine_name,
        rule_id=rule_id,
        rule_version=rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )
    finding: dict[str, Any] = {
        "confidence": confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        "ext_iac_pack_version": pack_version,
        "ext_iac_status": status,
        "finding_id": finding_id,
        "location": dict(location),
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner": {
            "dialect_version": DIALECT_VERSION,
            "name": engine_name,
            "output_dialect": OUTPUT_DIALECT,
            "version": engine_version,
        },
        "severity": severity,
        "timestamps": {
            "ingested_at": normalized_ingested,
        },
    }
    if message:
        finding["message"] = message
    if resource_address:
        finding["ext_iac_resource_address"] = resource_address
    return finding


def build_envelope(
    *,
    pack_name: str,
    pack_version: str,
    findings: list[dict[str, Any]],
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
) -> dict[str, Any]:
    """Assemble a top-level v0 envelope with deterministic finding ordering and pack metadata."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("start_line") or 0,
            f["location"].get("start_column") or 0,
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            f["timestamps"].get("scan_time") or "",
            canonical_json(f),
        ),
    )
    return {
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "envelope_version": ENVELOPE_VERSION,
        "ext_iac_pack_version": pack_version,
        "findings": sorted_findings,
        "pack": {
            "name": pack_name,
            "version": pack_version,
        },
    }


def _schema_path() -> Path:
    """Locate the vendored findings-envelope-v0 JSON schema in wheel or source checkout."""
    try:
        pkg_schema = (
            importlib.resources.files("iac_scanner") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate canonical schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    """Build a FormatChecker that validates RFC 3339 date-time without optional extras."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against the vendored v0 schema and cross-field rules.

    Returns a sorted list of human-readable validation error strings (empty if valid).
    """
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
            loc = finding.get("location")
            if not isinstance(loc, dict):
                continue
            start_line = loc.get("start_line")
            end_line = loc.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                errors.append(
                    f"findings.{idx}.location: end_line ({end_line}) must be >= start_line ({start_line})"
                )

    return sorted(errors)
