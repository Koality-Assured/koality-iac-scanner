"""Deterministic scan execution engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iac_scanner import EPOCH_SENTINEL
from iac_scanner.envelope import (
    build_envelope,
    build_finding,
    normalize_rfc3339_utc,
    validate_envelope,
)
from iac_scanner.models import IaCModel, Rule
from iac_scanner.pack import (
    RulePack,
    default_empty_pack_dir,
    load_rule_pack,
)
from iac_scanner.parsers.terraform import parse_terraform_directory

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def evaluate_model(
    model: IaCModel,
    rules: tuple[Rule, ...],
    *,
    pack_name: str,
    pack_version: str,
    ingested_at: str = EPOCH_SENTINEL,
) -> tuple[dict[str, Any], int]:
    """Evaluate ``rules`` deterministically against ``model`` and emit a validated envelope.

    ``fail`` outcomes emit findings and trigger exit code 1.
    ``unknown`` outcomes emit non-failing findings (confidence ``low``) and keep exit code 0.
    ``pass`` outcomes emit no failure finding.
    """
    normalized_ingested = normalize_rfc3339_utc(ingested_at)
    findings: list[dict[str, Any]] = []
    has_failure = False

    ordered_rules = sorted(rules, key=lambda r: (r.id, r.version))
    for rule in ordered_rules:
        status = rule.evaluate(model)
        if status == "pass":
            continue
        if status not in ("fail", "unknown"):
            raise ValueError(f"Rule {rule.id!r} returned invalid status {status!r}")

        matching = model.resources_of_types(rule.resource_types)
        if matching:
            target_res = matching[0]
            location: dict[str, Any] = {
                "end_line": target_res.end_line,
                "path": target_res.file_path,
                "start_line": target_res.start_line,
            }
            address: str | None = target_res.address
        elif model.files_scanned:
            location = {"path": model.files_scanned[0]}
            address = None
        else:
            location = {"path": "."}
            address = None

        if status == "fail":
            has_failure = True
            confidence = "high"
        else:
            confidence = "low"

        findings.append(
            build_finding(
                rule_id=rule.id,
                rule_version=rule.version,
                severity=rule.severity,
                status=status,
                location=location,
                pack_version=pack_version,
                message=getattr(rule, "message", "") or f"{rule.id}: {status}",
                confidence=confidence,
                ingested_at=normalized_ingested,
                resource_address=address,
            )
        )

    envelope = build_envelope(
        pack_name=pack_name,
        pack_version=pack_version,
        findings=findings,
    )
    errors = validate_envelope(envelope)
    if errors:
        raise ValueError(
            "Generated envelope failed schema validation: " + "; ".join(errors)
        )

    return envelope, EXIT_FINDINGS if has_failure else EXIT_CLEAN


def scan_directory(
    target_dir: Path,
    *,
    pack: RulePack | None = None,
    pack_path: Path | None = None,
    ingested_at: str = EPOCH_SENTINEL,
    offline: bool = False,
) -> tuple[dict[str, Any], int]:
    """Parse ``target_dir``, evaluate loaded rule pack, and return ``(envelope, exit_code)``."""
    _ = offline  # Engine performs zero network calls unconditionally.
    resolved_pack = (
        pack
        if pack is not None
        else load_rule_pack(
            pack_path if pack_path is not None else default_empty_pack_dir()
        )
    )
    model = parse_terraform_directory(target_dir)
    return evaluate_model(
        model,
        resolved_pack.rules,
        pack_name=resolved_pack.name,
        pack_version=resolved_pack.version,
        ingested_at=ingested_at,
    )
