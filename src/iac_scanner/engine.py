"""Deterministic scan execution engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iac_scanner import EPOCH_SENTINEL
from iac_scanner.envelope import (
    build_envelope,
    build_finding,
    canonical_json,
    normalize_rfc3339_utc,
    validate_envelope,
)
from iac_scanner.models import IaCModel, Resource, ResourceRule, Rule, RuleStatus
from iac_scanner.pack import (
    RulePack,
    default_pack_dir_for_dialect,
    load_rule_pack,
)
from iac_scanner.parsers.detect import parse_directory

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def evaluate_resource(
    resource: Resource,
    rules: tuple[ResourceRule, ...],
) -> tuple[tuple[ResourceRule, RuleStatus], ...]:
    """Evaluate applicable per-resource rules against a single ``resource``."""
    results: list[tuple[ResourceRule, RuleStatus]] = []
    for rule in sorted(rules, key=lambda r: (r.id, r.version)):
        if resource.resource_type not in rule.resource_types:
            continue
        results.append((rule, rule.evaluate_resource(resource)))
    return tuple(results)


def evaluate_model(
    model: IaCModel,
    rules: tuple[Rule, ...],
    *,
    pack_name: str,
    pack_version: str,
    ingested_at: str = EPOCH_SENTINEL,
) -> tuple[dict[str, Any], int]:
    """Evaluate ``rules`` deterministically against ``model`` and emit a validated envelope.

    ``ResourceRule`` instances are evaluated once per matching resource so multiple
    resources of the same type each produce their own finding. Legacy model-level
    ``Rule`` instances continue to evaluate once per model.

    ``fail`` outcomes emit findings and trigger exit code 1.
    ``unknown`` outcomes emit non-failing findings (confidence ``low``) and keep exit code 0.
    ``pass`` outcomes emit no failure finding.
    """
    normalized_ingested = normalize_rfc3339_utc(ingested_at)
    findings: list[dict[str, Any]] = []
    has_failure = False

    ordered_rules = sorted(rules, key=lambda r: (r.id, r.version))
    for rule in ordered_rules:
        if isinstance(rule, ResourceRule):
            for target_res, status in rule.evaluate_resources(model):
                if status == "pass":
                    continue
                if status not in ("fail", "unknown"):
                    raise ValueError(
                        f"Rule {rule.id!r} returned invalid status {status!r}"
                    )
                if status == "fail":
                    has_failure = True
                    confidence = "high"
                else:
                    confidence = "low"
                location: dict[str, Any] = {
                    "end_line": target_res.end_line,
                    "path": target_res.file_path,
                    "start_line": target_res.start_line,
                }
                snippet = canonical_json(
                    {
                        "address": target_res.address,
                        "attributes": target_res.attributes,
                    }
                )
                findings.append(
                    build_finding(
                        rule_id=rule.id,
                        rule_version=rule.version,
                        severity=rule.severity,
                        status=status,
                        location=location,
                        pack_version=pack_version,
                        message=getattr(rule, "message", "") or f"{rule.id}: {status}",
                        snippet=snippet,
                        confidence=confidence,
                        ingested_at=normalized_ingested,
                        resource_address=target_res.address,
                    )
                )
            continue

        status = rule.evaluate(model)
        if status == "pass":
            continue
        if status not in ("fail", "unknown"):
            raise ValueError(f"Rule {rule.id!r} returned invalid status {status!r}")

        matching = model.resources_of_types(rule.resource_types)
        if matching:
            target_res = matching[0]
            location = {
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


def _detect_model_dialects(model: IaCModel) -> set[str]:
    """Identify which IaC dialects are represented in ``model.resources``."""
    dialects: set[str] = set()
    for res in model.resources:
        if res.provider == "kubernetes":
            dialects.add("kubernetes")
        elif "::" in res.resource_type:
            dialects.add("cloudformation")
        else:
            dialects.add("terraform")
    return dialects


def scan_directory(
    target_dir: Path,
    *,
    pack: RulePack | None = None,
    pack_path: Path | None = None,
    ingested_at: str = EPOCH_SENTINEL,
    offline: bool = False,
    dialect: str = "auto",
) -> tuple[dict[str, Any], int]:
    """Parse ``target_dir``, evaluate loaded rule pack, and return ``(envelope, exit_code)``."""
    _ = offline  # Engine performs zero network calls unconditionally.
    model = parse_directory(target_dir, dialect=dialect)

    if pack is not None:
        resolved_pack = pack
    elif pack_path is not None:
        resolved_pack = load_rule_pack(pack_path)
    elif dialect != "auto":
        resolved_pack = load_rule_pack(default_pack_dir_for_dialect(dialect))
    else:
        detected = _detect_model_dialects(model)
        if len(detected) > 1:
            names = ", ".join(sorted(detected))
            raise ValueError(
                f"Mixed IaC dialects detected ({names}) without explicit --dialect or --pack; "
                "specify --dialect terraform|cloudformation|kubernetes or --pack <path>."
            )
        selected_dialect = next(iter(detected), "terraform")
        resolved_pack = load_rule_pack(default_pack_dir_for_dialect(selected_dialect))

    return evaluate_model(
        model,
        resolved_pack.rules,
        pack_name=resolved_pack.name,
        pack_version=resolved_pack.version,
        ingested_at=ingested_at,
    )
