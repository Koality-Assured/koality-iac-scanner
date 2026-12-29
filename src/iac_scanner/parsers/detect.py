"""Unified multi-dialect IaC directory parser (auto, terraform, cloudformation, kubernetes)."""

from __future__ import annotations

from pathlib import Path

from iac_scanner.io_safe import FileSafetyError, read_text_utf8_safe
from iac_scanner.models import IaCModel, Resource
from iac_scanner.parsers.cloudformation import (
    _compute_cfn_json_spans,
    _extract_cfn_resources,
    is_cfn_document,
    parse_cfn_directory,
    parse_cfn_text,
)
from iac_scanner.parsers.errors import ParseError
from iac_scanner.parsers.json_safe import parse_strict_json
from iac_scanner.parsers.kubernetes import (
    _extract_k8s_from_yaml_doc,
    is_k8s_document,
    parse_k8s_directory,
    parse_k8s_json_text,
)
from iac_scanner.parsers.terraform import (
    parse_terraform_directory,
    parse_terraform_file,
)
from iac_scanner.parsers.yaml_safe import (
    load_yaml_documents,
    mapping_entry_nodes,
    node_line_span,
)

VALID_DIALECTS: tuple[str, ...] = ("auto", "terraform", "cloudformation", "kubernetes")
_SKIP_DIRS = frozenset({".git", ".terraform"})


def _parse_auto_yaml(text: str, rel_path: str) -> list[Resource] | None:
    """Safely parse a YAML file as CFN or K8s; return None if valid non-IaC YAML."""
    if not text.strip():
        return []
    docs = load_yaml_documents(text, rel_path, allow_cfn_tags=True)
    if not docs:
        return []

    non_empty = [d for d in docs if d.data is not None]
    if not non_empty:
        return []

    # If a single-doc YAML matches CloudFormation, parse strictly as CFN.
    if len(non_empty) == 1 and (
        is_cfn_document(non_empty[0].data)
        or (isinstance(non_empty[0].data, dict) and "Resources" in non_empty[0].data)
    ):
        doc = non_empty[0]
        spans: dict[str, tuple[int, int]] = {}
        resources_pair = mapping_entry_nodes(doc.node).get("Resources")
        if resources_pair is not None:
            for logical_id, (key_node, val_node) in mapping_entry_nodes(
                resources_pair[1]
            ).items():
                s_line, _ = node_line_span(key_node)
                _, e_line = node_line_span(val_node)
                spans[logical_id] = (s_line, max(s_line, e_line))
        return _extract_cfn_resources(doc.data, rel_path, spans)

    # Reject CFN short-form tags appearing in non-CFN YAML documents.
    if any(d.saw_cfn_tag for d in non_empty):
        raise ParseError(
            f"{rel_path}: disallowed CloudFormation tag in non-CloudFormation YAML"
        )

    if any(is_k8s_document(d.data) for d in non_empty):
        resources: list[Resource] = []
        for doc in non_empty:
            resources.extend(
                _extract_k8s_from_yaml_doc(
                    doc.data, doc.node, (doc.start_line, doc.end_line), rel_path
                )
            )
        return resources

    return None


def _parse_auto_json(text: str, rel_path: str) -> list[Resource] | None:
    """Strictly parse a non-.tf.json file as CFN or K8s; return None if valid non-IaC JSON."""
    if not text.strip():
        return []
    parsed = parse_strict_json(text, rel_path)
    if not isinstance(parsed, dict):
        return None
    if is_cfn_document(parsed) or "Resources" in parsed:
        spans = _compute_cfn_json_spans(text)
        return _extract_cfn_resources(parsed, rel_path, spans)
    if is_k8s_document(parsed):
        return parse_k8s_json_text(text, rel_path)
    return None


def parse_directory(target_dir: Path, *, dialect: str = "auto") -> IaCModel:
    """Parse ``target_dir`` using the requested dialect mode into a normalized IaCModel."""
    if dialect not in VALID_DIALECTS:
        raise ValueError(
            f"Unsupported dialect {dialect!r}; expected one of {VALID_DIALECTS}"
        )
    if dialect == "terraform":
        return parse_terraform_directory(target_dir)
    if dialect == "cloudformation":
        return parse_cfn_directory(target_dir)
    if dialect == "kubernetes":
        return parse_k8s_directory(target_dir)

    # Auto-detect Terraform, CloudFormation, and Kubernetes deterministically.
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Scan directory not found: {target_dir}")

    entries: list[tuple[str, Path]] = []
    for entry in target_dir.rglob("*"):
        if any(part in _SKIP_DIRS for part in entry.relative_to(target_dir).parts):
            continue
        if not entry.is_file():
            continue
        rel_path = entry.relative_to(target_dir).as_posix()
        entries.append((rel_path, entry))
    entries.sort(key=lambda item: item[0])

    resources: list[Resource] = []
    files_scanned: list[str] = []
    seen_addresses: dict[str, str] = {}

    for _rel, file_path in entries:
        name = file_path.name
        parsed_resources: list[Resource] | None
        if name.endswith(".tf") or name.endswith(".tf.json"):
            parsed_resources = parse_terraform_file(file_path, target_dir)
            rel_path = file_path.relative_to(target_dir).as_posix()
        elif name.endswith((".yaml", ".yml")):
            try:
                rel_path, text = read_text_utf8_safe(file_path, target_dir)
            except FileSafetyError as exc:
                raise ParseError(str(exc)) from exc
            parsed_resources = _parse_auto_yaml(text, rel_path)
        elif name.endswith(".json"):
            try:
                rel_path, text = read_text_utf8_safe(file_path, target_dir)
            except FileSafetyError as exc:
                raise ParseError(str(exc)) from exc
            parsed_resources = _parse_auto_json(text, rel_path)
        elif name.endswith(".template"):
            try:
                rel_path, text = read_text_utf8_safe(file_path, target_dir)
            except FileSafetyError as exc:
                raise ParseError(str(exc)) from exc
            parsed_resources = parse_cfn_text(text, rel_path)
        else:
            continue

        if parsed_resources is None:
            continue

        files_scanned.append(rel_path)
        for res in parsed_resources:
            if res.address in seen_addresses:
                raise ParseError(
                    f"Duplicate resource address {res.address!r} defined in "
                    f"{seen_addresses[res.address]} and {res.file_path}"
                )
            seen_addresses[res.address] = res.file_path
            resources.append(res)

    return IaCModel(resources=tuple(resources), files_scanned=tuple(files_scanned))
