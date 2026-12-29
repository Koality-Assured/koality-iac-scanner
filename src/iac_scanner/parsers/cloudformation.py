"""CloudFormation YAML/JSON template parser into normalized Resource models."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from iac_scanner.io_safe import FileSafetyError, has_control_chars, read_text_utf8_safe
from iac_scanner.models import IaCModel, Resource
from iac_scanner.parsers.errors import ParseError
from iac_scanner.parsers.json_safe import JsonSpanScanner, parse_strict_json
from iac_scanner.parsers.yaml_safe import (
    load_yaml_documents,
    mapping_entry_nodes,
    node_line_span,
)
from iac_scanner.paths import validate_relative_posix_path

_CFN_TYPE_RE = re.compile(r"\A[A-Za-z0-9]+::[A-Za-z0-9]+::[A-Za-z0-9]+\Z")
_CFN_CUSTOM_TYPE_RE = re.compile(r"\ACustom::[A-Za-z0-9_-]+\Z")
_CFN_LOGICAL_ID_RE = re.compile(r"\A[A-Za-z0-9]+\Z")
_SKIP_DIRS = frozenset({".git", ".terraform"})
CFN_EXTENSIONS = (".yaml", ".yml", ".json", ".template")


def _is_cfn_type(value: Any) -> bool:
    if not isinstance(value, str) or has_control_chars(value):
        return False
    return bool(_CFN_TYPE_RE.fullmatch(value) or _CFN_CUSTOM_TYPE_RE.fullmatch(value))


def is_cfn_document(data: Any) -> bool:
    """Return True if a parsed YAML/JSON root object looks like a CloudFormation template."""
    if not isinstance(data, dict):
        return False
    if "AWSTemplateFormatVersion" in data:
        return True
    transform = data.get("Transform")
    if isinstance(transform, str) and transform.startswith("AWS::"):
        return True
    if isinstance(transform, list) and any(
        isinstance(item, str) and item.startswith("AWS::") for item in transform
    ):
        return True
    resources = data.get("Resources")
    if isinstance(resources, dict):
        if not resources:
            return False
        return any(
            isinstance(body, dict) and _is_cfn_type(body.get("Type"))
            for body in resources.values()
        )
    return False


def _derive_cfn_provider(resource_type: str) -> str:
    prefix = resource_type.split("::", 1)[0].strip().lower()
    return prefix or "unknown"


def _compute_cfn_json_spans(text: str) -> dict[str, tuple[int, int]]:
    """Compute 1-indexed ``(start_line, end_line)`` spans for ``Resources.<LogicalId>``."""
    spans: dict[str, tuple[int, int]] = {}
    scanner = JsonSpanScanner(text)

    def handle_logical(logical_id: str, key_line: int) -> None:
        _, end_line = scanner.skip_value()
        spans[logical_id] = (key_line, max(key_line, end_line))

    def handle_top_level(key: str, _key_line: int) -> None:
        if key == "Resources":
            scanner.skip_ws()
            if scanner.pos < scanner.length and scanner.text[scanner.pos] == "{":
                scanner.read_object_entries(handle_logical)
            else:
                scanner.skip_value()
        else:
            scanner.skip_value()

    scanner.skip_ws()
    if scanner.pos < scanner.length and scanner.text[scanner.pos] == "{":
        scanner.read_object_entries(handle_top_level)
    return spans


def _extract_cfn_resources(
    data: Any,
    rel_path: str,
    spans: dict[str, tuple[int, int]],
) -> list[Resource]:
    if not isinstance(data, dict):
        raise ParseError(f"{rel_path}: expected top-level CloudFormation mapping")

    raw_resources = data.get("Resources")
    if raw_resources is None:
        return []
    if not isinstance(raw_resources, dict):
        raise ParseError(f"{rel_path}: CloudFormation 'Resources' must be a mapping")

    resources: list[Resource] = []
    for logical_id, body in raw_resources.items():
        if not isinstance(logical_id, str) or has_control_chars(logical_id):
            raise ParseError(
                f"{rel_path}: invalid CloudFormation logical ID {logical_id!r}"
            )
        if not logical_id or not _CFN_LOGICAL_ID_RE.fullmatch(logical_id):
            raise ParseError(
                f"{rel_path}: CloudFormation logical ID must be alphanumeric, got {logical_id!r}"
            )
        if not isinstance(body, dict):
            raise ParseError(
                f"{rel_path}: CloudFormation resource {logical_id!r} must be a mapping"
            )
        res_type = body.get("Type")
        if not _is_cfn_type(res_type):
            raise ParseError(
                f"{rel_path}: CloudFormation resource {logical_id!r} has missing or invalid Type {res_type!r}"
            )
        props = body.get("Properties")
        if props is not None and not isinstance(props, dict):
            raise ParseError(
                f"{rel_path}: CloudFormation resource {logical_id!r} 'Properties' must be a mapping"
            )

        start_line, end_line = spans.get(logical_id, (1, 1))
        resources.append(
            Resource(
                provider=_derive_cfn_provider(res_type),
                resource_type=res_type,
                name=logical_id,
                address=f"{res_type}.{logical_id}",
                attributes=body,
                file_path=rel_path,
                start_line=start_line,
                end_line=end_line,
            )
        )
    return resources


def parse_cfn_json_text(text: str, rel_path: str) -> list[Resource]:
    """Parse a CloudFormation JSON template strictly per RFC 8259."""
    validated_path = validate_relative_posix_path(rel_path)
    if not text.strip():
        return []
    parsed = parse_strict_json(text, validated_path)
    spans = _compute_cfn_json_spans(text)
    return _extract_cfn_resources(parsed, validated_path, spans)


def parse_cfn_yaml_text(text: str, rel_path: str) -> list[Resource]:
    """Parse a CloudFormation YAML template using the hardened CFN SafeLoader."""
    validated_path = validate_relative_posix_path(rel_path)
    if not text.strip():
        return []
    docs = load_yaml_documents(text, validated_path, allow_cfn_tags=True, max_docs=1)
    if not docs:
        return []
    doc = docs[0]
    if doc.data is None:
        return []
    if not isinstance(doc.data, dict):
        raise ParseError(
            f"{validated_path}: expected top-level CloudFormation mapping in YAML"
        )

    spans: dict[str, tuple[int, int]] = {}
    top_entries = mapping_entry_nodes(doc.node)
    resources_pair = top_entries.get("Resources")
    if resources_pair is not None:
        for logical_id, (key_node, val_node) in mapping_entry_nodes(
            resources_pair[1]
        ).items():
            s_line, _ = node_line_span(key_node)
            _, e_line = node_line_span(val_node)
            spans[logical_id] = (s_line, max(s_line, e_line))

    return _extract_cfn_resources(doc.data, validated_path, spans)


def parse_cfn_text(text: str, rel_path: str) -> list[Resource]:
    """Parse a CloudFormation template in JSON or YAML format."""
    validated_path = validate_relative_posix_path(rel_path)
    if validated_path.endswith(".json"):
        return parse_cfn_json_text(text, validated_path)
    if validated_path.endswith((".yaml", ".yml")):
        return parse_cfn_yaml_text(text, validated_path)
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return parse_cfn_json_text(text, validated_path)
    return parse_cfn_yaml_text(text, validated_path)


def parse_cfn_file(path: Path, root: Path) -> list[Resource]:
    """Safely read and parse a single CloudFormation file contained within ``root``."""
    try:
        rel_path, text = read_text_utf8_safe(path, root)
    except FileSafetyError as exc:
        raise ParseError(str(exc)) from exc
    return parse_cfn_text(text, rel_path)


def _is_cfn_candidate_name(name: str) -> bool:
    if name.endswith(".tf.json"):
        return False
    return name.endswith(CFN_EXTENSIONS)


def parse_cfn_directory(target_dir: Path) -> IaCModel:
    """Parse all CloudFormation templates in ``target_dir`` into an IaCModel."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Scan directory not found: {target_dir}")

    files: list[tuple[str, Path]] = []
    for entry in target_dir.rglob("*"):
        if any(part in _SKIP_DIRS for part in entry.relative_to(target_dir).parts):
            continue
        if not entry.is_file() or not _is_cfn_candidate_name(entry.name):
            continue
        rel_path = entry.relative_to(target_dir).as_posix()
        files.append((rel_path, entry))
    files.sort(key=lambda item: item[0])

    resources: list[Resource] = []
    files_scanned: list[str] = []
    seen_addresses: dict[str, str] = {}

    for _rel, file_path in files:
        try:
            rel_path, text = read_text_utf8_safe(file_path, target_dir)
        except FileSafetyError as exc:
            raise ParseError(str(exc)) from exc
        files_scanned.append(rel_path)
        for res in parse_cfn_text(text, rel_path):
            if res.address in seen_addresses:
                raise ParseError(
                    f"Duplicate resource address {res.address!r} defined in "
                    f"{seen_addresses[res.address]} and {res.file_path}"
                )
            seen_addresses[res.address] = res.file_path
            resources.append(res)

    return IaCModel(resources=tuple(resources), files_scanned=tuple(files_scanned))
