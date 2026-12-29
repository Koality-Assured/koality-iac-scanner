"""Kubernetes manifest parser (single/multi-doc YAML, JSON, List expansion)."""

from __future__ import annotations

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
    sequence_item_nodes,
)
from iac_scanner.paths import validate_relative_posix_path

_SKIP_DIRS = frozenset({".git", ".terraform"})
K8S_EXTENSIONS = (".yaml", ".yml", ".json")

SUPPORTED_K8S_KINDS: frozenset[str] = frozenset(
    {
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "CronJob",
        "Pod",
        "Service",
        "Ingress",
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding",
        "NetworkPolicy",
        "ConfigMap",
        "Secret",
    }
)


def is_k8s_document(data: Any) -> bool:
    """Return True if a parsed YAML/JSON doc contains both Kubernetes ``apiVersion`` and ``kind``."""
    if not isinstance(data, dict):
        return False
    return "apiVersion" in data and "kind" in data


def _validate_k8s_identifier(value: Any, field: str, rel_path: str) -> str:
    if not isinstance(value, str):
        raise ParseError(
            f"{rel_path}: Kubernetes {field} must be a non-empty string, got {value!r}"
        )
    if has_control_chars(value):
        raise ParseError(
            f"{rel_path}: Kubernetes {field} contains disallowed control character: {value!r}"
        )
    stripped = value.strip()
    if not stripped:
        raise ParseError(f"{rel_path}: Kubernetes {field} must be non-empty")
    return stripped


def _extract_k8s_resource(
    doc: Any,
    rel_path: str,
    span: tuple[int, int],
) -> list[Resource]:
    """Extract one or more normalized Resource objects from a single K8s manifest dict."""
    if doc is None:
        return []
    if not isinstance(doc, dict):
        raise ParseError(f"{rel_path}: Kubernetes manifest document must be a mapping")

    if "apiVersion" not in doc:
        raise ParseError(f"{rel_path}: Kubernetes manifest missing 'apiVersion'")
    if "kind" not in doc:
        raise ParseError(f"{rel_path}: Kubernetes manifest missing 'kind'")

    api_version = _validate_k8s_identifier(doc["apiVersion"], "apiVersion", rel_path)
    kind = _validate_k8s_identifier(doc["kind"], "kind", rel_path)

    # List / *List expansion (items expanded individually).
    if kind == "List" or (kind.endswith("List") and isinstance(doc.get("items"), list)):
        items = doc.get("items")
        if items is None:
            return []
        if not isinstance(items, list):
            raise ParseError(
                f"{rel_path}: Kubernetes {kind} 'items' must be a sequence"
            )
        expanded: list[Resource] = []
        for idx, item in enumerate(items):
            if item is None:
                continue
            if not isinstance(item, dict):
                raise ParseError(
                    f"{rel_path}: Kubernetes {kind} items[{idx}] must be a mapping"
                )
            expanded.extend(_extract_k8s_resource(item, rel_path, span))
        return expanded

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        raise ParseError(
            f"{rel_path}: Kubernetes {kind} ({api_version}) missing 'metadata' mapping"
        )

    raw_name = metadata.get("name")
    if raw_name is None:
        raw_name = metadata.get("generateName")
    name = _validate_k8s_identifier(raw_name, "metadata.name", rel_path)

    namespace: str | None = None
    if "namespace" in metadata and metadata["namespace"] is not None:
        namespace = _validate_k8s_identifier(
            metadata["namespace"], "metadata.namespace", rel_path
        )

    address = f"{kind}.{namespace}.{name}" if namespace else f"{kind}.{name}"
    start_line = max(1, span[0])
    end_line = max(start_line, span[1])

    return [
        Resource(
            provider="kubernetes",
            resource_type=kind,
            name=name,
            address=address,
            attributes=doc,
            file_path=rel_path,
            start_line=start_line,
            end_line=end_line,
        )
    ]


def _extract_k8s_from_yaml_doc(
    doc_data: Any,
    doc_node: Any,
    doc_span: tuple[int, int],
    rel_path: str,
) -> list[Resource]:
    if doc_data is None:
        return []
    if not isinstance(doc_data, dict):
        raise ParseError(f"{rel_path}: Kubernetes manifest document must be a mapping")

    kind = doc_data.get("kind")
    if (
        isinstance(kind, str)
        and (kind == "List" or kind.endswith("List"))
        and isinstance(doc_data.get("items"), list)
    ):
        if "apiVersion" not in doc_data:
            raise ParseError(f"{rel_path}: Kubernetes manifest missing 'apiVersion'")
        _validate_k8s_identifier(doc_data["apiVersion"], "apiVersion", rel_path)
        _validate_k8s_identifier(kind, "kind", rel_path)

        item_nodes: list[Any] = []
        entries = mapping_entry_nodes(doc_node)
        items_pair = entries.get("items")
        if items_pair is not None:
            item_nodes = sequence_item_nodes(items_pair[1])

        expanded: list[Resource] = []
        for idx, item in enumerate(doc_data["items"]):
            if item is None:
                continue
            item_span = (
                node_line_span(item_nodes[idx]) if idx < len(item_nodes) else doc_span
            )
            expanded.extend(_extract_k8s_resource(item, rel_path, item_span))
        return expanded

    return _extract_k8s_resource(doc_data, rel_path, doc_span)


def _compute_json_list_item_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    scanner = JsonSpanScanner(text)

    def handle_top_level(key: str, _key_line: int) -> None:
        nonlocal spans
        if key == "items":
            spans = scanner.read_array_item_spans()
        else:
            scanner.skip_value()

    scanner.skip_ws()
    if scanner.pos < scanner.length and scanner.text[scanner.pos] == "{":
        scanner.read_object_entries(handle_top_level)
    return spans


def _compute_json_root_span(text: str) -> tuple[int, int]:
    line_count = max(1, text.count("\n") + (0 if text.endswith("\n") else 1))
    return (1, line_count)


def parse_k8s_json_text(text: str, rel_path: str) -> list[Resource]:
    """Parse a Kubernetes JSON manifest (including List expansion) strictly per RFC 8259."""
    validated_path = validate_relative_posix_path(rel_path)
    if not text.strip():
        return []
    parsed = parse_strict_json(text, validated_path)
    if parsed is None:
        return []
    if not isinstance(parsed, dict):
        raise ParseError(
            f"{validated_path}: Kubernetes JSON manifest must be a top-level object"
        )

    kind = parsed.get("kind")
    if (
        isinstance(kind, str)
        and (kind == "List" or kind.endswith("List"))
        and isinstance(parsed.get("items"), list)
    ):
        if "apiVersion" not in parsed:
            raise ParseError(
                f"{validated_path}: Kubernetes manifest missing 'apiVersion'"
            )
        _validate_k8s_identifier(parsed["apiVersion"], "apiVersion", validated_path)
        _validate_k8s_identifier(kind, "kind", validated_path)

        item_spans = _compute_json_list_item_spans(text)
        root_span = _compute_json_root_span(text)
        expanded: list[Resource] = []
        for idx, item in enumerate(parsed["items"]):
            if item is None:
                continue
            item_span = item_spans[idx] if idx < len(item_spans) else root_span
            expanded.extend(_extract_k8s_resource(item, validated_path, item_span))
        return expanded

    return _extract_k8s_resource(parsed, validated_path, _compute_json_root_span(text))


def parse_k8s_yaml_text(text: str, rel_path: str) -> list[Resource]:
    """Parse single- or multi-document Kubernetes YAML manifests safely."""
    validated_path = validate_relative_posix_path(rel_path)
    if not text.strip():
        return []
    docs = load_yaml_documents(text, validated_path, allow_cfn_tags=False)
    resources: list[Resource] = []
    for doc in docs:
        if doc.data is None:
            continue
        resources.extend(
            _extract_k8s_from_yaml_doc(
                doc.data, doc.node, (doc.start_line, doc.end_line), validated_path
            )
        )
    return resources


def parse_k8s_text(text: str, rel_path: str) -> list[Resource]:
    """Parse a Kubernetes manifest in YAML or JSON format."""
    validated_path = validate_relative_posix_path(rel_path)
    if validated_path.endswith(".json"):
        return parse_k8s_json_text(text, validated_path)
    if validated_path.endswith((".yaml", ".yml")):
        return parse_k8s_yaml_text(text, validated_path)
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return parse_k8s_json_text(text, validated_path)
    return parse_k8s_yaml_text(text, validated_path)


def parse_k8s_file(path: Path, root: Path) -> list[Resource]:
    """Safely read and parse a single Kubernetes manifest file contained within ``root``."""
    try:
        rel_path, text = read_text_utf8_safe(path, root)
    except FileSafetyError as exc:
        raise ParseError(str(exc)) from exc
    return parse_k8s_text(text, rel_path)


def _is_k8s_candidate_name(name: str) -> bool:
    if name.endswith(".tf.json"):
        return False
    return name.endswith(K8S_EXTENSIONS)


def parse_k8s_directory(target_dir: Path) -> IaCModel:
    """Parse all Kubernetes manifests in ``target_dir`` into an IaCModel."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Scan directory not found: {target_dir}")

    files: list[tuple[str, Path]] = []
    for entry in target_dir.rglob("*"):
        if any(part in _SKIP_DIRS for part in entry.relative_to(target_dir).parts):
            continue
        if not entry.is_file() or not _is_k8s_candidate_name(entry.name):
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
        for res in parse_k8s_text(text, rel_path):
            if res.address in seen_addresses:
                raise ParseError(
                    f"Duplicate resource address {res.address!r} defined in "
                    f"{seen_addresses[res.address]} and {res.file_path}"
                )
            seen_addresses[res.address] = res.file_path
            resources.append(res)

    return IaCModel(resources=tuple(resources), files_scanned=tuple(files_scanned))
