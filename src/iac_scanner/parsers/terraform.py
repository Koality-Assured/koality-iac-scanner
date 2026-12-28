"""Terraform (.tf HCL2 and .tf.json) parser into normalized Resource models."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import hcl2
from hcl2.utils import SerializationOptions
from lark.exceptions import LarkError

from iac_scanner.models import IaCModel, Resource
from iac_scanner.paths import (
    normalize_relative_posix_path,
    validate_relative_posix_path,
)

_HCL_OPTIONS = SerializationOptions(
    with_comments=False,
    with_meta=True,
    explicit_blocks=False,
    strip_string_quotes=True,
)
_META_KEYS = frozenset(
    {
        "__start_line__",
        "__end_line__",
        "__is_block__",
        "__comments__",
        "__inline_comments__",
    }
)
_SKIP_DIRS = frozenset({".git", ".terraform"})
MAX_JSON_DEPTH = 512


class ParseError(ValueError):
    """Raised when an IaC file cannot be parsed or violates structural expectations."""


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ParseError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate object keys in JSON (including Unicode-escaped collisions)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"Duplicate JSON object key not allowed: {key!r}")
        result[key] = value
    return result


def _strip_meta(value: Any) -> Any:
    """Recursively strip python-hcl2 metadata keys from parsed attributes."""
    if isinstance(value, dict):
        return {k: _strip_meta(v) for k, v in value.items() if k not in _META_KEYS}
    if isinstance(value, list):
        return [_strip_meta(item) for item in value]
    return value


def _derive_provider(resource_type: str) -> str:
    """Derive provider name from Terraform resource type (e.g. aws_s3_bucket -> aws)."""
    if "_" in resource_type:
        prefix = resource_type.split("_", 1)[0].strip()
        if prefix:
            return prefix
    return resource_type.strip() or "unknown"


def _compute_json_object_lines(text: str) -> dict[tuple[str, str], tuple[int, int]]:
    """Compute (start_line, end_line) spans for resource.<type>.<name> blocks in .tf.json."""
    # Precompute newline offsets for O(log n) -> linear char-offset-to-line lookup.
    spans: dict[tuple[str, str], tuple[int, int]] = {}
    length = len(text)
    pos = 0
    line = 1

    def skip_ws_and_track() -> None:
        nonlocal pos, line
        while pos < length and text[pos] in " \t\r\n":
            if text[pos] == "\n":
                line += 1
            pos += 1

    def read_string() -> tuple[str, int, int]:
        nonlocal pos, line
        start_line = line
        assert text[pos] == '"'
        start_idx = pos
        pos += 1
        while pos < length:
            ch = text[pos]
            if ch == "\\":
                pos += 2
                continue
            if ch == "\n":
                line += 1
            if ch == '"':
                pos += 1
                raw = text[start_idx:pos]
                return json.loads(raw), start_line, line
            pos += 1
        raise ParseError("Unterminated string while computing JSON line numbers")

    def skip_value() -> tuple[int, int]:
        nonlocal pos, line
        skip_ws_and_track()
        start_line = line
        if pos >= length:
            return start_line, line
        ch = text[pos]
        if ch == '"':
            _, s_line, e_line = read_string()
            return s_line, e_line
        if ch in "{[":
            close = "}" if ch == "{" else "]"
            pos += 1
            depth = 1
            while pos < length and depth > 0:
                c = text[pos]
                if c == '"':
                    read_string()
                    continue
                if c == "\n":
                    line += 1
                elif c == ch:
                    depth += 1
                elif c == close:
                    depth -= 1
                pos += 1
            return start_line, line
        while pos < length and text[pos] not in ",}] \t\r\n":
            pos += 1
        return start_line, line

    def read_object_entries(on_entry: Any) -> None:
        nonlocal pos
        skip_ws_and_track()
        if pos >= length or text[pos] != "{":
            skip_value()
            return
        pos += 1
        while True:
            skip_ws_and_track()
            if pos >= length:
                break
            if text[pos] == "}":
                pos += 1
                break
            if text[pos] == ",":
                pos += 1
                continue
            if text[pos] != '"':
                break
            key, key_line, _ = read_string()
            skip_ws_and_track()
            if pos < length and text[pos] == ":":
                pos += 1
            on_entry(key, key_line)

    def handle_resource_name(res_type: str, res_name: str, key_line: int) -> None:
        _, end_line = skip_value()
        spans[(res_type, res_name)] = (key_line, max(key_line, end_line))

    def handle_resource_type(res_type: str, _key_line: int) -> None:
        skip_ws_and_track()
        if pos < length and text[pos] == "{":
            read_object_entries(
                lambda rname, rline: handle_resource_name(res_type, rname, rline)
            )
        else:
            skip_value()

    def handle_top_level(key: str, _key_line: int) -> None:
        nonlocal pos
        if key == "resource":
            skip_ws_and_track()
            if pos < length and text[pos] == "{":
                read_object_entries(handle_resource_type)
            elif pos < length and text[pos] == "[":
                # Terraform JSON also allows list-of-objects under "resource".
                pos += 1
                while True:
                    skip_ws_and_track()
                    if pos >= length:
                        break
                    if text[pos] == "]":
                        pos += 1
                        break
                    if text[pos] == ",":
                        pos += 1
                        continue
                    if text[pos] == "{":
                        read_object_entries(handle_resource_type)
                    else:
                        skip_value()
            else:
                skip_value()
        else:
            skip_value()

    skip_ws_and_track()
    if pos < length and text[pos] == "{":
        read_object_entries(handle_top_level)
    return spans


def _validate_json_finite(value: Any, rel_path: str) -> None:
    """Reject NaN/Infinity values anywhere in parsed data (iteratively)."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, float) and not math.isfinite(current):
            raise ParseError(
                f"{rel_path}: non-finite float value not allowed: {current!r}"
            )
        if isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _extract_resources_from_hcl(data: dict[str, Any], rel_path: str) -> list[Resource]:
    """Extract normalized Resource records from python-hcl2 parsed dict."""
    raw_blocks = data.get("resource")
    if raw_blocks is None:
        return []
    if not isinstance(raw_blocks, list):
        raise ParseError(f"{rel_path}: expected 'resource' blocks list")

    resources: list[Resource] = []
    for block in raw_blocks:
        if not isinstance(block, dict):
            raise ParseError(f"{rel_path}: malformed resource block entry")
        for res_type, named_blocks in block.items():
            if not isinstance(res_type, str) or not res_type.strip():
                raise ParseError(f"{rel_path}: invalid resource type {res_type!r}")
            if not isinstance(named_blocks, dict):
                raise ParseError(
                    f"{rel_path}: expected resource name mapping for {res_type!r}"
                )
            for res_name, body in named_blocks.items():
                if not isinstance(res_name, str) or not res_name.strip():
                    raise ParseError(
                        f"{rel_path}: invalid resource name {res_name!r} for {res_type!r}"
                    )
                if not isinstance(body, dict):
                    raise ParseError(
                        f"{rel_path}: expected object body for {res_type}.{res_name}"
                    )
                start_line = int(body.get("__start_line__", 1))
                end_line = int(body.get("__end_line__", start_line))
                if start_line < 1:
                    start_line = 1
                if end_line < start_line:
                    end_line = start_line
                try:
                    attrs = _strip_meta(body)
                except RecursionError as exc:
                    raise ParseError(
                        f"{rel_path}: excessive nesting in {res_type}.{res_name}"
                    ) from exc
                resources.append(
                    Resource(
                        provider=_derive_provider(res_type),
                        resource_type=res_type,
                        name=res_name,
                        address=f"{res_type}.{res_name}",
                        attributes=attrs,
                        file_path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                    )
                )
    return resources


def _extract_resources_from_json(
    data: dict[str, Any],
    rel_path: str,
    spans: dict[tuple[str, str], tuple[int, int]],
) -> list[Resource]:
    """Extract normalized Resource records from parsed .tf.json dict."""
    raw_resource = data.get("resource")
    if raw_resource is None:
        return []

    entries: list[dict[str, Any]]
    if isinstance(raw_resource, dict):
        entries = [raw_resource]
    elif isinstance(raw_resource, list):
        if not all(isinstance(item, dict) for item in raw_resource):
            raise ParseError(f"{rel_path}: malformed 'resource' list in .tf.json")
        entries = raw_resource
    else:
        raise ParseError(
            f"{rel_path}: 'resource' must be an object or array of objects"
        )

    resources: list[Resource] = []
    for entry in entries:
        for res_type, named_blocks in entry.items():
            if not isinstance(res_type, str) or not res_type.strip():
                raise ParseError(f"{rel_path}: invalid resource type {res_type!r}")
            if not isinstance(named_blocks, dict):
                raise ParseError(
                    f"{rel_path}: expected object mapping resource names for {res_type!r}"
                )
            for res_name, body in named_blocks.items():
                if not isinstance(res_name, str) or not res_name.strip():
                    raise ParseError(
                        f"{rel_path}: invalid resource name {res_name!r} for {res_type!r}"
                    )
                if not isinstance(body, dict):
                    raise ParseError(
                        f"{rel_path}: expected object body for {res_type}.{res_name}"
                    )
                start_line, end_line = spans.get((res_type, res_name), (1, 1))
                resources.append(
                    Resource(
                        provider=_derive_provider(res_type),
                        resource_type=res_type,
                        name=res_name,
                        address=f"{res_type}.{res_name}",
                        attributes=body,
                        file_path=rel_path,
                        start_line=start_line,
                        end_line=end_line,
                    )
                )
    return resources


def parse_hcl_text(text: str, rel_path: str) -> list[Resource]:
    """Parse Terraform HCL2 text into normalized Resource objects."""
    validated_path = validate_relative_posix_path(rel_path)
    if not text.strip():
        return []
    try:
        parsed = hcl2.loads(text, serialization_options=_HCL_OPTIONS)
    except (LarkError, ValueError, TypeError, RecursionError) as exc:
        raise ParseError(f"{validated_path}: malformed HCL: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ParseError(f"{validated_path}: expected HCL document object")
    return _extract_resources_from_hcl(parsed, validated_path)


def _check_json_depth(
    text: str, rel_path: str, max_depth: int = MAX_JSON_DEPTH
) -> None:
    """Reject excessively nested JSON objects/arrays before parsing (OS-independent)."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ParseError(
                    f"{rel_path}: excessive JSON nesting (exceeds max depth {max_depth})"
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def parse_tf_json_text(text: str, rel_path: str) -> list[Resource]:
    """Parse Terraform .tf.json text strictly per RFC 8259 into normalized Resource objects."""
    validated_path = validate_relative_posix_path(rel_path)
    _check_json_depth(text, validated_path)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except ParseError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ParseError(f"{validated_path}: malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ParseError(f"{validated_path}: expected top-level JSON object")
    try:
        _validate_json_finite(parsed, validated_path)
        spans = _compute_json_object_lines(text)
    except RecursionError as exc:
        raise ParseError(f"{validated_path}: excessive JSON nesting: {exc}") from exc
    return _extract_resources_from_json(parsed, validated_path, spans)


def parse_terraform_file(path: Path, root: Path) -> list[Resource]:
    """Parse a single .tf or .tf.json file contained within ``root``."""
    rel_path = normalize_relative_posix_path(path, root)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ParseError(f"{rel_path}: failed to read file: {exc}") from exc

    if rel_path.endswith(".tf.json"):
        return parse_tf_json_text(text, rel_path)
    if rel_path.endswith(".tf"):
        return parse_hcl_text(text, rel_path)
    raise ParseError(f"{rel_path}: unsupported Terraform file extension")


def _discover_terraform_files(target_dir: Path) -> list[Path]:
    """Recursively discover .tf and .tf.json files deterministically, skipping VCS/cache dirs."""
    discovered: list[tuple[str, Path]] = []
    for entry in target_dir.rglob("*"):
        if any(part in _SKIP_DIRS for part in entry.relative_to(target_dir).parts):
            continue
        if not entry.is_file():
            continue
        name = entry.name
        if name.endswith(".tf") or name.endswith(".tf.json"):
            rel_path = normalize_relative_posix_path(entry, target_dir)
            discovered.append((rel_path, entry))
    discovered.sort(key=lambda item: item[0])
    return [item[1] for item in discovered]


def parse_terraform_directory(target_dir: Path) -> IaCModel:
    """Parse all Terraform .tf and .tf.json files in ``target_dir`` into an IaCModel."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Scan directory not found: {target_dir}")

    tf_files = _discover_terraform_files(target_dir)
    resources: list[Resource] = []
    files_scanned: list[str] = []
    seen_addresses: dict[str, str] = {}

    for file_path in tf_files:
        rel_path = normalize_relative_posix_path(file_path, target_dir)
        files_scanned.append(rel_path)
        file_resources = parse_terraform_file(file_path, target_dir)
        for res in file_resources:
            if res.address in seen_addresses:
                raise ParseError(
                    f"Duplicate resource address {res.address!r} defined in "
                    f"{seen_addresses[res.address]} and {res.file_path}"
                )
            seen_addresses[res.address] = res.file_path
            resources.append(res)

    return IaCModel(resources=tuple(resources), files_scanned=tuple(files_scanned))
