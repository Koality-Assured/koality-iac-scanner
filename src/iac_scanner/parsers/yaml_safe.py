"""Hardened YAML SafeLoader subclasses with strict security and span tracking.

Security invariants:
- Subclasses ``yaml.SafeLoader`` only (never ``Loader``, ``FullLoader``, ``UnsafeLoader``).
- Rejects ALL YAML anchors (``&...``), aliases (``*...``), and merge keys (``<<``) to
  eliminate billion-laughs / alias-bomb DoS.
- Rejects duplicate mapping keys (including cross-type collisions like ``true`` vs ``1``).
- Rejects non-string mapping keys (prevents YAML 1.1 ``on``/``off``/``yes``/``no`` key bugs
  and ensures canonical JSON serialization never fails).
- Enforces maximum document count, nesting depth, and node count.
- Rejects non-finite floats (``.nan``, ``.inf``, ``-.inf``) and unknown/Python tags.
- Preserves YAML timestamps as raw ISO strings for deterministic JSON serialization.
- CloudFormation loader allowlists only standard CFN intrinsic tags, converting them into
  canonical ``{"Ref": ...}`` / ``{"Fn::...": ...}`` / ``{"Condition": ...}`` dicts.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import yaml
from yaml.constructor import ConstructorError
from yaml.error import YAMLError
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from iac_scanner.parsers.errors import ParseError
from iac_scanner.parsers.json_safe import reject_lone_surrogates

MAX_YAML_DEPTH = 128
MAX_YAML_NODES = 100_000
MAX_YAML_DOCS = 1_000
MAX_YAML_TEXT_BYTES = 10 * 1024 * 1024  # 10 MiB

_STANDARD_YAML_TAGS = frozenset(
    {
        "tag:yaml.org,2002:null",
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:seq",
        "tag:yaml.org,2002:map",
        "tag:yaml.org,2002:timestamp",
    }
)

# CloudFormation short-form YAML intrinsic tags -> canonical JSON function key.
CFN_INTRINSIC_TAGS: dict[str, str] = {
    "!Ref": "Ref",
    "!Sub": "Fn::Sub",
    "!GetAtt": "Fn::GetAtt",
    "!Join": "Fn::Join",
    "!If": "Fn::If",
    "!Select": "Fn::Select",
    "!FindInMap": "Fn::FindInMap",
    "!Split": "Fn::Split",
    "!Base64": "Fn::Base64",
    "!Cidr": "Fn::Cidr",
    "!ImportValue": "Fn::ImportValue",
    "!Equals": "Fn::Equals",
    "!And": "Fn::And",
    "!Or": "Fn::Or",
    "!Not": "Fn::Not",
    "!Condition": "Condition",
    "!GetAZs": "Fn::GetAZs",
    "!Transform": "Fn::Transform",
}


@dataclass(frozen=True)
class ParsedYamlDocument:
    """Single parsed YAML document paired with its AST node for accurate line spans."""

    data: Any
    node: Node | None
    start_line: int
    end_line: int
    saw_cfn_tag: bool


def node_line_span(node: Node | None) -> tuple[int, int]:
    """Return a clamped 1-indexed ``(start_line, end_line)`` span for a YAML node."""
    if node is None:
        return (1, 1)
    start_line = max(1, node.start_mark.line + 1)
    raw_end = node.end_mark.line + 1
    if node.end_mark.column == 0 and raw_end > start_line:
        raw_end -= 1
    end_line = max(start_line, raw_end)
    return (start_line, end_line)


def mapping_entry_nodes(node: Node | None) -> dict[str, tuple[Node, Node]]:
    """Map string key -> ``(key_node, value_node)`` for a YAML MappingNode."""
    result: dict[str, tuple[Node, Node]] = {}
    if not isinstance(node, MappingNode):
        return result
    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode):
            result[key_node.value] = (key_node, value_node)
    return result


def sequence_item_nodes(node: Node | None) -> list[Node]:
    """Return child nodes for a YAML SequenceNode."""
    if not isinstance(node, SequenceNode):
        return []
    return list(node.value)


class HardenedSafeLoader(yaml.SafeLoader):
    """Strict ``SafeLoader`` subclass rejecting aliases, anchors, merge keys, and dup keys."""

    allow_cfn_tags: bool = False

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._depth = 0
        self.saw_cfn_tag = False

    def _check_node_budget(self) -> None:
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise ParseError(
                f"YAML document exceeds maximum node count ({MAX_YAML_NODES})"
            )

    def _check_tag_allowed(self, tag: str | None) -> None:
        if tag is None or tag in _STANDARD_YAML_TAGS:
            return
        if tag == "tag:yaml.org,2002:merge":
            raise ParseError("YAML merge key '<<' is not allowed")
        if self.allow_cfn_tags and tag in CFN_INTRINSIC_TAGS:
            self.saw_cfn_tag = True
            return
        raise ParseError(f"Disallowed YAML tag: {tag!r}")

    def _check_event_anchor(self, event: yaml.Event) -> None:
        anchor = getattr(event, "anchor", None)
        if anchor is not None:
            raise ParseError(f"YAML anchors are not allowed: &{anchor}")

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        if self.check_event(yaml.AliasEvent):
            event = self.get_event()
            raise ParseError(f"YAML aliases are not allowed: *{event.anchor}")

        event = self.peek_event()
        self._check_event_anchor(event)
        self._check_node_budget()

        if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
            self._depth += 1
            if self._depth > MAX_YAML_DEPTH:
                raise ParseError(
                    f"YAML document exceeds maximum nesting depth ({MAX_YAML_DEPTH})"
                )
            try:
                node = super().compose_node(parent, index)
            finally:
                self._depth -= 1
        else:
            node = super().compose_node(parent, index)

        if node is not None:
            self._check_tag_allowed(node.tag)
        return node

    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[str, Any]:
        mapping: dict[str, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ParseError("YAML merge key '<<' is not allowed")
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise ParseError(
                    f"YAML mapping key must be a string, got {type(key).__name__}: {key!r}"
                )
            if key in mapping:
                raise ParseError(f"Duplicate YAML mapping key not allowed: {key!r}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def construct_yaml_float(self, node: ScalarNode) -> float:
        value = super().construct_yaml_float(node)
        if not math.isfinite(value):
            raise ParseError(f"Non-finite YAML float not allowed: {node.value!r}")
        return value

    def construct_yaml_timestamp(self, node: ScalarNode) -> str:
        # Preserve raw timestamp string so canonical JSON serialization stays deterministic.
        return str(node.value)


class CFNSafeLoader(HardenedSafeLoader):
    """Hardened ``SafeLoader`` subclass with allowlisted CloudFormation intrinsic tags."""

    allow_cfn_tags: bool = True


def _make_cfn_constructor(fn_key: str) -> Any:
    def _construct(loader: CFNSafeLoader, node: Node) -> dict[str, Any]:
        if isinstance(node, ScalarNode):
            value: Any = loader.construct_scalar(node)
            if fn_key == "Fn::GetAtt" and isinstance(value, str):
                # Normalize dotted short form (!GetAtt Bucket.Arn -> ["Bucket", "Arn"]).
                value = value.split(".", 1) if "." in value else [value]
            return {fn_key: value}
        if isinstance(node, SequenceNode):
            return {fn_key: loader.construct_sequence(node, deep=True)}
        if isinstance(node, MappingNode):
            return {fn_key: loader.construct_mapping(node, deep=True)}
        raise ConstructorError(
            None,
            None,
            f"Unsupported node type for CloudFormation tag {fn_key}",
            node.start_mark,
        )

    return _construct


HardenedSafeLoader.add_constructor(
    "tag:yaml.org,2002:float", HardenedSafeLoader.construct_yaml_float
)
HardenedSafeLoader.add_constructor(
    "tag:yaml.org,2002:timestamp", HardenedSafeLoader.construct_yaml_timestamp
)

for _tag, _fn_key in CFN_INTRINSIC_TAGS.items():
    CFNSafeLoader.add_constructor(_tag, _make_cfn_constructor(_fn_key))


def load_yaml_documents(
    text: str,
    rel_path: str,
    *,
    allow_cfn_tags: bool = False,
    max_docs: int = MAX_YAML_DOCS,
) -> list[ParsedYamlDocument]:
    """Parse one or more YAML documents safely with strict security invariants."""
    reject_lone_surrogates(text, rel_path)
    if "\x00" in text:
        raise ParseError(f"{rel_path}: null byte is not allowed in YAML")
    encoded_len = len(text.encode("utf-8"))
    if encoded_len > MAX_YAML_TEXT_BYTES:
        raise ParseError(
            f"{rel_path}: YAML content ({encoded_len} bytes) exceeds limit ({MAX_YAML_TEXT_BYTES} bytes)"
        )

    loader_cls = CFNSafeLoader if allow_cfn_tags else HardenedSafeLoader
    loader = loader_cls(text)
    docs: list[ParsedYamlDocument] = []
    try:
        while loader.check_node():
            if len(docs) >= max_docs:
                raise ParseError(
                    f"{rel_path}: YAML stream exceeds maximum document count ({max_docs})"
                )
            loader.saw_cfn_tag = False
            node = loader.get_node()
            if node is None:
                continue
            start_line, end_line = node_line_span(node)
            data = loader.construct_document(node)
            stack: list[Any] = [data]
            while stack:
                current = stack.pop()
                if isinstance(current, str):
                    reject_lone_surrogates(current, rel_path)
                elif isinstance(current, dict):
                    stack.extend(current.keys())
                    stack.extend(current.values())
                elif isinstance(current, list):
                    stack.extend(current)
            docs.append(
                ParsedYamlDocument(
                    data=data,
                    node=node,
                    start_line=start_line,
                    end_line=end_line,
                    saw_cfn_tag=loader.saw_cfn_tag,
                )
            )
    except ParseError as exc:
        msg = str(exc)
        if msg.startswith(f"{rel_path}:"):
            raise
        raise ParseError(f"{rel_path}: {msg}") from exc
    except (YAMLError, ValueError, TypeError, RecursionError) as exc:
        raise ParseError(f"{rel_path}: malformed YAML: {exc}") from exc
    finally:
        loader.dispose()

    return docs
