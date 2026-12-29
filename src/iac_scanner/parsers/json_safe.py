"""Strict RFC 8259 JSON parsing helpers shared across IaC dialect parsers."""

from __future__ import annotations

import json
import math
from typing import Any

from iac_scanner.parsers.errors import ParseError

MAX_JSON_DEPTH = 512


def reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ParseError(f"Non-standard JSON constant not allowed: {token!r}")


def reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate object keys in JSON (including Unicode-escaped collisions)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"Duplicate JSON object key not allowed: {key!r}")
        result[key] = value
    return result


def check_json_depth(text: str, rel_path: str, max_depth: int = MAX_JSON_DEPTH) -> None:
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


def reject_lone_surrogates(text: str, rel_path: str) -> None:
    """Reject lone UTF-16 surrogate code points in text."""
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ParseError(f"{rel_path}: lone UTF-16 surrogate not allowed")


def validate_json_finite(value: Any, rel_path: str) -> None:
    """Reject NaN/Infinity floats and lone UTF-16 surrogates anywhere in parsed data (iteratively)."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, float) and not math.isfinite(current):
            raise ParseError(
                f"{rel_path}: non-finite float value not allowed: {current!r}"
            )
        if isinstance(current, str):
            reject_lone_surrogates(current, rel_path)
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def parse_strict_json(text: str, rel_path: str) -> Any:
    """Parse JSON strictly per RFC 8259 with depth, duplicate-key, finite, and surrogate checks."""
    reject_lone_surrogates(text, rel_path)
    check_json_depth(text, rel_path)
    try:
        parsed = json.loads(
            text,
            parse_constant=reject_json_constant,
            object_pairs_hook=reject_duplicate_json_keys,
        )
    except ParseError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ParseError(f"{rel_path}: malformed JSON: {exc}") from exc
    try:
        validate_json_finite(parsed, rel_path)
    except RecursionError as exc:
        raise ParseError(f"{rel_path}: excessive JSON nesting: {exc}") from exc
    return parsed


class JsonSpanScanner:
    """Lightweight line-span scanner for JSON objects and array items."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.length = len(text)
        self.pos = 0
        self.line = 1

    def skip_ws(self) -> None:
        while self.pos < self.length and self.text[self.pos] in " \t\r\n":
            if self.text[self.pos] == "\n":
                self.line += 1
            self.pos += 1

    def read_string(self) -> tuple[str, int, int]:
        start_line = self.line
        start_idx = self.pos
        self.pos += 1
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch == "\\":
                self.pos += 2
                continue
            if ch == "\n":
                self.line += 1
            if ch == '"':
                self.pos += 1
                raw = self.text[start_idx : self.pos]
                return json.loads(raw), start_line, self.line
            self.pos += 1
        raise ParseError("Unterminated string while computing JSON line numbers")

    def skip_value(self) -> tuple[int, int]:
        self.skip_ws()
        start_line = self.line
        if self.pos >= self.length:
            return start_line, self.line
        ch = self.text[self.pos]
        if ch == '"':
            _, s_line, e_line = self.read_string()
            return s_line, e_line
        if ch in "{[":
            close = "}" if ch == "{" else "]"
            self.pos += 1
            depth = 1
            while self.pos < self.length and depth > 0:
                c = self.text[self.pos]
                if c == '"':
                    self.read_string()
                    continue
                if c == "\n":
                    self.line += 1
                elif c == ch:
                    depth += 1
                elif c == close:
                    depth -= 1
                self.pos += 1
            return start_line, self.line
        while self.pos < self.length and self.text[self.pos] not in ",}] \t\r\n":
            self.pos += 1
        return start_line, self.line

    def read_object_entries(self, on_entry: Any) -> None:
        self.skip_ws()
        if self.pos >= self.length or self.text[self.pos] != "{":
            self.skip_value()
            return
        self.pos += 1
        while True:
            self.skip_ws()
            if self.pos >= self.length:
                break
            if self.text[self.pos] == "}":
                self.pos += 1
                break
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.text[self.pos] != '"':
                break
            key, key_line, _ = self.read_string()
            self.skip_ws()
            if self.pos < self.length and self.text[self.pos] == ":":
                self.pos += 1
            on_entry(key, key_line)

    def read_array_item_spans(self) -> list[tuple[int, int]]:
        self.skip_ws()
        spans: list[tuple[int, int]] = []
        if self.pos >= self.length or self.text[self.pos] != "[":
            self.skip_value()
            return spans
        self.pos += 1
        while True:
            self.skip_ws()
            if self.pos >= self.length:
                break
            if self.text[self.pos] == "]":
                self.pos += 1
                break
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            spans.append(self.skip_value())
        return spans
