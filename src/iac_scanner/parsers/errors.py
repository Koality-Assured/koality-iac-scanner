"""Shared parser error definition."""

from __future__ import annotations


class ParseError(ValueError):
    """Raised when an IaC file cannot be parsed or violates structural expectations."""
