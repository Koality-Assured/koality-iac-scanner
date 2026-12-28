"""Path normalization and traversal protection utilities."""

from __future__ import annotations

import re
from pathlib import Path

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class PathSecurityError(ValueError):
    """Raised when a file path violates relative POSIX containment rules."""


def validate_relative_posix_path(raw_path: str) -> str:
    """Validate and normalize a relative POSIX path, rejecting traversal and unsafe forms."""
    if not isinstance(raw_path, str) or not raw_path:
        raise PathSecurityError("Path must be a non-empty string")
    if "\x00" in raw_path:
        raise PathSecurityError(f"Path contains null byte: {raw_path!r}")
    if raw_path.startswith(("\\\\", "//")):
        raise PathSecurityError(f"UNC or network path is not allowed: {raw_path!r}")
    if _WINDOWS_DRIVE_RE.match(raw_path):
        raise PathSecurityError(f"Drive-qualified path is not allowed: {raw_path!r}")

    normalized = raw_path.replace("\\", "/")
    if normalized.startswith("/"):
        raise PathSecurityError(f"Absolute path is not allowed: {raw_path!r}")

    parts = normalized.split("/")
    cleaned: list[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise PathSecurityError(f"Path traversal is not allowed: {raw_path!r}")
        cleaned.append(part)

    if not cleaned:
        raise PathSecurityError(f"Path resolves to empty relative path: {raw_path!r}")
    return "/".join(cleaned)


def normalize_relative_posix_path(path: Path, root: Path) -> str:
    """Return a validated relative POSIX path for ``path`` contained within ``root``."""
    raw_str = str(path)
    if "\x00" in raw_str:
        raise PathSecurityError(f"Path contains null byte: {raw_str!r}")

    root_resolved = root.resolve(strict=False)
    candidate_resolved = path.resolve(strict=False)

    try:
        rel = candidate_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise PathSecurityError(
            f"Path escapes scan root {root_resolved}: {candidate_resolved}"
        ) from exc

    return validate_relative_posix_path(rel.as_posix())
