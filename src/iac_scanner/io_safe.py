"""Hardened single-descriptor file reading and control-character checks."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

from iac_scanner.paths import PathSecurityError, normalize_relative_posix_path

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap per IaC file
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class FileSafetyError(ValueError):
    """Raised when a file violates containment, symlink, size, or encoding invariants."""


def has_control_chars(value: str, *, allow_whitespace: bool = False) -> bool:
    """Return True if ``value`` contains disallowed ASCII control characters.

    Always invoke this check before calling ``.strip()`` so leading/trailing
    control characters are never silently discarded.
    """
    for ch in value:
        code = ord(ch)
        if code == 127:
            return True
        if code < 32:
            if allow_whitespace and ch in ("\t", "\n", "\r"):
                continue
            return True
    return False


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _check_no_reparse_components(path: Path, root: Path) -> os.stat_result:
    """Verify neither ``path`` nor any parent component below ``root`` is a symlink/junction."""
    try:
        rel = path.relative_to(root)
        base = root
    except ValueError:
        root_resolved = root.resolve(strict=False)
        try:
            rel = path.absolute().relative_to(root_resolved)
            base = root_resolved
        except ValueError:
            try:
                rel = path.absolute().relative_to(root.absolute())
                base = root.absolute()
            except ValueError as exc:
                raise PathSecurityError(
                    f"Path escapes scan root {root}: {path}"
                ) from exc

    current = base
    last_stat: os.stat_result | None = None
    for part in rel.parts:
        current = current / part
        try:
            lst = os.lstat(current)
        except OSError as exc:
            raise FileSafetyError(f"Cannot inspect path {current}: {exc}") from exc
        if _is_reparse_or_symlink(lst):
            raise PathSecurityError(f"Symlink or reparse point is not allowed: {path}")
        last_stat = lst

    if last_stat is None:
        raise PathSecurityError(f"Invalid target file path: {path}")
    return last_stat


def read_file_bytes_safe(
    path: Path,
    root: Path,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> tuple[str, bytes]:
    """Open ``path`` safely under ``root`` via a single descriptor and return ``(rel_path, data)``.

    Enforces:
    - No symlink, junction, or reparse point on target or intermediate path components
    - Root containment and relative POSIX path normalization
    - Single-descriptor open with ``O_NOFOLLOW`` / ``O_BINARY`` / ``O_CLOEXEC`` when available
    - ``fstat`` regular-file check, identity check against ``lstat``, and strict size cap
    """
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")

    lst = _check_no_reparse_components(path, root)
    if not stat.S_ISREG(lst.st_mode):
        raise FileSafetyError(f"{path}: target is not a regular file")
    rel_path = normalize_relative_posix_path(path, root)

    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PathSecurityError(f"{rel_path}: symlink is not allowed") from exc
        raise FileSafetyError(f"{rel_path}: failed to open file: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileSafetyError(f"{rel_path}: target is not a regular file")
        if _is_reparse_or_symlink(st):
            raise PathSecurityError(
                f"{rel_path}: symlink or reparse point is not allowed"
            )
        if (
            st.st_ino
            and lst.st_ino
            and (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)
        ):
            raise PathSecurityError(
                f"{rel_path}: file identity changed between check and open"
            )
        if st.st_size > max_bytes:
            raise FileSafetyError(
                f"{rel_path}: file size ({st.st_size} bytes) exceeds limit ({max_bytes} bytes)"
            )

        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise FileSafetyError(
                f"{rel_path}: file size exceeds limit ({max_bytes} bytes)"
            )
        return rel_path, b"".join(chunks)
    finally:
        os.close(fd)


def read_text_utf8_safe(
    path: Path,
    root: Path,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> tuple[str, str]:
    """Read a UTF-8 IaC file safely, rejecting null bytes and invalid UTF-8."""
    rel_path, raw = read_file_bytes_safe(path, root, max_bytes=max_bytes)
    if b"\x00" in raw:
        raise FileSafetyError(f"{rel_path}: null byte is not allowed in IaC file")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileSafetyError(f"{rel_path}: invalid UTF-8 encoding: {exc}") from exc
    if has_control_chars(text, allow_whitespace=True):
        raise FileSafetyError(f"{rel_path}: disallowed control character in IaC file")
    return rel_path, text
