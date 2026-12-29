"""CLI entrypoint for `koality-iac-scanner`.

Exit codes:
  0 — clean (no failing findings; `unknown` findings do not fail the gate)
  1 — one or more `fail` findings at/above gate
  2 — usage, pack, path-security, validation, or parse error
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from iac_scanner import EPOCH_SENTINEL, __version__
from iac_scanner.engine import EXIT_ERROR, scan_directory
from iac_scanner.envelope import normalize_rfc3339_utc, serialize_envelope
from iac_scanner.pack import PackError, validate_pack_source_arg
from iac_scanner.parsers.detect import VALID_DIALECTS
from iac_scanner.parsers.errors import ParseError
from iac_scanner.paths import PathSecurityError


def _write_output(path_arg: str | None, content: str) -> None:
    """Write deterministic LF UTF-8 output to file path or stdout."""
    if path_arg is None or path_arg == "-":
        if hasattr(sys.stdout, "buffer"):
            sys.stdout.buffer.write(content.encode("utf-8"))
            sys.stdout.buffer.flush()
        else:
            sys.stdout.write(content)
        return
    out_path = Path(path_arg)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _cmd_scan(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="koality-iac-scanner scan",
        description="Scan a directory of IaC files and emit findings envelope v0 JSON.",
    )
    parser.add_argument(
        "target_dir",
        help="Directory containing IaC files (Terraform, CloudFormation, Kubernetes) to scan.",
    )
    parser.add_argument(
        "--dialect",
        dest="dialect",
        choices=VALID_DIALECTS,
        default="auto",
        help=(
            "IaC dialect to parse: auto (default), terraform, cloudformation, or kubernetes."
        ),
    )
    parser.add_argument(
        "--pack",
        dest="pack_path",
        default=None,
        help="Path to local versioned rule pack directory (defaults to dialect's bundled pack).",
    )
    parser.add_argument(
        "--out",
        dest="output_file",
        default=None,
        help="Path to write envelope v0 JSON (defaults to stdout; '-' for stdout).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Enforce offline mode (local rule packs only; no network calls are ever made).",
    )
    parser.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=EPOCH_SENTINEL,
        help=(
            "Explicit RFC 3339 UTC timestamp for timestamps.ingested_at "
            f"(defaults to deterministic epoch sentinel {EPOCH_SENTINEL})."
        ),
    )
    args = parser.parse_args(argv)

    try:
        ingested_at = normalize_rfc3339_utc(args.ingested_at)
    except ValueError as exc:
        print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
        return EXIT_ERROR

    pack_path: Path | None = None
    if args.pack_path is not None:
        try:
            pack_path = validate_pack_source_arg(args.pack_path)
        except PackError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR

    try:
        envelope, exit_code = scan_directory(
            Path(args.target_dir),
            pack_path=pack_path,
            ingested_at=ingested_at,
            offline=args.offline,
            dialect=args.dialect,
        )
        serialized = serialize_envelope(envelope)
        _write_output(args.output_file, serialized)
        return exit_code
    except (
        FileNotFoundError,
        ParseError,
        PackError,
        PathSecurityError,
        RecursionError,
        ValueError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI dispatcher."""
    args = list(sys.argv[1:] if argv is None else argv)

    if args and args[0] == "scan":
        return _cmd_scan(args[1:])
    if args in (["--version"], ["-V"]):
        print(f"koality-iac-scanner {__version__}", file=sys.stdout)
        return 0
    if not args or args in (["-h"], ["--help"]):
        print(
            "usage: koality-iac-scanner scan <dir> [--dialect auto|terraform|cloudformation|kubernetes] "
            "[--pack <path>] [--out <file>] [--offline] [--ingested-at <iso>]\n"
            "       koality-iac-scanner --version\n",
            file=sys.stdout,
        )
        return 0 if args in (["-h"], ["--help"]) else EXIT_ERROR

    print(f"error: unknown subcommand {args[0]!r}; expected 'scan'", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
