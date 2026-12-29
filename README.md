<div align="center">

![Koality IaC Scanner Banner](assets/koality-iac-scanner-banner.svg)

# Koality IaC Scanner

<p align="center">
  <img src="assets/koality-iac-scanner-logo.svg" alt="Koality IaC Scanner Logo" width="128" height="128" />
</p>

**Deterministic stable-ID IaC misconfiguration scanner with versioned rule packs.**

[![CI](https://github.com/Koality-Assured/koality-iac-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-iac-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Scanner](https://img.shields.io/badge/domain-scanner-blueviolet.svg)](https://github.com/Koality-Assured/koality-iac-scanner)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slice 0 + Slice 1 (50 Stable-ID Terraform Rules)

This repository implements **Slice 0** and **Slice 1** (`aws-terraform-v1` v1.1.0) of `koality-iac-scanner`:

- **Terraform parse layer** for `.tf` (HCL2 via `python-hcl2`) and `.tf.json` (strict RFC 8259 JSON) into a normalized `Resource` model carrying `provider`, `resource_type`, `name`, `address`, `attributes`, `file_path` (relative POSIX, traversal-rejected), `start_line`, and `end_line`.
- **Per-resource declarative rule engine**: `DeclarativeRule` / `ResourceRule` evaluate each matching resource independently (`pass` | `fail` | `unknown`) from validated JSON definitions with zero `eval`/`exec`. Multiple resources of the same type each produce their own finding.
- **Versioned AWS Terraform rule pack (`aws-terraform-v1` v1.1.0)**: ships **50 stable-ID `KIAC-AWS-*` rules** (`KIAC-AWS-001`–`KIAC-AWS-050`) with SHA-256 manifest + strict directory verification — see the [Rule Catalog](packs/aws-terraform-v1/CATALOG.md). Rules `001`–`012` preserve exact semantics and rule version `1.0.0` from pack `1.0.0`. The empty Slice 0 pack remains available at [`packs/empty-pack/`](packs/empty-pack/) via `--pack`.
- **Shared findings envelope v0 emitter**: validates output against the vendored schema at [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`), embeds the pack version in `pack` and `ext_iac_pack_version`, and emits deterministic SHA-256 `finding_id`, `evidence_hash`, and `ingested_at` (`1970-01-01T00:00:00Z` default).
- **Strict RFC 8259 JSON & deterministic output**: sorted keys, 2-space indent, LF line endings, trailing newline, rejecting `NaN`/`Infinity`/`-Infinity` and duplicate JSON keys.
- **`koality-iac-scanner` CLI** (`scan` subcommand) with fixed exit codes (`0` clean, `1` findings at/above gate, `2` usage/parse error).
- **No LLM calls and no network calls** anywhere in the scan path.

Rule IDs use the `KIAC-` prefix and are **not** interchangeable with Checkov `CKV_*` or Trivy `AVD-*` IDs. Checkov/Trivy cross-run comparison is pending a runner with those binaries installed (see [Rule Catalog](packs/aws-terraform-v1/CATALOG.md)). CloudFormation/Kubernetes parsers, engagement policy files, full compliance crosswalks, and container release automation are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-iac-scanner.git
cd koality-iac-scanner
python -m pip install -e ".[dev]"
```

## One-Command Demo

Scan the synthetic deliberately misconfigured Terraform fixture (triggers all 50 `KIAC-AWS-*` rules, exits `1`):

```bash
koality-iac-scanner scan tests/fixtures/tf_misconfigured_demo --offline
```

Rule catalog and CIS AWS v3.0 seed references: [`packs/aws-terraform-v1/CATALOG.md`](packs/aws-terraform-v1/CATALOG.md).

## CLI Usage

```bash
# Scan a directory with the bundled aws-terraform-v1 rule pack (default)
koality-iac-scanner scan path/to/terraform --offline

# Scan with the Slice 0 empty rule pack
koality-iac-scanner scan path/to/terraform --pack packs/empty-pack --offline

# Write deterministic envelope v0 JSON to a file
koality-iac-scanner scan path/to/terraform --offline --out findings.json

# Stamp an explicit RFC 3339 UTC ingestion timestamp
koality-iac-scanner scan path/to/terraform --ingested-at 2026-12-28T12:00:00Z --out findings.json
```

`python -m iac_scanner.cli` accepts the exact same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean (no failing findings; `unknown` findings do not fail the gate) |
| `1` | One or more `fail` findings at/above gate |
| `2` | Usage error, invalid timestamp, missing path, traversal violation, pack checksum error, or malformed HCL/JSON |

## Envelope v0 Conformance

Schema: [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (Draft 2020-12, vendored verbatim from `Koality-Assured/koality-findings-normalizer@fb3e585`; see [`schemas/PROVENANCE.md`](schemas/PROVENANCE.md)).

- Top-level `pack` records `{name, version}` of the loaded rule pack.
- Top-level `ext_iac_pack_version` and per-finding `ext_iac_pack_version` mirror the pack version without affecting `finding_id` hashing.
- `finding_id` is SHA-256 over canonical JSON of `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)`.
- `evidence_hash` is SHA-256 of the cited snippet when provided, else canonical JSON of `(rule_id, location)`.
- `timestamps.ingested_at` defaults to the UTC epoch sentinel `1970-01-01T00:00:00Z` unless `--ingested-at` is explicitly passed.

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
pip-audit
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Terraform `.tf`/`.tf.json` parser, normalized `Resource` model, `Rule` protocol, empty checksum-verified pack, envelope v0 emitter, CLI, Dockerfile | **Implemented** |
| Slice 1 | Terraform rule pack v1 (40–60 stable `KIAC-` rules seeded from CIS AWS v3.0) | **Implemented (50/40–60; Checkov/Trivy cross-run pending)** |
| Slice 2 | CloudFormation YAML/JSON and Kubernetes manifest parsers | Planned |
| Slice 3 | Per-engagement policy YAML (severity overrides, exclusions, suppressions with expiry) | Planned |
| Slice 4 | Severity mapping and CIS compliance crosswalk catalog | Planned |
| Slice 5 | Independent rule-pack release packaging, CI replay determinism gate, and GHCR container release | Planned |

## Docker

```bash
docker build -t koality-iac-scanner:local .
docker run --rm --network none -v "$(pwd)/fixtures:/scan:ro" koality-iac-scanner:local scan /scan --offline
```

## Security

See [SECURITY.md](SECURITY.md). All test fixtures in this repository are synthetic and contain no credentials or real PII.

## License

MIT — see [LICENSE](LICENSE).
