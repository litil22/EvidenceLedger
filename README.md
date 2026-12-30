# EvidenceLedger

Local-first, dependency-free Python CLI and typed library for reproducible data provenance manifests. Record the precise bytes, source URL, licence and dates of explicitly enumerated files; make declared missing evidence visible instead of inventing values. EvidenceLedger verifies **local integrity**, not the truth, authenticity or licensing of a source. It never downloads data or sends requests.

## Quick start

Requires Python 3.10+. From a source checkout:

    python -m pip install .
    evidenceledger --help
    evidenceledger create --root examples/data --spec examples/spec.json --output example-manifest.json
    evidenceledger verify --root examples/data --manifest example-manifest.json --json

The worked example intentionally contains one available fictional CSV and one explicitly missing record, so both valid commands return exit code 3. Source URLs use reserved example.org and are illustrative only; no retrieval occurred. Remove the missing entry to get exit 0. The example file is synthetic and CC0-1.0; never mistake it for real market observations.

## Spec schema v1

An object with schema_version: 1 and entries: an array of 1–50,000 objects, each containing:
- path: NFC, root-relative portable POSIX path (forward slashes); no absolute path, parent traversal, control characters, duplicate or case-insensitive-colliding path, symlinks or directories.
- metadata: source_url (public HTTPS hostname, no credentials, query parameters or fragments), license (short identifier such as CC-BY-4.0 or public HTTPS URL), retrieved_date (YYYY-MM-DD for present records, null for missing), optional reference_date (YYYY-MM-DD or null).
- status: present (default) or missing.
- missing_reason: null for present, one of not_published, not_collected, source_unavailable, not_applicable for missing.
Unknown keys, duplicates and invalid dates are errors. Do not include keys, personal identifiers, internal hosts, confidential filenames, private source paths or other sensitive data. URLs with query data are deliberately unsupported; use a public landing page or versioned dataset URL without tokens. The validator cannot guarantee a filename, URL path or licence string is non-sensitive. Inspect manifests before sharing.

Create hashes regular files in 1 MiB chunks, sorts entries by path and serializes UTF-8 JSON with sorted keys, two-space indentation and final newline. No timestamps are generated at run time; identical inputs produce identical output. Present file records contain lowercase SHA-256 and integer byte length. A missing record has null digest and byte length, and no claimed retrieval date. An undeclared absent file causes create to fail; create never silently records missing. Existing output files are refused. CLI output to stdout by default can be redirected, but shell redirection can overwrite files, so use --output for safe exclusive output creation.

## Verification and exit codes

- **0** all declared files present and matching.
- **1** one or more verification failures: unexpected missing/present, content or length mismatch, unsafe file.
- **2** invalid manifest/spec, local I/O or usage error.
- **3** valid manifest with declared unavailable records; all other files verified. This is intentional incomplete evidence, not full success.

Verification emits per-file findings and optionally JSON; does not scan or enumerate unlisted files. Paths in reports are relative as declared. Metadata is preserved, not fetched or independently validated; a SHA-256 digest is not a signature, chain of custody or proof of publisher identity. Missing reasons are supplied by the operator. Byte integrity does not establish factual accuracy, data quality or permission to redistribute. Reference date can differ from retrieval date; no time-of-day or interval inference is performed.

### Python API

    from pathlib import Path
    from evidenceledger import (
        Metadata, SpecEntry, build_manifest, canonical_json, verify_manifest
    )

    metadata = Metadata("https://example.org/dataset", "CC-BY-4.0", "2026-01-01")
    ledger = build_manifest(Path("examples/data"), [SpecEntry("observations.csv", metadata)])
    print(canonical_json(ledger))
    print(verify_manifest(Path("examples/data"), ledger))

API records are immutable typed dataclasses. Functions raise LedgerError on malformed inputs/unsafe creation, verification returns findings. See tests for examples, missing statuses and edge cases.

## Scope and limitations

Trusted, stable local evidence directory only. Symlink checks and final no-follow support where available are defense-in-depth; do not operate in an adversary-controlled or concurrently mutating tree. A local process with equivalent privileges can alter data and manifests. No signatures, encryption, access control, background services, remote fetching, private dataset storage, recursive discovery, or cryptographic authenticity claims. See SECURITY.md.

## Development

    python -m pip install .
    python -m unittest discover -s tests -v

Runtime uses the standard library only. Build installs setuptools and wheel. MIT licensed code. Contributions welcome; see CONTRIBUTING.md.
