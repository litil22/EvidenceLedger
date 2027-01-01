# Changelog

## Unreleased
- Report JSON integer conversion failures as LedgerError and CLI exit 2 instead of tracebacks; retain existing interpreter limits and no-clobber behavior.

## 0.1.0
- Deterministic SHA-256 and byte-size manifests with source URL, license and date metadata.
- Explicit missing records with null digest and reason; distinguish incomplete evidence from mismatch.
- CLI create and verify with JSON reports, no automatic networking; typed immutable Python API.
- Strict portable path and schema validation, content mutation check during hashing, no-clobber output.
- Synthetic worked example, documentation, and standard-library regression tests.
