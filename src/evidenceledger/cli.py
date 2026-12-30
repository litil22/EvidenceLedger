"""CLI entry point."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from . import __version__
from .core import LedgerError, build_manifest, canonical_json, load_manifest, load_spec, verify_manifest


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="evidenceledger", description="Create and verify local file provenance manifests without network requests.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="Hash files described by a JSON spec")
    create.add_argument("--root", type=Path, required=True, help="Evidence directory")
    create.add_argument("--spec", type=Path, required=True, help="Input JSON spec")
    create.add_argument("--output", type=Path, help="New output file (default stdout); existing files are not overwritten")
    verify = sub.add_parser("verify", help="Verify local files against a manifest")
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--json", action="store_true", help="Emit machine-readable findings")
    return p


def _write_new(path: Path, content: str) -> None:
    # Exclusive creation prevents accidental replacement of source evidence.
    # Remove a partially written output if a write error occurs.
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(content.encode("utf-8"))
    except OSError:
        if created:
            try:
                path.unlink()
            except OSError:
                pass
        raise LedgerError("cannot create new output file") from None


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "create":
            manifest = build_manifest(args.root, load_spec(args.spec))
            if args.output is not None:
                # The output must not turn an explicitly missing evidence path
                # into a present file, or overwrite another manifest.
                target = args.output.resolve()
                root = args.root.resolve()
                if any(target == (root / entry.path).resolve() for entry in manifest.entries):
                    raise LedgerError("output collides with an evidence path")
                _write_new(args.output, canonical_json(manifest))
            else:
                sys.stdout.write(canonical_json(manifest))
            return 3 if any(e.status == "missing" for e in manifest.entries) else 0
        findings = verify_manifest(args.root, load_manifest(args.manifest))
        if args.json:
            print(json.dumps({"findings": [asdict(x) for x in findings]}, sort_keys=True, ensure_ascii=False))
        else:
            for f in findings:
                print(f"{f.result:20} {f.path}")
        if any(f.result not in {"verified", "expected_missing"} for f in findings):
            return 1
        return 3 if any(f.result == "expected_missing" for f in findings) else 0
    except (LedgerError, OSError, RuntimeError):
        # Never print input URLs, absolute root paths, or untrusted JSON values.
        # LedgerError strings produced by validated relative paths are safe for
        # local logs, but the CLI keeps a generic message for public CI.
        print("evidenceledger: invalid input or unavailable local file (review paths, metadata and file status)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
