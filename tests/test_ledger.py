import contextlib
import hashlib
import io
import json
import tempfile
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from evidenceledger import (Entry, LedgerError, Manifest, Metadata, SpecEntry,
                            build_manifest, canonical_json, load_manifest,
                            load_spec, verify_manifest)
from evidenceledger.cli import main

META = Metadata("https://example.org/dataset", "CC-BY-4.0", "2026-01-01", "2025-12-31")
ABSENT = Metadata("https://example.org/archive", "CC-BY-4.0", None, "2025-12-31")


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "a.csv").write_bytes(b"a,b\n1,2\n")
        (self.root / "empty.csv").touch()

    def build(self, *entries):
        return build_manifest(self.root, entries or [SpecEntry("a.csv", META)])

    def spec_json(self, data):
        path = self.root / "spec.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_hash_and_roundtrip(self):
        manifest = self.build(SpecEntry("empty.csv", META), SpecEntry("a.csv", META))
        self.assertEqual(manifest.entries[0].sha256, hashlib.sha256(b"a,b\n1,2\n").hexdigest())
        self.assertEqual(manifest.entries[1].size_bytes, 0)
        self.assertEqual(canonical_json(manifest), canonical_json(self.build(*reversed([SpecEntry("empty.csv", META), SpecEntry("a.csv", META)]))))
        p = self.root / "manifest.json"
        p.write_text(canonical_json(manifest), encoding="utf-8")
        self.assertEqual(load_manifest(p), manifest)
        self.assertEqual([x.result for x in verify_manifest(self.root, manifest)], ["verified", "verified"])

    def test_tamper_and_missing_distinct(self):
        manifest = self.build(SpecEntry("a.csv", META), SpecEntry("empty.csv", META))
        (self.root / "a.csv").write_bytes(b"a,b\n9,2\n")
        (self.root / "empty.csv").unlink()
        self.assertEqual([x.result for x in verify_manifest(self.root, manifest)], ["mismatch", "missing"])

    def test_explicit_missing_and_unexpected_present(self):
        manifest = self.build(SpecEntry("not.csv", ABSENT, "missing", "not_published"))
        self.assertIsNone(manifest.entries[0].sha256)
        self.assertIsNone(manifest.entries[0].size_bytes)
        self.assertEqual(verify_manifest(self.root, manifest)[0].result, "expected_missing")
        (self.root / "not.csv").touch()
        self.assertEqual(verify_manifest(self.root, manifest)[0].result, "unexpected_present")
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("not.csv", ABSENT, "missing", "not_published"))

    def test_undeclared_absence(self):
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("missing.csv", META))

    def test_missing_status_metadata_truthfulness(self):
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("x.csv", META, "missing", "not_published"))
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("a.csv", ABSENT))
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("x.csv", ABSENT, "missing"))

    def test_bad_paths(self):
        for bad in ("/etc/passwd", "../a.csv", "sub/../a", "C:/x", "sub\\x", "a//b", "./a", "x\n.csv", "CON.csv", "bad."):
            with self.subTest(path=bad), self.assertRaises(LedgerError):
                self.build(SpecEntry(bad, META))

    def test_duplicate_casefold(self):
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("a.csv", META), SpecEntry("A.csv", META))

    def test_symlinks(self):
        link = self.root / "link"
        try:
            link.symlink_to(self.root / "a.csv")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("link", META))
        (self.root / "dir").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(LedgerError):
            self.build(SpecEntry("dir/a.csv", META))
        manifest = self.build()
        (self.root / "a.csv").unlink()
        (self.root / "a.csv").symlink_to(self.root / "empty.csv")
        self.assertEqual(verify_manifest(self.root, manifest)[0].result, "unsafe")

    def test_directory_and_non_directory_parent(self):
        (self.root / "d").mkdir()
        for name in ("d", "a.csv/file"):
            with self.assertRaises(LedgerError):
                self.build(SpecEntry(name, META))

    def test_metadata_rejects_credentials_query_bad_date(self):
        for url in ("http://example.org/x", "https://user:secret@example.org/x", "https://example.org/x?token=secret", "https://example.org/x#x", "https://127.0.0.1/x", "https://localhost/x"):
            with self.subTest(url=url), self.assertRaises(LedgerError):
                self.build(SpecEntry("a.csv", replace(META, source_url=url)))
        for bad in ("2026-02-30", "2026-1-1", "yesterday"):
            with self.assertRaises(LedgerError):
                self.build(SpecEntry("a.csv", replace(META, retrieved_date=bad)))

    def test_schema_strictness(self):
        p = self.root / "bad.json"
        for text in ('{"schema_version":1,"schema_version":1,"entries":[]}', '{"schema_version":true,"entries":[]}', '{"schema_version":1,"entries":[]}', '{"schema_version":1,"entries":NaN}'):
            p.write_text(text, encoding="utf-8")
            with self.assertRaises(LedgerError):
                load_spec(p)
        value = json.loads(canonical_json(self.build()))
        value["entries"][0]["size_bytes"] = True
        p.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(LedgerError):
            load_manifest(p)

    def test_overlong_json_integer_uses_ledger_error_and_cli_exit_two(self):
        limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
        if not 0 < limit < 100_000:
            self.skipTest("Python integer conversion limit unavailable")
        digits = "1" * (limit + 1)
        path = self.root / "bad.json"
        path.write_text('{"schema_version":' + digits + ',"entries":[]}', encoding="utf-8")
        with self.assertRaises(LedgerError):
            load_spec(path)
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(main(["create", "--root", str(self.root), "--spec", str(path)]), 2)
        self.assertNotIn(digits, stderr.getvalue())
        data = json.loads(canonical_json(self.build()))
        data["entries"][0]["size_bytes"] = "LONG_INT"
        path.write_text(json.dumps(data).replace('"LONG_INT"', digits), encoding="utf-8")
        with self.assertRaises(LedgerError):
            load_manifest(path)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["verify", "--root", str(self.root), "--manifest", str(path)]), 2)

    def test_unserializable_integer_uses_ledger_error(self):
        limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
        if not 0 < limit < 100_000:
            self.skipTest("Python integer conversion limit unavailable")
        manifest = self.build()
        oversized = replace(manifest.entries[0], size_bytes=10 ** limit)
        with self.assertRaises(LedgerError):
            canonical_json(Manifest((oversized,)))

    def test_no_network_used(self):
        with patch("socket.socket", side_effect=AssertionError("network forbidden")):
            self.assertEqual(verify_manifest(self.root, self.build())[0].result, "verified")

    def test_cli_exit_codes_and_no_clobber(self):
        spec = self.spec_json({"schema_version":1, "entries":[{"path":"a.csv","metadata":META.__dict__}]})
        dst = self.root / "out.json"
        args = ["create","--root",str(self.root),"--spec",str(spec),"--output",str(dst)]
        self.assertEqual(main(args),0)
        saved = dst.read_bytes()
        self.assertEqual(main(args),2)
        self.assertEqual(dst.read_bytes(),saved)
        with patch("builtins.print"):
            self.assertEqual(main(["verify","--root",str(self.root),"--manifest",str(dst),"--json"]),0)
            (self.root/"a.csv").write_bytes(b"changed")
            self.assertEqual(main(["verify","--root",str(self.root),"--manifest",str(dst)]),1)

    def test_cli_missing_exit_and_collision(self):
        spec = self.spec_json({"schema_version":1, "entries":[{"path":"absent.csv","metadata":ABSENT.__dict__,"status":"missing","missing_reason":"not_collected"}]})
        dst = self.root / "out.json"
        args = ["create","--root",str(self.root),"--spec",str(spec),"--output"]
        self.assertEqual(main(args+[str(self.root/"absent.csv")]),2)
        self.assertEqual(main(args+[str(dst)]),3)
        with patch("builtins.print"):
            self.assertEqual(main(["verify","--root",str(self.root),"--manifest",str(dst)]),3)

if __name__ == "__main__":
    unittest.main()
