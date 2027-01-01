"""Typed, dependency-free local manifest API.

A manifest asserts local byte integrity and records supplied provenance. It
does not independently verify publisher identity, licence validity, or facts.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import unicodedata
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from typing import Any, Iterable, Literal, cast
from urllib.parse import urlsplit

Status = Literal["present", "missing"]
Result = Literal["verified", "expected_missing", "missing", "unexpected_present", "mismatch", "unsafe"]
MissingReason = Literal["not_published", "not_collected", "source_unavailable", "not_applicable"]
_REASONS = {"not_published", "not_collected", "source_unavailable", "not_applicable"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+ -]{0,79}\Z")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_RESERVED = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?\Z")
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 50_000
CHUNK_SIZE = 1024 * 1024


class LedgerError(ValueError):
    """Invalid input or unsafe local file operation."""


@dataclass(frozen=True)
class Metadata:
    source_url: str
    license: str
    retrieved_date: str | None
    reference_date: str | None = None


@dataclass(frozen=True)
class SpecEntry:
    path: str
    metadata: Metadata
    status: Status = "present"
    missing_reason: MissingReason | None = None


@dataclass(frozen=True)
class Entry:
    path: str
    metadata: Metadata
    status: Status
    sha256: str | None
    size_bytes: int | None
    missing_reason: MissingReason | None = None


@dataclass(frozen=True)
class Manifest:
    entries: tuple[Entry, ...]
    schema_version: int = 1
    hash_algorithm: str = "sha256"


@dataclass(frozen=True)
class Finding:
    path: str
    result: Result
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    expected_size: int | None = None
    actual_size: int | None = None


def _object(value: Any, keys: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict) or not keys <= value.keys() or value.keys() - keys - (optional or set()):
        raise LedgerError("invalid object fields")
    return value


def _path(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 500 or value != unicodedata.normalize("NFC", value):
        raise LedgerError("invalid relative path")
    if any(c in value for c in "\\:*?\"<>|") or any(unicodedata.category(c).startswith("C") for c in value):
        raise LedgerError("unsafe path character")
    for part in value.split("/"):
        if not part or part in {".", ".."} or part.endswith((" ", ".")) or _RESERVED.fullmatch(part):
            raise LedgerError("unsafe relative path component")
    return value


def _date(value: Any, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise LedgerError("dates must use YYYY-MM-DD")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise LedgerError("invalid calendar date") from None
    return value


def _url(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048 or any(c.isspace() or unicodedata.category(c).startswith("C") for c in value) or "\\" in value:
        raise LedgerError("invalid public source URL")
    try:
        u = urlsplit(value)
        # No embedded usernames, query tokens, fragments or local paths. The
        # operator must still check that a path does not contain private data.
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None or "?" in value or "#" in value or u.port not in (None, 443):
            raise LedgerError("use a public HTTPS source URL without credentials, query or fragment")
        if "." not in u.hostname or u.hostname.endswith((".local", ".localhost")):
            raise LedgerError("source must use a public hostname")
        try:
            ipaddress.ip_address(u.hostname)
        except ValueError:
            pass
        else:
            raise LedgerError("source must use a hostname, not an IP literal")
    except ValueError:
        raise LedgerError("invalid public source URL") from None
    return value


def _metadata(value: Any, status: Status) -> Metadata:
    d = _object(value, {"source_url", "license", "retrieved_date"}, {"reference_date"})
    lic = d["license"]
    if not isinstance(lic, str) or not (_LICENSE.fullmatch(lic) or lic.startswith("https://") and _url(lic)):
        raise LedgerError("license must be a short identifier or public HTTPS URL")
    retrieved = _date(d["retrieved_date"], optional=status == "missing")
    if status == "missing" and retrieved is not None:
        raise LedgerError("missing records must not claim a retrieval date")
    return Metadata(_url(d["source_url"]), lic, retrieved, _date(d.get("reference_date"), optional=True))


def _status(status: Any, reason: Any) -> tuple[Status, MissingReason | None]:
    if status == "present" and reason is None:
        return "present", None
    if status == "missing" and isinstance(reason, str) and reason in _REASONS:
        return "missing", cast(MissingReason, reason)
    raise LedgerError("present entries must not have a missing reason; missing entries require a supported reason")


def _unique(entries: Iterable[SpecEntry | Entry]) -> tuple[SpecEntry | Entry, ...]:
    ordered = tuple(sorted(entries, key=lambda e: e.path))
    if not ordered or len(ordered) > MAX_ENTRIES:
        raise LedgerError("manifest must contain 1–50000 entries")
    if len({e.path.casefold() for e in ordered}) != len(ordered):
        raise LedgerError("duplicate or case-insensitive colliding path")
    return ordered


def _spec(value: Any) -> SpecEntry:
    d = _object(value, {"path", "metadata"}, {"status", "missing_reason"})
    status, reason = _status(d.get("status", "present"), d.get("missing_reason"))
    return SpecEntry(_path(d["path"]), _metadata(d["metadata"], status), status, reason)


def _entry(value: Any) -> Entry:
    d = _object(value, {"path", "metadata", "status", "sha256", "size_bytes", "missing_reason"})
    status, reason = _status(d["status"], d["missing_reason"])
    digest, size = d["sha256"], d["size_bytes"]
    if status == "present":
        if not isinstance(digest, str) or not _SHA.fullmatch(digest) or type(size) is not int or size < 0:
            raise LedgerError("present entries require lowercase SHA256 and nonnegative integer size")
    elif digest is not None or size is not None:
        raise LedgerError("missing entries cannot have digest or size")
    return Entry(_path(d["path"]), _metadata(d["metadata"], status), status, digest, size, reason)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in pairs:
        if name in out:
            raise LedgerError("duplicate JSON key")
        out[name] = value
    return out


def _read_json(path: Path) -> Any:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise LedgerError("JSON exceeds size limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(LedgerError("non-finite JSON number")))
    except LedgerError:
        raise  # Preserve explicit schema, duplicate-key and size diagnostics.
    except (OSError, ValueError, RecursionError):
        # json.loads can raise a plain ValueError, e.g. for an integer whose
        # digit count exceeds Python's configured conversion limit.
        raise LedgerError("cannot read valid UTF-8 JSON") from None


def _version(v: Any) -> None:
    if type(v) is not int or v != 1:
        raise LedgerError("unsupported schema version")


def _array(value: Any) -> list[Any]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ENTRIES:
        raise LedgerError("entries must be a nonempty bounded array")
    return value


def load_spec(path: Path) -> tuple[SpecEntry, ...]:
    """Read and validate an explicit input spec."""
    d = _object(_read_json(path), {"schema_version", "entries"})
    _version(d["schema_version"])
    return cast(tuple[SpecEntry, ...], _unique(_spec(x) for x in _array(d["entries"])))


def load_manifest(path: Path) -> Manifest:
    """Read and validate a manifest, including all metadata and digests."""
    d = _object(_read_json(path), {"schema_version", "hash_algorithm", "entries"})
    _version(d["schema_version"])
    if d["hash_algorithm"] != "sha256":
        raise LedgerError("unsupported digest algorithm")
    return Manifest(cast(tuple[Entry, ...], _unique(_entry(x) for x in _array(d["entries"]))))


def _root(root: Path) -> Path:
    try:
        normalized = root.resolve(strict=True)
        if not normalized.is_dir():
            raise LedgerError("root must be a directory")
        return normalized
    except (OSError, RuntimeError):
        raise LedgerError("root unavailable") from None


def _local(root: Path, relative: str) -> Path | None:
    p = root
    parts = _path(relative).split("/")
    for index, part in enumerate(parts):
        p /= part
        try:
            mode = p.lstat().st_mode
        except FileNotFoundError:
            return None
        except OSError:
            raise LedgerError("path unavailable") from None
        if stat.S_ISLNK(mode):
            raise LedgerError("symlinks are not permitted")
        if index < len(parts) - 1 and not stat.S_ISDIR(mode):
            raise LedgerError("non-directory parent")
        if index == len(parts) - 1 and not stat.S_ISREG(mode):
            raise LedgerError("not a regular file")
    return p


def _digest(path: Path) -> tuple[str, int]:
    # No network; refuse a final symlink where O_NOFOLLOW exists. This local
    # tool assumes the evidence tree is not concurrently controlled by an adversary.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise LedgerError("not a regular file")
            digest = hashlib.sha256()
            total = 0
            for block in iter(lambda: stream.read(CHUNK_SIZE), b""):
                digest.update(block)
                total += len(block)
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino) or total != after.st_size:
                raise LedgerError("file changed while hashing")
            return digest.hexdigest(), total
    except OSError:
        raise LedgerError("cannot hash file") from None


def build_manifest(root: Path, entries: Iterable[SpecEntry]) -> Manifest:
    """Hash precisely enumerated local files, rejecting undeclared absences."""
    base = _root(root)
    specs = cast(tuple[SpecEntry, ...], _unique(_spec(asdict(x)) for x in entries))
    out: list[Entry] = []
    for spec in specs:
        try:
            p = _local(base, spec.path)
            if spec.status == "missing":
                if p is not None:
                    raise LedgerError("declared missing file actually exists")
                out.append(Entry(spec.path, spec.metadata, "missing", None, None, spec.missing_reason))
            else:
                if p is None:
                    raise LedgerError("required file missing")
                digest, size = _digest(p)
                out.append(Entry(spec.path, spec.metadata, "present", digest, size))
        except LedgerError as exc:
            raise LedgerError(f"{spec.path}: {exc}") from None
    return Manifest(tuple(out))


def _validate_manifest(manifest: Manifest) -> Manifest:
    _version(manifest.schema_version)
    if manifest.hash_algorithm != "sha256":
        raise LedgerError("unsupported digest algorithm")
    return Manifest(cast(tuple[Entry, ...], _unique(_entry(asdict(x)) for x in manifest.entries)))


def canonical_json(manifest: Manifest) -> str:
    """Stable sorted-key UTF-8 JSON with LF and a final newline."""
    validated = _validate_manifest(manifest)
    try:
        result = json.dumps(asdict(validated), sort_keys=True,
                            ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        encoded_size = len(result.encode("utf-8"))
    except ValueError:
        # Keep the typed API's error contract, without logging untrusted values
        # or changing interpreter-wide integer conversion limits.
        raise LedgerError("manifest cannot be encoded as UTF-8 JSON") from None
    if encoded_size > MAX_JSON_BYTES:
        raise LedgerError("manifest exceeds JSON size limit")
    return result


def verify_manifest(root: Path, manifest: Manifest) -> tuple[Finding, ...]:
    """Compare local files only; never contact declared URLs."""
    base = _root(root)
    checked = _validate_manifest(manifest)
    results: list[Finding] = []
    for entry in checked.entries:
        try:
            p = _local(base, entry.path)
            if p is None:
                result: Result = "expected_missing" if entry.status == "missing" else "missing"
                results.append(Finding(entry.path, result, entry.sha256, expected_size=entry.size_bytes))
                continue
            digest, size = _digest(p)
            result = ("unexpected_present" if entry.status == "missing" else
                      "verified" if digest == entry.sha256 and size == entry.size_bytes else "mismatch")
            results.append(Finding(entry.path, result, entry.sha256, digest, entry.size_bytes, size))
        except LedgerError:
            results.append(Finding(entry.path, "unsafe", entry.sha256, expected_size=entry.size_bytes))
    return tuple(results)
