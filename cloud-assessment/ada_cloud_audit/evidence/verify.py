"""Check a lab's results files: signature, requirement list and requirement IDs.

Needs no cloud credentials and imports no provider SDK.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ada_cloud_audit.evidence.signing import TrustedKey, VerificationError, verify_signature
from ada_cloud_audit.requirements_list import RequirementList

SUPPORTED_FORMAT_VERSIONS = frozenset({2})
ROLLUP_NAME = "rollup.json"


@dataclass
class FileOutcome:
    path: Path
    ok: bool
    reason: str | None
    doc: dict | None
    lab_name: str | None
    key_fingerprint: str | None = None  # of the trusted key that signed the file


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """``json.loads`` keeps the last of two equal keys; a reader may see the first."""
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError):  # for example a symlink loop
        return Path(os.path.abspath(path))


def _json_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.glob("*.json") if not p.is_dir())


def collect_run_files(
    paths: list[Path],
    skipped: list[Path] | None = None,
    warnings: list[str] | None = None,
) -> list[Path]:
    """Expand directories to their sorted ``*.json`` files (not ``rollup.json``).

    Explicit files are kept as given, so a missing one is reported by
    ``verify_file``. A file named twice is kept once. Directories are not
    searched recursively: ``skipped`` (if given) receives each directory's
    ``rollup.json``, and ``warnings`` a message for each subdirectory whose
    ``*.json`` files were not collected.
    """
    files: list[Path] = []
    seen: set[Path] = set()
    directories: list[Path] = []
    for path in paths:
        path = Path(path)
        if path.is_dir():
            directories.append(path)
            found = []
            for item in _json_files(path):
                if item.name != ROLLUP_NAME:
                    found.append(item)
                elif skipped is not None and item not in skipped:
                    skipped.append(item)
        else:
            found = [path]
        for item in found:
            resolved = _resolved(item)
            if resolved not in seen:
                seen.add(resolved)
                files.append(item)
    if warnings is not None:
        for directory in directories:
            for sub in sorted(directory.glob("*/")):
                unchecked = [
                    p for p in _json_files(sub)
                    if p.name != ROLLUP_NAME and _resolved(p) not in seen
                ]
                message = (
                    f"{sub} contains .json files that were not checked; "
                    "pass it as its own argument"
                )
                if unchecked and message not in warnings:
                    warnings.append(message)
    return files


def _fail(path: Path, reason: str, doc: dict | None = None) -> FileOutcome:
    return FileOutcome(path=path, ok=False, reason=reason, doc=doc, lab_name=None)


def _read(path: Path) -> dict | None:
    try:
        doc = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys
        )
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _id_sort_key(spec_id: str) -> tuple:
    # Numeric order without int(): isdigit() admits characters int() rejects,
    # and int() refuses very long digit strings.
    parts = spec_id.split(".")
    if all(p.isascii() and p.isdecimal() for p in parts):
        return (0, tuple((len(p.lstrip("0")), p.lstrip("0")) for p in parts), spec_id)
    return (1, (), spec_id)


def _fmt(ids) -> str:
    return "[" + ", ".join(sorted(ids, key=_id_sort_key)) + "]"


def _id_difference(doc: dict, metadata: dict, req_list: RequirementList) -> str | None:
    provider_key = metadata.get("provider_key")
    results = doc.get("results")
    if not isinstance(results, list):
        results = []
    expected = {r.id for r in req_list.for_provider(provider_key)} if isinstance(
        provider_key, str
    ) else set()
    ids = [e["spec_id"] for e in results if isinstance(e, dict) and isinstance(e.get("spec_id"), str)]
    no_id = len(results) - len(ids)
    counts = Counter(ids)
    missing = expected - counts.keys()
    extra = counts.keys() - expected
    duplicate = {i for i, n in counts.items() if n > 1}
    if not (missing or extra or duplicate or no_id):
        return None
    reason = (
        f"requirement IDs differ: missing {_fmt(missing)}, extra {_fmt(extra)}, "
        f"duplicate {_fmt(duplicate)}"
    )
    if no_id:
        reason += f", {no_id} result(s) with no spec_id"
    return reason


def verify_file(
    path: Path, trusted: dict[str, TrustedKey], req_list: RequirementList
) -> FileOutcome:
    doc = _read(path)
    if doc is None:
        return _fail(path, "unreadable")
    version = doc.get("format_version")
    if type(version) is not int or version not in SUPPORTED_FORMAT_VERSIONS:
        return _fail(path, "unsupported format_version", doc)
    try:
        key = verify_signature(doc, trusted)
    except VerificationError as exc:
        return _fail(path, exc.reason, doc)
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("list_sha256") != req_list.sha256:
        return _fail(path, "list mismatch", doc)
    difference = _id_difference(doc, metadata, req_list)
    if difference:
        return _fail(path, difference, doc)
    return FileOutcome(
        path=path, ok=True, reason=None, doc=doc, lab_name=key.lab_name,
        key_fingerprint=key.fingerprint,
    )
