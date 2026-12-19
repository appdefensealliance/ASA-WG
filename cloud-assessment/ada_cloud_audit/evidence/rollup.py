"""Roll-up of verified runs and the scope manifest check.

A roll-up combines runs that ``verify`` accepted: one row per listed
requirement, one column per scope unit (an account, subscription or project).
"""

from __future__ import annotations

import csv
import io
import json
import os
import secrets
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path

from ada_cloud_audit import __version__
from ada_cloud_audit.evidence.verify import FileOutcome
from ada_cloud_audit.requirements_list import RequirementList

ROLLUP_FORMAT_VERSION = 1
ROLLUP_FILES = ("rollup.json", "rollup.csv")
COUNT_KEYS = ("P", "F", "NA", "INC", "manual", "retired")
MANIFEST_COLUMNS = ("provider", "scope_id")


class RollupError(Exception):
    """A verified run, or the scope manifest, can't be used."""


def _finished_at(path: Path, value: str) -> datetime:
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise RollupError(f"{path}: metadata.finished_at is not an ISO-8601 time: {value!r}") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _cell(path: Path, entry: object) -> tuple[str, str]:
    """(spec_id, by_scope value) for one result of a run."""
    status = entry.get("status") if isinstance(entry, dict) else None
    verdict = entry.get("verdict") if isinstance(entry, dict) else None
    if status == "automated" and verdict in ("P", "F", "NA", "INC"):
        return entry["spec_id"], verdict
    if status in ("manual", "retired"):
        return entry["spec_id"], status
    raise RollupError(f"{path}: a result has an unrecognised status or verdict")


class _Run:
    def __init__(self, outcome: FileOutcome, order: int):
        doc = outcome.doc
        metadata = doc["metadata"]
        scope = metadata.get("scope")
        scope_id = scope.get("scope_id") if isinstance(scope, dict) else None
        if not isinstance(scope_id, str) or not scope_id:
            raise RollupError(f"{outcome.path}: the run has no metadata.scope.scope_id")
        finished = metadata.get("finished_at")
        if not isinstance(finished, str):
            raise RollupError(f"{outcome.path}: the run has no metadata.finished_at")
        self.outcome = outcome
        self.order = order
        self.file = str(outcome.path)
        self.provider = metadata["provider_key"]
        self.scope_id = scope_id
        self.finished_at = finished
        self.moment = _finished_at(outcome.path, finished)
        self.cells = dict(_cell(outcome.path, e) for e in doc["results"])
        self.lab_name = outcome.lab_name
        self.run_lab = metadata.get("lab_name")
        tool_version = metadata.get("tool_version")
        self.tool_version = tool_version if isinstance(tool_version, str) else None
        self.key_fingerprint = outcome.key_fingerprint


def build_rollup(outcomes: list[FileOutcome], req_list: RequirementList) -> dict:
    """Combine verified runs. Raises ``RollupError`` for a run that can't be placed."""
    provider_order = list(req_list.providers)
    runs = [_Run(o, i) for i, o in enumerate(outcomes)]
    for run in runs:
        if run.provider not in provider_order:
            raise RollupError(f"{run.file}: unknown provider {run.provider!r}")

    warnings: list[str] = []
    for run in runs:
        if not run.run_lab:
            warnings.append(f"{run.file}: run has no lab_name; attributed to {run.lab_name}")
        elif run.run_lab != run.lab_name:
            warnings.append(
                f"{run.file}: run says lab_name {run.run_lab!r} but is signed by "
                f"{run.lab_name!r}; attributed to {run.lab_name}"
            )

    groups: dict[tuple[str, str], list[_Run]] = {}
    for run in runs:
        groups.setdefault((run.provider, run.scope_id), []).append(run)
    kept: list[_Run] = []
    superseded: list[dict] = []
    for group in groups.values():
        # Latest finish wins; on equal times the later file in collection order.
        winner = max(group, key=lambda r: (r.moment, r.order))
        kept.append(winner)
        for run in group:
            if run is winner:
                continue
            superseded.append({
                "file": run.file,
                "superseded_by": winner.file,
                "tool_version": run.tool_version,
                "key_fingerprint": run.key_fingerprint,
            })
            if run.moment == winner.moment:
                warnings.append(
                    f"{run.file} and {winner.file} both finished at {winner.finished_at} for "
                    f"{run.provider}:{run.scope_id}; using {winner.file}"
                )
    superseded.sort(key=lambda s: [r.order for r in runs if r.file == s["file"]][0])
    kept.sort(key=lambda r: (provider_order.index(r.provider), r.scope_id))

    requirements = []
    for provider in provider_order:
        provider_runs = [r for r in kept if r.provider == provider]
        if not provider_runs:
            continue
        for listed in req_list.for_provider(provider):
            by_scope = {r.scope_id: r.cells[listed.id] for r in provider_runs}
            values = by_scope.values()
            if listed.status == "retired":
                overall = "retired"
            elif "F" in values:
                overall = "fail"
            elif any(v not in ("P", "NA") for v in values):
                overall = "incomplete"
            else:
                overall = "no_failures_found"
            requirements.append({
                "provider": provider,
                "id": listed.id,
                "title": listed.title,
                "by_scope": by_scope,
                "overall": overall,
            })

    scope_counts = []
    for run in kept:
        counts = dict.fromkeys(COUNT_KEYS, 0)
        for value in run.cells.values():
            counts[value] += 1
        scope_counts.append({"provider": run.provider, "scope_id": run.scope_id, **counts})

    return {
        "rollup_format_version": ROLLUP_FORMAT_VERSION,
        "tool_version": __version__,
        "profile_version": req_list.profile_version,
        "list_sha256": req_list.sha256,
        "runs": [
            {
                "file": r.file,
                "provider": r.provider,
                "scope_id": r.scope_id,
                "lab_name": r.lab_name,
                "finished_at": r.finished_at,
                "tool_version": r.tool_version,
                "key_fingerprint": r.key_fingerprint,
            }
            for r in kept
        ],
        "superseded": superseded,
        "warnings": warnings,
        "requirements": requirements,
        "scope_counts": scope_counts,
    }


def rollup_csv_rows(rollup: dict) -> list[list[str]]:
    """Header ``provider,id,title,overall,<provider>:<scope_id>...`` and one row per requirement."""
    units = [(r["provider"], r["scope_id"]) for r in rollup["runs"]]
    rows = [["provider", "id", "title", "overall", *(f"{p}:{s}" for p, s in units)]]
    for req in rollup["requirements"]:
        cells = [
            req["by_scope"][scope_id] if provider == req["provider"] else ""
            for provider, scope_id in units
        ]
        rows.append([req["provider"], req["id"], req["title"], req["overall"], *cells])
    return rows


def _spare_name(out_dir: Path, name: str) -> Path:
    return out_dir / f".{name}.{secrets.token_hex(6)}.tmp"


def _write_temporary(out_dir: Path, name: str, text: str, newline: str | None) -> Path:
    path = _spare_name(out_dir, name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o666)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as f:
            f.write(text)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def write_rollup(rollup: dict, out_dir: Path) -> None:
    """Write ``rollup.csv`` and ``rollup.json`` in ``out_dir``: both, or neither.

    Each file is written under a temporary name and then moved into place,
    with any earlier file kept aside until both are in. On failure (for
    example a spreadsheet holding ``rollup.csv`` open) the earlier files are
    put back, the temporary files removed, and ``RollupError`` raised.
    """
    out_dir = Path(out_dir)
    if out_dir.exists() and not out_dir.is_dir():
        raise RollupError(f"could not write the roll-up: {out_dir} is not a directory")
    buffer = io.StringIO()
    csv.writer(buffer).writerows(rollup_csv_rows(rollup))
    contents = {  # name -> (text, newline)
        "rollup.csv": (buffer.getvalue(), ""),
        "rollup.json": (json.dumps(rollup, indent=2, ensure_ascii=False), None),
    }
    staged: dict[str, Path] = {}
    moved: list[tuple[Path, Path | None]] = []  # (file, its earlier version set aside)
    target = out_dir
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, (text, newline) in contents.items():
            staged[name] = _write_temporary(out_dir, name, text, newline)
        for name in contents:
            target = out_dir / name
            earlier = None
            if target.is_symlink() or target.is_file():
                earlier = _spare_name(out_dir, name)
                os.replace(target, earlier)
            moved.append((target, earlier))
            os.replace(staged[name], target)
            del staged[name]
    except OSError as exc:
        for path in staged.values():
            with suppress(OSError):
                path.unlink()
        for path, earlier in reversed(moved):
            with suppress(OSError):
                if earlier is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(earlier, path)
        detail = exc.strerror or type(exc).__name__
        raise RollupError(f"could not write the roll-up: {target}: {detail}") from None
    for _, earlier in moved:
        if earlier is not None:
            with suppress(OSError):
                earlier.unlink()


def _read_manifest(path: Path) -> list[tuple[str, str]]:
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            header = [(name or "").strip() for name in reader.fieldnames or []]
            if not all(col in header for col in MANIFEST_COLUMNS):
                raise RollupError(
                    f"scope manifest {path}: the header needs the columns "
                    f"'provider' and 'scope_id'"
                )
            reader.fieldnames = header
            units: list[tuple[str, str]] = []
            for row in reader:
                provider = (row["provider"] or "").strip().lower()
                scope_id = (row["scope_id"] or "").strip()
                if not provider or not scope_id:
                    raise RollupError(
                        f"scope manifest {path}: line {reader.line_num} needs both "
                        f"provider and scope_id"
                    )
                if (provider, scope_id) not in units:
                    units.append((provider, scope_id))
            return units
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise RollupError(f"scope manifest {path}: cannot read ({detail})") from None


def check_manifest(rollup: dict, manifest_path: Path) -> tuple[list[str], list[str]]:
    """(missing, unexpected) scope units as ``provider:scope_id``."""
    wanted = _read_manifest(Path(manifest_path))
    have = [(r["provider"], r["scope_id"]) for r in rollup["runs"]]
    missing = [f"{p}:{s}" for p, s in wanted if (p, s) not in have]
    unexpected = [f"{p}:{s}" for p, s in have if (p, s) not in wanted]
    return missing, unexpected
