"""Loader for the packaged Cloud requirement list."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from dataclasses import dataclass
from pathlib import Path

from .models import Provider

SUPPORTED_SCHEMA_VERSIONS = frozenset({1})
VALID_STATUSES = frozenset({"active", "retired"})

PROVIDER_KEYS: dict[Provider, str] = {
    Provider.AWS: "aws",
    Provider.AZURE: "azure",
    Provider.GCP: "gcp",
}

DEFAULT_LIST_PATH: Path = Path(
    str(importlib.resources.files("ada_cloud_audit") / "data" / "cloud_requirements.json")
)


class ListError(Exception):
    """The requirement list is missing, unreadable or unsupported."""


@dataclass(frozen=True)
class ListedRequirement:
    id: str
    provider: str
    section_id: str
    title: str
    status: str  # "active" or "retired" (the list's own vocabulary)
    retired_reason: str | None


@dataclass(frozen=True)
class RequirementList:
    schema_version: int
    profile_version: str
    sha256: str
    providers: dict[str, dict]
    sections: dict[str, str]
    requirements: tuple[ListedRequirement, ...]

    def for_provider(self, key: str) -> list[ListedRequirement]:
        """Requirements for a provider key, in numeric ID order."""
        items = [r for r in self.requirements if r.provider == key]
        return sorted(items, key=lambda r: _id_key(r.id))

    def display_name(self, key: str) -> str:
        return self.providers[key]["display_name"]


def _id_key(spec_id: str) -> tuple[int, ...]:
    return tuple(int(part) for part in spec_id.split("."))


def _normalised_sha256(raw: bytes) -> str:
    """SHA-256 over the bytes with CRLF and lone CR turned into LF.

    A checkout that converts line endings must record the same hash.
    """
    return hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest()


def load_requirement_list(path: Path | None = None) -> RequirementList:
    path = Path(path) if path is not None else DEFAULT_LIST_PATH
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ListError(f"Cannot read requirement list {path}: {exc}") from exc
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ListError(f"Requirement list {path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ListError(f"Requirement list {path} is not a JSON object")
    version = doc.get("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ListError(
            f"Unsupported requirement list schema_version {version!r} in {path}; "
            f"supported: {sorted(SUPPORTED_SCHEMA_VERSIONS)}"
        )
    try:
        requirements = tuple(
            ListedRequirement(
                id=r["id"],
                provider=r["provider"],
                section_id=r["section_id"],
                title=r["title"],
                status=r["status"],
                retired_reason=r.get("retired_reason"),
            )
            for r in doc["requirements"]
        )
        seen: set[tuple[str, str]] = set()
        for r in requirements:
            if r.status not in VALID_STATUSES:
                raise ListError(
                    f"Requirement list {path}: {r.provider} {r.id} has unknown status "
                    f"{r.status!r}; expected one of {sorted(VALID_STATUSES)}"
                )
            if (r.provider, r.id) in seen:
                raise ListError(f"Requirement list {path}: duplicate requirement {r.provider} {r.id}")
            seen.add((r.provider, r.id))
        return RequirementList(
            schema_version=version,
            profile_version=doc["profile_version"],
            sha256=_normalised_sha256(raw),
            providers=doc["providers"],
            sections=doc["sections"],
            requirements=requirements,
        )
    except (KeyError, TypeError) as exc:
        raise ListError(f"Requirement list {path} is malformed: missing or invalid {exc}") from exc
