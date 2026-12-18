"""Coverage of the published requirement list by each provider's checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ada_cloud_audit.requirements_list import RequirementList

REGISTRY_AVAILABLE = "available"
REGISTRY_UNAVAILABLE = "registry unavailable"
REGISTRY_UNSUPPORTED = "not supported by this tool"

_Registries = dict[str, dict[str, Callable]]


@dataclass
class ProviderCoverage:
    key: str
    display_name: str
    active: int
    automated: int
    manual: int
    retired: int
    parked: int
    registry: str


@dataclass
class CoverageReport:
    providers: list[ProviderCoverage]
    warnings: list[str]


def registry_errors(
    req_list: RequirementList, registries: _Registries, parked: _Registries
) -> list[str]:
    """Registry or parked entries whose ID is not listed for that provider."""
    errors: list[str] = []
    for kind, table in (("registered", registries), ("parked", parked)):
        for key in sorted(table):
            listed = {r.id for r in req_list.for_provider(key)}
            for spec_id in sorted(table[key], key=_id_sort_key):
                if spec_id in listed:
                    continue
                others = sorted(
                    r.provider for r in req_list.requirements if r.id == spec_id
                )
                if others:
                    errors.append(
                        f"{key} {spec_id}: {kind} check is listed under "
                        f"{', '.join(others)}, not {key}"
                    )
                else:
                    errors.append(
                        f"{key} {spec_id}: {kind} check has no requirement in the list"
                    )
    return errors


def build_coverage(
    req_list: RequirementList,
    registries: _Registries,
    parked: _Registries,
    available: set[str],
) -> CoverageReport:
    rows: list[ProviderCoverage] = []
    warnings: list[str] = []
    for key in req_list.providers:
        reqs = req_list.for_provider(key)
        active = {r.id for r in reqs if r.status == "active"}
        retired = {r.id for r in reqs if r.status == "retired"}
        registered = registries.get(key, {}) if key in available else {}
        parked_ids = set(parked.get(key, {}))
        automated = len(active & set(registered))
        if key in available:
            registry = REGISTRY_AVAILABLE
        elif key in ("aws", "azure", "gcp"):
            registry = REGISTRY_UNAVAILABLE
        else:
            registry = REGISTRY_UNSUPPORTED
        rows.append(
            ProviderCoverage(
                key=key,
                display_name=req_list.display_name(key),
                active=len(active),
                automated=automated,
                manual=len(active) - automated,
                retired=len(retired),
                parked=len(parked_ids),
                registry=registry,
            )
        )
        for spec_id in sorted(retired & set(registered), key=_id_sort_key):
            warnings.append(f"{key} {spec_id}: check registered on a retired requirement")
        for spec_id in sorted(active & parked_ids, key=_id_sort_key):
            warnings.append(f"{key} {spec_id}: parked check's requirement is active again")
    return CoverageReport(providers=rows, warnings=warnings)


def format_coverage(report: CoverageReport) -> str:
    lines = [
        "| Provider | Active | Automated | Manual | Retired | Parked | Registry |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in report.providers:
        # No registry means the split is unknown, not zero automated.
        automated, manual = (
            (str(p.automated), str(p.manual)) if p.registry == REGISTRY_AVAILABLE else ("—", "—")
        )
        lines.append(
            f"| {p.display_name} | {p.active} | {automated} | {manual} "
            f"| {p.retired} | {p.parked} | {p.registry} |"
        )
    if report.warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"- {w}" for w in report.warnings)
    return "\n".join(lines)


def current_registries() -> tuple[_Registries, _Registries, set[str]]:
    """Live registries, parked checks and available providers, by list key."""
    from ada_cloud_audit.checks.registry import (
        PARKED_CHECKS,
        PROVIDER_REGISTRIES,
        registry_available,
    )
    from ada_cloud_audit.requirements_list import PROVIDER_KEYS

    registries = {PROVIDER_KEYS[p]: dict(r) for p, r in PROVIDER_REGISTRIES.items() if p in PROVIDER_KEYS}
    parked = {PROVIDER_KEYS[p]: dict(r) for p, r in PARKED_CHECKS.items() if p in PROVIDER_KEYS}
    available = {key for p, key in PROVIDER_KEYS.items() if registry_available(p)}
    return registries, parked, available


def _id_sort_key(spec_id: str) -> tuple:
    try:
        return tuple(int(part) for part in spec_id.split("."))
    except ValueError:
        return (10**9, spec_id)
