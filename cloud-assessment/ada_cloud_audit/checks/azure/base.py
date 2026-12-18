"""Base utilities for Azure checks: session abstraction, helpers."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from ada_cloud_audit.checks.base import make_result, unread_note, verdict_for
from ada_cloud_audit.models import RequirementResult, Verdict

logger = logging.getLogger(__name__)


@dataclass
class AzureSession:
    """Lightweight Azure session holding credentials and subscription ID."""

    credential: Any  # azure.identity.DefaultAzureCredential or similar
    subscription_id: str


def finding_result(spec_id: str, title: str, failing: list[str], unread: list[str], *,
                   fail_header: str, pass_evidence: str, unread_what: str) -> RequirementResult:
    """Result for a per-resource check: F on any failure, INC when only unread data remains, else P.

    Unread resources are named in the evidence and in ``details["unread"]``
    whether the verdict is F or INC (REQ-024).
    """
    verdict = verdict_for(failing, unread)
    if verdict == Verdict.PASS:
        return make_result(spec_id, title, "Azure", verdict, pass_evidence)
    if verdict == Verdict.FAIL:
        return make_result(spec_id, title, "Azure", verdict,
                           fail_header + "\n" + "\n".join(failing) + unread_note(unread),
                           {"failing": failing, "unread": unread})
    return make_result(spec_id, title, "Azure", verdict,
                       f"Could not read {unread_what}" + unread_note(unread),
                       {"unread": unread})
