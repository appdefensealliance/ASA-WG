"""Azure identity checks for ADA Cloud assessment (Azure Resource Manager role checks).

Covers requirements:
- 2.11.4: No custom subscription administrator roles
- 2.11.7: User Access Administrator role restricted
- 2.11.10: Two to three subscription Owners
- 2.18.2: Non-privileged role assignments reviewed

The other Microsoft Entra ID requirements (2.4.1, 2.4.3-2.4.4, 2.7.4, 2.8.1,
2.9.2, 2.10.2, 2.10.4-2.10.5, 2.11.2-2.11.3, 2.11.6, 2.11.8-2.11.9, 2.13.1,
2.14.1-2.14.4, 2.14.8, 2.17.1) are manual for now: their Microsoft Graph calls
never worked, so those checks were removed pending a rewrite that is verified
against a live subscription.
"""

from __future__ import annotations

from ada_cloud_audit.checks.base import make_result
from ada_cloud_audit.checks.azure.base import AzureSession
from ada_cloud_audit.models import RequirementResult, Verdict


def check_no_custom_sub_admin_roles(session: AzureSession) -> RequirementResult:
    """ADA 2.11.4: Ensure That No Custom Subscription Administrator Roles Exist."""
    spec_id = "2.11.4"
    title = "Ensure That No Custom Subscription Administrator Roles Exist"
    try:
        from azure.mgmt.authorization import AuthorizationManagementClient

        auth_client = AuthorizationManagementClient(
            session.credential, session.subscription_id
        )

        # List custom role definitions scoped to this subscription
        scope = f"/subscriptions/{session.subscription_id}"
        role_defs = list(auth_client.role_definitions.list(scope))

        # Filter to custom roles that have subscription-wide admin-like permissions
        # (actions containing "*" at subscription scope)
        ADMIN_ACTIONS = {"*"}
        custom_admin_roles = []
        for rd in role_defs:
            if getattr(rd, "role_type", "") != "CustomRole":
                continue
            for perm in (rd.permissions or []):
                actions = set(getattr(perm, "actions", []) or [])
                if actions & ADMIN_ACTIONS:
                    custom_admin_roles.append(
                        f"  - {rd.role_name} (id: {rd.name})"
                    )
                    break

        if custom_admin_roles:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                f"Found {len(custom_admin_roles)} custom subscription admin role(s):\n"
                + "\n".join(custom_admin_roles))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
            "No custom subscription administrator roles found")
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_user_access_admin_restricted(session: AzureSession) -> RequirementResult:
    """ADA 2.11.7: Ensure the User Access Administrator role is restricted."""
    spec_id = "2.11.7"
    title = "Ensure the User Access Administrator role is restricted"
    try:
        from azure.mgmt.authorization import AuthorizationManagementClient

        auth_client = AuthorizationManagementClient(
            session.credential, session.subscription_id
        )

        scope = f"/subscriptions/{session.subscription_id}"

        # The "User Access Administrator" built-in role ID
        UAA_ROLE_ID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"

        assignments = list(auth_client.role_assignments.list_for_scope(scope))
        uaa_assignments = []
        for ra in assignments:
            role_def_id = getattr(ra, "role_definition_id", "") or ""
            if UAA_ROLE_ID in role_def_id:
                principal_id = getattr(ra, "principal_id", "N/A")
                principal_type = getattr(ra, "principal_type", "N/A")
                uaa_assignments.append(
                    f"  - Principal: {principal_id} (type: {principal_type})"
                )

        if not uaa_assignments:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                "No User Access Administrator role assignments found at subscription scope")

        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE,
            f"Found {len(uaa_assignments)} User Access Administrator assignment(s) -- "
            f"review for appropriateness:\n" + "\n".join(uaa_assignments))
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_subscription_owners_count(session: AzureSession) -> RequirementResult:
    """ADA 2.11.10: Ensure there are between 2 and 3 subscription Owners."""
    spec_id = "2.11.10"
    title = "Ensure there are between 2 and 3 subscription Owners"
    try:
        from azure.mgmt.authorization import AuthorizationManagementClient

        auth_client = AuthorizationManagementClient(
            session.credential, session.subscription_id
        )

        scope = f"/subscriptions/{session.subscription_id}"

        # Built-in "Owner" role definition ID
        OWNER_ROLE_ID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"

        assignments = list(auth_client.role_assignments.list_for_scope(scope))
        owner_assignments = []
        for ra in assignments:
            role_def_id = getattr(ra, "role_definition_id", "") or ""
            if OWNER_ROLE_ID in role_def_id:
                principal_id = getattr(ra, "principal_id", "N/A")
                principal_type = getattr(ra, "principal_type", "N/A")
                owner_assignments.append(
                    f"  - Principal: {principal_id} (type: {principal_type})"
                )

        count = len(owner_assignments)
        if count < 2:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                f"Only {count} subscription Owner(s) found (minimum 2 required):\n"
                + "\n".join(owner_assignments))
        if count > 3:
            return make_result(spec_id, title, "Azure", Verdict.FAIL,
                f"Found {count} subscription Owner(s) (maximum 3 recommended):\n"
                + "\n".join(owner_assignments))
        return make_result(spec_id, title, "Azure", Verdict.PASS,
            f"Found {count} subscription Owner(s) (within 2-3 range):\n"
            + "\n".join(owner_assignments))
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")


def check_non_privileged_role_assignments(session: AzureSession) -> RequirementResult:
    """ADA 2.18.2: Ensure non-privileged role assignments are reviewed."""
    spec_id = "2.18.2"
    title = "Ensure non-privileged role assignments are reviewed"
    try:
        from azure.mgmt.authorization import AuthorizationManagementClient

        auth_client = AuthorizationManagementClient(
            session.credential, session.subscription_id
        )

        scope = f"/subscriptions/{session.subscription_id}"
        assignments = list(auth_client.role_assignments.list_for_scope(scope))

        # Built-in high-privilege role IDs to exclude
        HIGH_PRIV_ROLE_IDS = {
            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",  # Owner
            "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",  # User Access Administrator
            "b24988ac-6180-42a0-ab88-20f7382dd24c",  # Contributor
        }

        non_priv = []
        for ra in assignments:
            role_def_id = getattr(ra, "role_definition_id", "") or ""
            # Extract the GUID from the full resource ID
            role_guid = role_def_id.rsplit("/", 1)[-1] if "/" in role_def_id else role_def_id
            if role_guid not in HIGH_PRIV_ROLE_IDS:
                principal_id = getattr(ra, "principal_id", "N/A")
                principal_type = getattr(ra, "principal_type", "N/A")
                non_priv.append(
                    f"  - Principal: {principal_id} (type: {principal_type}), "
                    f"role: {role_guid}"
                )

        if not non_priv:
            return make_result(spec_id, title, "Azure", Verdict.PASS,
                "No non-privileged role assignments found at subscription scope")

        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE,
            f"Found {len(non_priv)} non-privileged role assignment(s) at subscription "
            f"scope -- review for appropriateness:\n"
            + "\n".join(non_priv[:50])
            + ("\n  ... (truncated)" if len(non_priv) > 50 else ""))
    except Exception as e:
        return make_result(spec_id, title, "Azure", Verdict.INCONCLUSIVE, f"Error: {e}")
