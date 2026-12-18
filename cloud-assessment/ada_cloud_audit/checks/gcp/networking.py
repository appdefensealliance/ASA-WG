"""GCP Networking checks for ADA Cloud assessment.

Covers 5 requirements:
- 4.1.1: No HTTPS/SSL proxy LBs with weak cipher suites
- 4.2.1: No legacy networks exist
- 4.2.2: DNSSEC enabled for Cloud DNS
- 4.2.3: RSASHA1 not used for key-signing key in DNSSEC
- 4.2.4: RSASHA1 not used for zone-signing key in DNSSEC
"""

from __future__ import annotations

from ada_cloud_audit.checks.base import finding_result, make_result
from ada_cloud_audit.checks.gcp.base import GCPSession
from ada_cloud_audit.models import RequirementResult, Verdict


_WEAK_SUITES = frozenset({
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
})
_TLS_12_OR_HIGHER = frozenset({"TLS_1_2", "TLS_1_3"})


def _policy_key(url: str) -> str:
    """An SSL policy URL or self link reduced to its ``projects/...`` path, so
    the same policy compares equal across API versions and hosts."""
    return url.split("/projects/", 1)[-1] if "/projects/" in url else url


def _policy_problem(policy) -> str | None:
    """Why an SSL policy is not one the guide accepts (None when it is).

    Accepted: MODERN with minimum TLS 1.2 or higher; RESTRICTED; CUSTOM with
    none of the weak RSA suites enabled.
    """
    profile = str(policy.profile)
    if profile == "RESTRICTED":
        return None
    if profile == "MODERN":
        if str(policy.min_tls_version) in _TLS_12_OR_HIGHER:
            return None
        return f"profile MODERN with min TLS version {policy.min_tls_version} (needs TLS_1_2 or higher)"
    if profile == "CUSTOM":
        weak = sorted(_WEAK_SUITES & {str(f) for f in policy.enabled_features})
        if not weak:
            return None
        return "profile CUSTOM enables weak suites " + ", ".join(weak)
    return f"profile {profile} (only MODERN with TLS_1_2 or higher, RESTRICTED, or CUSTOM without weak suites are accepted)"


def check_ssl_policies(session: GCPSession) -> RequirementResult:
    """ADA 4.1.1: Ensure no HTTPS or SSL proxy load balancers permit SSL policies with weak cipher suites."""
    spec_id = "4.1.1"
    title = "Ensure no HTTPS or SSL proxy load balancers permit SSL policies with weak cipher suites"

    try:
        from google.cloud import compute_v1

        ssl_client = compute_v1.SslPoliciesClient(credentials=session.credentials)
        target_https_client = compute_v1.TargetHttpsProxiesClient(credentials=session.credentials)
        target_ssl_client = compute_v1.TargetSslProxiesClient(credentials=session.credentials)

        # SSL policies and HTTPS proxies exist at global and regional scope:
        # aggregated_list returns every scope, and a proxy's policy URL is
        # looked up among the policies of all scopes.
        ssl_policies = {}
        for _scope, scoped in ssl_client.aggregated_list(project=session.project_id):
            for policy in scoped.ssl_policies:
                ssl_policies[_policy_key(policy.self_link)] = policy

        proxies = [
            ("HTTPS", proxy)
            for _scope, scoped in target_https_client.aggregated_list(project=session.project_id)
            for proxy in scoped.target_https_proxies
        ]
        # Target SSL proxies are global only.
        proxies += [("SSL", proxy) for proxy in target_ssl_client.list(project=session.project_id)]

        if not proxies:
            return make_result(spec_id, title, "GCP", Verdict.PASS,
                             "No HTTPS or SSL proxy load balancers found")

        weak_proxies: list[str] = []
        unread: list[str] = []
        for kind, proxy in proxies:
            if not proxy.ssl_policy:
                weak_proxies.append(f"{kind} proxy '{proxy.name}' has no SSL policy (uses GCP default)")
                continue
            policy = ssl_policies.get(_policy_key(proxy.ssl_policy))
            if policy is None:
                unread.append(
                    f"{kind} proxy '{proxy.name}': SSL policy {proxy.ssl_policy} was not in the policy list"
                )
                continue
            problem = _policy_problem(policy)
            if problem:
                weak_proxies.append(f"{kind} proxy '{proxy.name}' uses SSL policy '{policy.name}' with {problem}")

        return finding_result(
            spec_id, title, "GCP", weak_proxies, unread,
            fail_evidence="Proxies with weak SSL policies:\n" + "\n".join(weak_proxies),
            pass_evidence=f"All {len(proxies)} proxies use accepted SSL policies",
            unread_what="the SSL policy of every HTTPS and SSL proxy",
            details={"total_proxies": len(proxies)}, failing_key="weak_proxies")
    except Exception as e:
        return make_result(spec_id, title, "GCP", Verdict.INCONCLUSIVE,
                         f"Error checking SSL policies: {e}")


def check_legacy_networks(session: GCPSession) -> RequirementResult:
    """ADA 4.2.1: Ensure legacy networks do not exist for older projects."""
    spec_id = "4.2.1"
    title = "Ensure legacy networks do not exist for older projects"

    try:
        from google.cloud import compute_v1

        client = compute_v1.NetworksClient(credentials=session.credentials)
        networks = list(client.list(project=session.project_id))

        if not networks:
            return make_result(spec_id, title, "GCP", Verdict.PASS,
                             "No VPC networks found")

        legacy_networks = []
        for network in networks:
            # Legacy networks don't have subnets and have IPv4Range set
            if hasattr(network, 'I_pv4_range') and network.I_pv4_range:
                legacy_networks.append(network.name)
            elif not network.subnetworks and not network.auto_create_subnetworks:
                # Another indicator of legacy network
                legacy_networks.append(network.name)

        if legacy_networks:
            return make_result(spec_id, title, "GCP", Verdict.FAIL,
                             f"Legacy networks found: {', '.join(legacy_networks)}",
                             {"legacy_networks": legacy_networks})
        return make_result(spec_id, title, "GCP", Verdict.PASS,
                         f"No legacy networks found. All {len(networks)} networks use VPC mode.",
                         {"network_count": len(networks)})
    except Exception as e:
        return make_result(spec_id, title, "GCP", Verdict.INCONCLUSIVE,
                         f"Error checking networks: {e}")


def _check_dns_zones(session: GCPSession):
    """Get all public managed DNS zones."""
    from google.cloud import dns

    client = dns.Client(project=session.project_id, credentials=session.credentials)
    zones = list(client.list_zones())
    # Filter to public zones only
    return [z for z in zones if z.dns_name and not getattr(z, 'visibility', None) == 'private']


def check_dnssec(session: GCPSession) -> RequirementResult:
    """ADA 4.2.2: Ensure DNSSEC is enabled for Cloud DNS."""
    spec_id = "4.2.2"
    title = "Ensure that DNSSEC is enabled for Cloud DNS"

    try:
        zones = _check_dns_zones(session)
        if not zones:
            return make_result(spec_id, title, "GCP", Verdict.PASS,
                             "No public Cloud DNS managed zones found")

        non_compliant = []
        compliant = []
        for zone in zones:
            dnssec_config = getattr(zone, 'dnssec_config', None)
            if dnssec_config and dnssec_config.get('state') == 'on':
                compliant.append(zone.name)
            else:
                non_compliant.append(f"{zone.name} (DNSSEC not enabled)")

        if non_compliant:
            return make_result(spec_id, title, "GCP", Verdict.FAIL,
                             "DNS zones without DNSSEC:\n" + "\n".join(non_compliant),
                             {"non_compliant": non_compliant, "compliant": compliant})
        return make_result(spec_id, title, "GCP", Verdict.PASS,
                         f"DNSSEC enabled for all {len(compliant)} public DNS zones",
                         {"compliant": compliant})
    except Exception as e:
        return make_result(spec_id, title, "GCP", Verdict.INCONCLUSIVE,
                         f"Error checking DNSSEC: {e}")


def _check_dnssec_algorithm(session: GCPSession, spec_id: str, title: str,
                            key_type: str) -> RequirementResult:
    """Common helper for DNSSEC algorithm checks."""
    try:
        zones = _check_dns_zones(session)
        if not zones:
            return make_result(spec_id, title, "GCP", Verdict.PASS,
                             "No public Cloud DNS managed zones found")

        non_compliant = []
        compliant = []
        for zone in zones:
            dnssec_config = getattr(zone, 'dnssec_config', None)
            if not dnssec_config or dnssec_config.get('state') != 'on':
                continue  # DNSSEC not enabled, checked by 4.2.2

            key_specs = dnssec_config.get('defaultKeySpecs', [])
            for spec in key_specs:
                if spec.get('keyType') == key_type:
                    algorithm = spec.get('algorithm', '')
                    if algorithm == 'RSASHA1':
                        non_compliant.append(
                            f"{zone.name} ({key_type} uses RSASHA1)"
                        )
                    else:
                        compliant.append(f"{zone.name} ({key_type}: {algorithm})")

        if non_compliant:
            return make_result(spec_id, title, "GCP", Verdict.FAIL,
                             f"Zones using RSASHA1 for {key_type}:\n" + "\n".join(non_compliant),
                             {"non_compliant": non_compliant, "compliant": compliant})
        return make_result(spec_id, title, "GCP", Verdict.PASS,
                         f"No zones use RSASHA1 for {key_type}",
                         {"compliant": compliant})
    except Exception as e:
        return make_result(spec_id, title, "GCP", Verdict.INCONCLUSIVE,
                         f"Error checking DNSSEC algorithms: {e}")


def check_dnssec_key_signing(session: GCPSession) -> RequirementResult:
    """ADA 4.2.3: Ensure RSASHA1 is not used for the key-signing key in Cloud DNS DNSSEC."""
    return _check_dnssec_algorithm(
        session,
        "4.2.3",
        "Ensure that RSASHA1 is not used for the key-signing key in Cloud DNS DNSSEC",
        "keySigning",
    )


def check_dnssec_zone_signing(session: GCPSession) -> RequirementResult:
    """ADA 4.2.4: Ensure RSASHA1 is not used for the zone-signing key in Cloud DNS DNSSEC."""
    return _check_dnssec_algorithm(
        session,
        "4.2.4",
        "Ensure that RSASHA1 is not used for the zone-signing key in Cloud DNS DNSSEC",
        "zoneSigning",
    )


