# Cloud App and Config Profile — Azure Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[1 Compute](#1-compute)

[1.1 Establish and Maintain a Software Inventory](#11-establish-and-maintain-a-software-inventory)

[1.1.1 REMOVED — Not in CIS Azure Foundations v5.0.0 L1](#111-removed--not-in-cis-azure-foundations-v500-l1)

[1.1.2 Ensure Virtual Machines Are Utilizing Managed Disks](#112-ensure-virtual-machines-are-utilizing-managed-disks)

[1.1.3 Ensure Only Approved Extensions Are Installed on Virtual Machines](#113-ensure-only-approved-extensions-are-installed-on-virtual-machines)

[1.2 Ensure Authorized Software is Currently Supported](#12-ensure-authorized-software-is-currently-supported)

[1.2.2 Ensure that all Azure Functions are configured to use a current (not deprecated) runtime](#122-ensure-that-all-azure-functions-are-configured-to-use-a-current-not-deprecated-runtime)

[1.2.3 Ensure That 'PHP version' is the Latest, If Used to Run the Web App](#123-ensure-that-php-version-is-the-latest-if-used-to-run-the-web-app)

[1.2.4 Ensure that 'Python version' is the Latest Stable Version, if Used to Run the Web App](#124-ensure-that-python-version-is-the-latest-stable-version-if-used-to-run-the-web-app)

[1.2.5 Ensure that 'Java version' is the latest, if used to run the Web App](#125-ensure-that-java-version-is-the-latest-if-used-to-run-the-web-app)

[1.2.6 Ensure that 'HTTP Version' is the Latest, if Used to Run the Web App](#126-ensure-that-http-version-is-the-latest-if-used-to-run-the-web-app)

[1.3 Encrypt Confidential Data in Transit](#13-encrypt-confidential-data-in-transit)

[1.3.1 Ensure Web App Redirects All HTTP traffic to HTTPS in Azure App Service](#131-ensure-web-app-redirects-all-http-traffic-to-https-in-azure-app-service)

[1.3.2 Ensure Web App is using the latest version of TLS encryption](#132-ensure-web-app-is-using-the-latest-version-of-tls-encryption)

[1.3.3 Ensure FTP deployments are Disabled](#133-ensure-ftp-deployments-are-disabled)

[1.3.5 Ensure End-to-End TLS Is Enabled for App Service Apps](#135-ensure-end-to-end-tls-is-enabled-for-app-service-apps)

[1.3.6 Ensure End-to-End TLS Is Enabled for App Service Slots](#136-ensure-end-to-end-tls-is-enabled-for-app-service-slots)

[1.3.7 Ensure End-to-End TLS Is Enabled for Function Apps](#137-ensure-end-to-end-tls-is-enabled-for-function-apps)

[1.3.8 Ensure End-to-End TLS Is Enabled for Function App Slots](#138-ensure-end-to-end-tls-is-enabled-for-function-app-slots)

[1.3.9 Ensure Remote Debugging Is Disabled for App Service Apps](#139-ensure-remote-debugging-is-disabled-for-app-service-apps)

[1.3.10 Ensure Remote Debugging Is Disabled for App Service Slots](#1310-ensure-remote-debugging-is-disabled-for-app-service-slots)

[1.3.11 Ensure Remote Debugging Is Disabled for Function Apps](#1311-ensure-remote-debugging-is-disabled-for-function-apps)

[1.3.12 Ensure Remote Debugging Is Disabled for Function App Slots](#1312-ensure-remote-debugging-is-disabled-for-function-app-slots)

[1.3.13 Ensure App Service Environment Is Provisioned with v3 or Higher](#1313-ensure-app-service-environment-is-provisioned-with-v3-or-higher)

[1.3.14 Ensure App Service Environment Has TLS 1.0 and 1.1 Disabled](#1314-ensure-app-service-environment-has-tls-10-and-11-disabled)

[1.3.15 Ensure App Service Environment Has Cipher Suite Ordering Configured](#1315-ensure-app-service-environment-has-cipher-suite-ordering-configured)

[1.3.16 Ensure SSL Is Configured for CycleCloud](#1316-ensure-ssl-is-configured-for-cyclecloud)

[1.4 Encrypt Confidential Data at Rest](#14-encrypt-confidential-data-at-rest)

[1.4.1 REMOVED — Not in CIS Azure Foundations v5.0.0 L1](#141-removed--not-in-cis-azure-foundations-v500-l1)

[1.4.2 Ensure Batch Pool Disk Encryption Is Enabled](#142-ensure-batch-pool-disk-encryption-is-enabled)

[1.4.3 Ensure Local Authentication Methods for Batch Accounts Are Disabled](#143-ensure-local-authentication-methods-for-batch-accounts-are-disabled)

[1.4.4 Ensure Trusted Launch Is Enabled on Virtual Machines](#144-ensure-trusted-launch-is-enabled-on-virtual-machines)

[1.4.5 Ensure Encryption at Host Is Enabled for Virtual Machines](#145-ensure-encryption-at-host-is-enabled-for-virtual-machines)

[1.5 Implement and Manage a Firewall on Servers](#15-implement-and-manage-a-firewall-on-servers)

[1.5.2 Ensure Public Network Access Is Disabled for App Service Apps](#152-ensure-public-network-access-is-disabled-for-app-service-apps)

[1.5.3 Ensure Public Network Access Is Disabled for App Service Slots](#153-ensure-public-network-access-is-disabled-for-app-service-slots)

[1.5.4 Ensure Public Network Access Is Disabled for Function Apps](#154-ensure-public-network-access-is-disabled-for-function-apps)

[1.5.5 Ensure Public Network Access Is Disabled for Function App Slots](#155-ensure-public-network-access-is-disabled-for-function-app-slots)

[1.5.6 Ensure App Service Apps Are Integrated with a Virtual Network](#156-ensure-app-service-apps-are-integrated-with-a-virtual-network)

[1.5.7 Ensure App Service Slots Are Integrated with a Virtual Network](#157-ensure-app-service-slots-are-integrated-with-a-virtual-network)

[1.5.8 Ensure Function Apps Are Integrated with a Virtual Network](#158-ensure-function-apps-are-integrated-with-a-virtual-network)

[1.5.9 Ensure Function App Slots Are Integrated with a Virtual Network](#159-ensure-function-app-slots-are-integrated-with-a-virtual-network)

[1.5.10 Ensure All Traffic Is Routed Through VNet for App Service Apps](#1510-ensure-all-traffic-is-routed-through-vnet-for-app-service-apps)

[1.5.11 Ensure All Traffic Is Routed Through VNet for App Service Slots](#1511-ensure-all-traffic-is-routed-through-vnet-for-app-service-slots)

[1.5.12 Ensure All Traffic Is Routed Through VNet for Function Apps](#1512-ensure-all-traffic-is-routed-through-vnet-for-function-apps)

[1.5.13 Ensure All Traffic Is Routed Through VNet for Function App Slots](#1513-ensure-all-traffic-is-routed-through-vnet-for-function-app-slots)

[1.5.14 Ensure Private VNets Are Used for Container Instances](#1514-ensure-private-vnets-are-used-for-container-instances)

[1.5.15 Ensure a Managed Identity Is Used for Container Instances](#1515-ensure-a-managed-identity-is-used-for-container-instances)

[1.5.16 Ensure Least Privilege for Container Instance Managed Identity](#1516-ensure-least-privilege-for-container-instance-managed-identity)

[1.5.17 Ensure Public Network Access Is Disabled for Batch Accounts](#1517-ensure-public-network-access-is-disabled-for-batch-accounts)

[1.5.18 Ensure VM Disk Network Access Is Not Set to Enable Public Access](#1518-ensure-vm-disk-network-access-is-not-set-to-enable-public-access)

[1.5.19 Ensure VM Data Access Authentication Mode Is Enabled](#1519-ensure-vm-data-access-authentication-mode-is-enabled)

[1.6 Manage Default Accounts on Enterprise Assets and Software](#16-manage-default-accounts-on-enterprise-assets-and-software)

[1.6.3 Ensure Managed Identities Are Configured for App Service Apps](#163-ensure-managed-identities-are-configured-for-app-service-apps)

[1.6.4 Ensure Managed Identities Are Configured for App Service Slots](#164-ensure-managed-identities-are-configured-for-app-service-slots)

[1.6.5 Ensure Managed Identities Are Configured for Function Apps](#165-ensure-managed-identities-are-configured-for-function-apps)

[1.6.6 Ensure Managed Identities Are Configured for Function App Slots](#166-ensure-managed-identities-are-configured-for-function-app-slots)

[1.8 Centralize Account Management](#18-centralize-account-management)

[1.8.1 REMOVED — Reclassified to Level 2 in CIS Azure Compute v2.0.1 (2.1.12)](#181-removed--reclassified-to-level-2-in-cis-azure-compute-v201-2112)

[2 Identity and Access Management](#2-identity-and-access-management)

[2.1 Establish and Maintain a Data Recovery Process](#21-establish-and-maintain-a-data-recovery-process)

[2.1.1 Ensure the Key Vault is Recoverable](#211-ensure-the-key-vault-is-recoverable)

[2.1.2 Ensure Key Vault Public Network Access is Disabled](#212-ensure-key-vault-public-network-access-is-disabled)

[2.1.3 Ensure 'Purge protection' is Set to 'Enabled' for Azure Key Vault Managed HSM](#213-ensure-purge-protection-is-set-to-enabled-for-azure-key-vault-managed-hsm)

[2.4 Address Unauthorized Software](#24-address-unauthorized-software)

[2.4.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#241-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.4.2 REMOVED — Not in CIS Azure Foundations v5.0.0](#242-removed--not-in-cis-azure-foundations-v500)

[2.4.3 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#243-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.4.4 REMOVED — Removed from CIS Azure Foundations v7.0.0](#244-removed--removed-from-cis-azure-foundations-v700)

[2.5 Establish and Maintain a Data Management Process](#25-establish-and-maintain-a-data-management-process)

[2.5.1 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in RBAC Key Vaults](#251-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-keys-in-rbac-key-vaults)

[2.5.2 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in Non-RBAC Key Vaults.](#252-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-keys-in-non-rbac-key-vaults)

[2.5.3 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in RBAC Key Vaults](#253-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-secrets-in-rbac-key-vaults)

[2.5.4 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in Non-RBAC Key Vaults](#254-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-secrets-in-non-rbac-key-vaults)

[2.5.5 Ensure Certificate Validity Period Does Not Exceed 12 Months](#255-ensure-certificate-validity-period-does-not-exceed-12-months)

[2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.4 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#274-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.7.23 Ensure the default management group for new subscriptions is not the root management group](#2723-ensure-the-default-management-group-for-new-subscriptions-is-not-the-root-management-group)

[2.7.24 Ensure the Default Network Access Rule for Key Vaults is Set to Deny](#2724-ensure-the-default-network-access-rule-for-key-vaults-is-set-to-deny)

[2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.1 Ensure Security Defaults is enabled on Azure Active Directory](#281-ensure-security-defaults-is-enabled-on-azure-active-directory)

[2.8.7 REMOVED — Removed from CIS Azure Foundations v7.0.0](#287-removed--removed-from-cis-azure-foundations-v700)

[2.8.8 REMOVED — Removed from CIS Azure Foundations v7.0.0](#288-removed--removed-from-cis-azure-foundations-v700)

[2.8.9 Ensure Basic Auth Publishing Credentials Are Disabled for App Service Apps](#289-ensure-basic-auth-publishing-credentials-are-disabled-for-app-service-apps)

[2.8.10 Ensure Basic Auth Publishing Credentials Are Disabled for App Service Slots](#2810-ensure-basic-auth-publishing-credentials-are-disabled-for-app-service-slots)

[2.8.11 Ensure Basic Auth Publishing Credentials Are Disabled for Function Apps](#2811-ensure-basic-auth-publishing-credentials-are-disabled-for-function-apps)

[2.8.12 Ensure Basic Auth Publishing Credentials Are Disabled for Function App Slots](#2812-ensure-basic-auth-publishing-credentials-are-disabled-for-function-app-slots)

[2.9 Use Unique Passwords](#29-use-unique-passwords)

[2.9.2 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#292-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.2 Ensure Guest Users Are Reviewed on a Regular Basis](#2102-ensure-guest-users-are-reviewed-on-a-regular-basis)

[2.10.4 Ensure Disabled Accounts Do Not Have Permissions](#2104-ensure-disabled-accounts-do-not-have-permissions)

[2.10.5 Ensure 'Tenant Creator' Role Assignments Are Reviewed Periodically](#2105-ensure-tenant-creator-role-assignments-are-reviewed-periodically)

[2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.2 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#2112-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.11.3 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#2113-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.11.4 Ensure That No Custom Subscription Administrator Roles Exist](#2114-ensure-that-no-custom-subscription-administrator-roles-exist)

[2.11.6 Ensure Administrative Accounts Are Separate and Cloud-Only](#2116-ensure-administrative-accounts-are-separate-and-cloud-only)

[2.11.7 Ensure User Access Administrator Role Assignment is Restricted and Limited](#2117-ensure-user-access-administrator-role-assignment-is-restricted-and-limited)

[2.11.8 Ensure a Regular Review of Privileged Role Assignments is Performed](#2118-ensure-a-regular-review-of-privileged-role-assignments-is-performed)

[2.11.9 REMOVED — Removed from CIS Azure Foundations v7.0.0](#2119-removed--removed-from-cis-azure-foundations-v700)

[2.11.10 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (5.6)](#21110-removed--reclassified-to-level-2-in-cis-azure-foundations-v700-56)

[2.11.28 Ensure there are between 2 and 3 Subscription Owners](#21128-ensure-there-are-between-2-and-3-subscription-owners)

[2.11.29 Ensure creating management groups requires write permission on the root management group](#21129-ensure-creating-management-groups-requires-write-permission-on-the-root-management-group)

[2.11.30 Ensure Emergency Access Accounts Can Regain Azure Resource Access](#21130-ensure-emergency-access-accounts-can-regain-azure-resource-access)

[2.13 Establish an Access Revoking Process](#213-establish-an-access-revoking-process)

[2.13.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#2131-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#2141-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.14.2 Ensure that 'Require Multi-Factor Authentication to register or join devices with Azure AD' is set to 'Yes'](#2142-ensure-that-require-multi-factor-authentication-to-register-or-join-devices-with-azure-ad-is-set-to-yes)

[2.14.3 REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3)](#2143-removed--consolidated-into-21410-in-cis-azure-foundations-v700-513)

[2.14.4 Ensure that 'Allow users to remember multi-factor authentication on devices they trust' is Disabled](#2144-ensure-that-allow-users-to-remember-multi-factor-authentication-on-devices-they-trust-is-disabled)

[2.14.5 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.4)](#2145-removed--reclassified-to-level-2-in-cis-azure-foundations-v500-section-524)

[2.14.6 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.5)](#2146-removed--reclassified-to-level-2-in-cis-azure-foundations-v500-section-525)

[2.14.8 REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3)](#2148-removed--consolidated-into-21410-in-cis-azure-foundations-v700-513)

[2.14.10 Ensure That Multi-Factor Authentication is Enabled for All Users](#21410-ensure-that-multi-factor-authentication-is-enabled-for-all-users)

[2.15 Require MFA for Remote Network Access](#215-require-mfa-for-remote-network-access)

[2.15.1 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.7)](#2151-removed--reclassified-to-level-2-in-cis-azure-foundations-v500-section-527)

[2.15.2 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.6)](#2152-removed--reclassified-to-level-2-in-cis-azure-foundations-v500-section-526)

[2.17 Centralize Access Control](#217-centralize-access-control)

[2.17.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)](#2171-removed--removed-from-cis-azure-foundations-v700-moved-to-cis-m365)

[2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.2 Ensure All Non-Privileged Role Assignments Are Reviewed Periodically](#2182-ensure-all-non-privileged-role-assignments-are-reviewed-periodically)

[2.18.10 Ensure Role Assignment Management is Delegated with the 'Role Based Access Control Administrator' Role and Conditions](#21810-ensure-role-assignment-management-is-delegated-with-the-role-based-access-control-administrator-role-and-conditions)

[3 Logging and Monitoring](#3-logging-and-monitoring)

[3.2 Tune Security Event Alerting Thresholds](#32-tune-security-event-alerting-thresholds)

[3.2.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#321-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.2.2 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#322-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.3 Establish and Maintain Contact Information for Reporting Security Incidents](#33-establish-and-maintain-contact-information-for-reporting-security-incidents)

[3.3.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#331-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.3.2 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#332-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.5 Configure Data Access Control Lists](#35-configure-data-access-control-lists)

[3.5.2 REMOVED — Not in CIS Azure Foundations v5.0.0 L1](#352-removed--not-in-cis-azure-foundations-v500-l1)

[3.6 Establish and Maintain a Secure Configuration Process](#36-establish-and-maintain-a-secure-configuration-process)

[3.6.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#361-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.7 Perform Automated Operating System Patch Management](#37-perform-automated-operating-system-patch-management)

[3.7.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)](#371-removed--deferred--microsoft-defender-for-cloud-cspmcwpp)

[3.8 Perform Automated Vulnerability Scans of Internal Enterprise Assets](#38-perform-automated-vulnerability-scans-of-internal-enterprise-assets)

[3.8.1 REMOVED — Removed from CIS Azure Foundations v5.0.0](#381-removed--removed-from-cis-azure-foundations-v500)

[3.8.3 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#383-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.4 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#384-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.5 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#385-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.6 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#386-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.7 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#387-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.8 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#388-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.9 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#389-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.8.10 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)](#3810-removed--moved-to-cis-azure-ai--ml-services-benchmark-aiml-deferred)

[3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.7 Ensure That Audit Logs are retained for a Minimum of 90 Days](#3107-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days)

[3.11 Collect Detailed Audit Logs](#311-collect-detailed-audit-logs)

[3.11.3 Ensure that Azure Monitor Resource Logging is Enabled for All Services that Manage, Store, or Secure Confidential Data](#3113-ensure-that-azure-monitor-resource-logging-is-enabled-for-all-services-that-manage-store-or-secure-confidential-data)

[3.11.4 Ensure that logging for Azure Key Vault is 'Enabled'](#3114-ensure-that-logging-for-azure-key-vault-is-enabled)

[3.11.5 Ensure that Activity Log Alert exists for Create Policy Assignment](#3115-ensure-that-activity-log-alert-exists-for-create-policy-assignment)

[3.11.6 Ensure that Activity Log Alert exists for Delete Policy Assignment](#3116-ensure-that-activity-log-alert-exists-for-delete-policy-assignment)

[3.11.7 Ensure that Activity Log Alert exists for Create or Update Network Security Group](#3117-ensure-that-activity-log-alert-exists-for-create-or-update-network-security-group)

[3.11.8 Ensure that Activity Log Alert exists for Delete Network Security Group](#3118-ensure-that-activity-log-alert-exists-for-delete-network-security-group)

[3.11.9 Ensure that Activity Log Alert exists for Create or Update Security Solution](#3119-ensure-that-activity-log-alert-exists-for-create-or-update-security-solution)

[3.11.10 Ensure that Activity Log Alert exists for Delete Security Solution](#31110-ensure-that-activity-log-alert-exists-for-delete-security-solution)

[3.11.11 Ensure that Activity Log Alert exists for Create or Update SQL Server Firewall Rule](#31111-ensure-that-activity-log-alert-exists-for-create-or-update-sql-server-firewall-rule)

[3.11.12 Ensure that Activity Log Alert exists for Delete SQL Server Firewall Rule](#31112-ensure-that-activity-log-alert-exists-for-delete-sql-server-firewall-rule)

[3.11.13 Ensure that Activity Log Alert exists for Create or Update Public IP Address rule](#31113-ensure-that-activity-log-alert-exists-for-create-or-update-public-ip-address-rule)

[3.11.14 Ensure that Activity Log Alert exists for Delete Public IP Address rule](#31114-ensure-that-activity-log-alert-exists-for-delete-public-ip-address-rule)

[3.11.15 Ensure a Diagnostic Setting Exists](#31115-ensure-a-diagnostic-setting-exists)

[3.11.16 Ensure Diagnostic Setting Captures Appropriate Categories](#31116-ensure-diagnostic-setting-captures-appropriate-categories)

[3.11.17 Ensure a Service Health Alert Exists](#31117-ensure-a-service-health-alert-exists)

[3.11.19 Ensure Diagnostics Logs Are Enabled for Batch Accounts](#31119-ensure-diagnostics-logs-are-enabled-for-batch-accounts)

[3.11.24 Ensure that Activity Log Alert Exists for Create Role Assignment](#31124-ensure-that-activity-log-alert-exists-for-create-role-assignment)

[3.11.25 Ensure that Activity Log Alert Exists for Delete Role Assignment](#31125-ensure-that-activity-log-alert-exists-for-delete-role-assignment)

[3.11.26 Ensure that Activity Log Alert Exists for Create or Update Policy Exemption](#31126-ensure-that-activity-log-alert-exists-for-create-or-update-policy-exemption)

[3.11.27 Ensure that Activity Log Alert Exists for Delete Diagnostic Setting](#31127-ensure-that-activity-log-alert-exists-for-delete-diagnostic-setting)

[3.11.28 Ensure that Activity Log Alert Exists for Delete Resource Lock](#31128-ensure-that-activity-log-alert-exists-for-delete-resource-lock)

[3.11.29 Ensure that Activity Log Alert Exists for Update Key Vault Access Policy](#31129-ensure-that-activity-log-alert-exists-for-update-key-vault-access-policy)

[3.11.30 Ensure that Logging for Azure Key Vault Managed HSM is 'Enabled'](#31130-ensure-that-logging-for-azure-key-vault-managed-hsm-is-enabled)

[4 Networking](#4-networking)

[4.1 Encrypt Confidential Data in Transit](#41-encrypt-confidential-data-in-transit)

[4.1.4 Ensure the SSL Policy's 'Min protocol version' is Set to 'TLSv1_2' or Higher on Azure Application Gateway](#414-ensure-the-ssl-policys-min-protocol-version-is-set-to-tlsv1_2-or-higher-on-azure-application-gateway)

[4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.6 Ensure Public IP Addresses Are Evaluated Periodically](#426-ensure-public-ip-addresses-are-evaluated-periodically)

[4.2.14 Ensure 'Shareable Link' is Disabled on Azure Bastion Hosts](#4214-ensure-shareable-link-is-disabled-on-azure-bastion-hosts)

[4.2.15 Ensure Azure DDoS Protection is Enabled on Public IP Addresses](#4215-ensure-azure-ddos-protection-is-enabled-on-public-ip-addresses)

[4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.1 Ensure that RDP access from the Internet is evaluated and restricted](#431-ensure-that-rdp-access-from-the-internet-is-evaluated-and-restricted)

[4.3.2 Ensure that SSH access from the Internet is evaluated and restricted](#432-ensure-that-ssh-access-from-the-internet-is-evaluated-and-restricted)

[4.3.9 Ensure that UDP Access from the Internet is Evaluated and Restricted](#439-ensure-that-udp-access-from-the-internet-is-evaluated-and-restricted)

[4.3.10 Ensure that HTTP(S) Access from the Internet is Evaluated and Restricted](#4310-ensure-that-https-access-from-the-internet-is-evaluated-and-restricted)

[4.3.11 Ensure that All Subnets Have a Network Security Group Associated](#4311-ensure-that-all-subnets-have-a-network-security-group-associated)

[4.3.12 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (7.2.6)](#4312-removed--reclassified-to-level-2-in-cis-azure-foundations-v700-726)

[4.3.13 Ensure Application Gateway Uses HTTP/2](#4313-ensure-application-gateway-uses-http2)

[4.3.35 Ensure that WinRM Access from the Internet is Evaluated and Restricted](#4335-ensure-that-winrm-access-from-the-internet-is-evaluated-and-restricted)

[4.3.36 Ensure that Database Port Access from the Internet is Evaluated and Restricted](#4336-ensure-that-database-port-access-from-the-internet-is-evaluated-and-restricted)

[5 Storage](#5-storage)

[5.1 Establish and Maintain a Data Recovery Process](#51-establish-and-maintain-a-data-recovery-process)

[5.1.1 Ensure Soft Delete is Enabled for Azure Containers and Blob Storage](#511-ensure-soft-delete-is-enabled-for-azure-containers-and-blob-storage)

[5.1.2 Ensure Soft Delete is Enabled for Azure File Shares](#512-ensure-soft-delete-is-enabled-for-azure-file-shares)

[5.1.3 Ensure SMB Protocol Version is 3.1.1 for File Shares](#513-ensure-smb-protocol-version-is-311-for-file-shares)

[5.1.4 Ensure SMB Channel Encryption is Enabled for File Shares](#514-ensure-smb-channel-encryption-is-enabled-for-file-shares)

[5.1.5 Ensure Soft Delete is Enabled for Azure Containers](#515-ensure-soft-delete-is-enabled-for-azure-containers)

[5.2 Establish and Maintain a Secure Network Architecture](#52-establish-and-maintain-a-secure-network-architecture)

[5.2.1 Ensure Default Network Access Rule for Storage Accounts is Set to Deny](#521-ensure-default-network-access-rule-for-storage-accounts-is-set-to-deny)

[5.2.2 Ensure Public Network Access is Disabled for Storage Accounts](#522-ensure-public-network-access-is-disabled-for-storage-accounts)

[5.2.3 Ensure Cross-Tenant Replication Is Disabled for Storage Accounts](#523-ensure-cross-tenant-replication-is-disabled-for-storage-accounts)

[5.3 Encrypt Confidential Data in Transit](#53-encrypt-confidential-data-in-transit)

[5.3.1 Ensure that 'Secure transfer required' is set to 'Enabled'](#531-ensure-that-secure-transfer-required-is-set-to-enabled)

[5.3.2 Ensure the "Minimum TLS version" for storage accounts is set to "Version 1.2"](#532-ensure-the-minimum-tls-version-for-storage-accounts-is-set-to-version-12)

[5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.2 Ensure that 'Public access level' is disabled for storage accounts with blob containers](#552-ensure-that-public-access-level-is-disabled-for-storage-accounts-with-blob-containers)

[5.5.5 Ensure Default to Entra Authorization in the Azure Portal Is Enabled for Storage](#555-ensure-default-to-entra-authorization-in-the-azure-portal-is-enabled-for-storage)

[5.6 Establish and Maintain a Secure Configuration Process](#56-establish-and-maintain-a-secure-configuration-process)

[5.6.1 Ensure that 'Enable key rotation reminders' is enabled for each Storage Account](#561-ensure-that-enable-key-rotation-reminders-is-enabled-for-each-storage-account)

[5.7 Securely Manage Enterprise Assets and Software](#57-securely-manage-enterprise-assets-and-software)

[5.7.1 Ensure that Storage Account Access Keys are Periodically Regenerated](#571-ensure-that-storage-account-access-keys-are-periodically-regenerated)

[5.7.2 Ensure Storage Account Key Access is Disabled](#572-ensure-storage-account-key-access-is-disabled)

[5.7.3 Ensure ARM Delete Locks Are Applied to Storage Accounts](#573-ensure-arm-delete-locks-are-applied-to-storage-accounts)

[5.8 Establish an Access Revoking Process](#58-establish-an-access-revoking-process)

[5.8.1 REMOVED — Reclassified to Level 2 in CIS Azure Storage v2.0.1 (10.2)](#581-removed--reclassified-to-level-2-in-cis-azure-storage-v201-102)

[6 Database Services](#6-database-services)

[6.3 Encrypt Confidential Data in Transit](#63-encrypt-confidential-data-in-transit)

[6.3.1 Ensure 'Enforce SSL connection' is set to 'ENABLED' for PostgreSQL Database Server](#631-ensure-enforce-ssl-connection-is-set-to-enabled-for-postgresql-database-server)

[6.3.2 Ensure 'Enforce SSL connection' is set to 'Enabled' for Standard MySQL Database Server](#632-ensure-enforce-ssl-connection-is-set-to-enabled-for-standard-mysql-database-server)

[6.3.3 Ensure 'TLS Version' is set to 'TLSV1.2' for MySQL flexible Database Server](#633-ensure-tls-version-is-set-to-tlsv12-for-mysql-flexible-database-server)

[6.3.5 Ensure Entra ID Authentication Is Configured for Azure Cache for Redis](#635-ensure-entra-id-authentication-is-configured-for-azure-cache-for-redis)

[6.3.6 Ensure 'SSL Only' Is Enabled for Azure Cache for Redis](#636-ensure-ssl-only-is-enabled-for-azure-cache-for-redis)

[6.3.7 Ensure TLS 1.2 or Higher Is Required for Azure Cache for Redis](#637-ensure-tls-12-or-higher-is-required-for-azure-cache-for-redis)

[6.3.8 Ensure Entra ID-Only Authentication Is Enabled for MySQL Flexible Server](#638-ensure-entra-id-only-authentication-is-enabled-for-mysql-flexible-server)

[6.3.9 Ensure Entra ID-Only Authentication Is Enabled for PostgreSQL Flexible Server](#639-ensure-entra-id-only-authentication-is-enabled-for-postgresql-flexible-server)

[6.3.10 Ensure 'ssl_min_protocol_version' Is Set to TLSv1.2 for PostgreSQL Flexible Server](#6310-ensure-ssl_min_protocol_version-is-set-to-tlsv12-for-postgresql-flexible-server)

[6.3.11 Ensure Minimum TLS Version Is Set to 1.2 for Azure SQL Database](#6311-ensure-minimum-tls-version-is-set-to-12-for-azure-sql-database)

[6.4 Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

[6.4.2 Ensure that 'Data encryption' is set to 'On' on a SQL Database](#642-ensure-that-data-encryption-is-set-to-on-on-a-sql-database)

[6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.2 Ensure no Azure SQL Databases allow ingress from 0.0.0.0/0 (ANY IP)](#652-ensure-no-azure-sql-databases-allow-ingress-from-00000-any-ip)

[6.5.7 Ensure Local Authentication Is Disabled for Cosmos DB](#657-ensure-local-authentication-is-disabled-for-cosmos-db)

[6.6 Establish and Maintain a Secure Configuration Process](#66-establish-and-maintain-a-secure-configuration-process)

[6.6.4 Ensure 'connection_throttle.enable' Is Set to 'ON' for PostgreSQL Flexible Server](#664-ensure-connection_throttleenable-is-set-to-on-for-postgresql-flexible-server)

[6.7 Implement and Manage a Firewall on Servers](#67-implement-and-manage-a-firewall-on-servers)

[6.7.1 REMOVED — Not in CIS Azure Database Services v2.0.0 L1](#671-removed--not-in-cis-azure-database-services-v200-l1)

[6.7.2 Ensure Cosmos DB Firewall Rules Are Configured](#672-ensure-cosmos-db-firewall-rules-are-configured)

[6.11 Centralize Account Management](#611-centralize-account-management)

[6.11.1 Ensure that Azure Active Directory Admin is Configured for SQL Servers](#6111-ensure-that-azure-active-directory-admin-is-configured-for-sql-servers)

[6.13 Collect Audit Logs](#613-collect-audit-logs)

[6.13.1 Ensure Server Parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server](#6131-ensure-server-parameter-log_checkpoints-is-set-to-on-for-postgresql-database-server)

[6.13.2 Ensure server parameter 'log_connections' is set to 'ON' for PostgreSQL Database Server](#6132-ensure-server-parameter-log_connections-is-set-to-on-for-postgresql-database-server)

[6.13.3 Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server](#6133-ensure-server-parameter-log_disconnections-is-set-to-on-for-postgresql-database-server)

[6.14 Ensure Adequate Audit Log Storage](#614-ensure-adequate-audit-log-storage)

[6.14.1 Ensure Server Parameter 'log_retention_days' is greater than 3 days for PostgreSQL Database Server](#6141-ensure-server-parameter-log_retention_days-is-greater-than-3-days-for-postgresql-database-server)

[6.15 Collect Detailed Audit Logs](#615-collect-detailed-audit-logs)

[6.15.1 Ensure that 'Auditing' is set to 'On'](#6151-ensure-that-auditing-is-set-to-on)

[6.15.9 Ensure Diagnostic Logging Is Enabled for Cosmos DB](#6159-ensure-diagnostic-logging-is-enabled-for-cosmos-db)

[6.15.10 Ensure SQL Database Audit Retention Is Greater Than 90 Days](#61510-ensure-sql-database-audit-retention-is-greater-than-90-days)

[6.16 Centralize Account Management for Database Services](#616-centralize-account-management-for-database-services)

[6.16.1 Ensure Managed Identity Is Used for Azure Cache for Redis](#6161-ensure-managed-identity-is-used-for-azure-cache-for-redis)

[6.16.2 Ensure Access Keys Authentication Is Disabled for Azure Cache for Redis](#6162-ensure-access-keys-authentication-is-disabled-for-azure-cache-for-redis)

[6.16.3 Ensure Stable Update Channel Is Used for Azure Cache for Redis](#6163-ensure-stable-update-channel-is-used-for-azure-cache-for-redis)

[6.16.4 Ensure Managed Identities Are Configured for Data Factory](#6164-ensure-managed-identities-are-configured-for-data-factory)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Microsoft Azure. It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information. Microsoft Defender for Cloud (CSPM/CWPP), managed Kubernetes (AKS), and Azure AI & ML Services (including Azure Databricks, moved out of Foundations v7.0.0) are deferred for cross-provider consistency.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Microsoft Azure Foundations Benchmark v7.0.0](https://workbench.cisecurity.org/benchmarks/10624)
2. [CIS Microsoft Azure Compute Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
3. [CIS Microsoft Azure Database Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
4. [CIS Microsoft Azure Storage Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)

# 1 Compute
## 1.1 Establish and Maintain a Software Inventory

### Description

Establish and maintain a detailed inventory of all licensed software installed on enterprise assets. The software inventory must document the title, publisher, initial install/use date, and business purpose for each entry; where appropriate, include the Uniform Resource Locator (URL), app store(s), version(s), deployment mechanism, and decommission date. Review and update the software inventory bi-annually, or more frequently.


### Rationale

It is necessary to first identify the software that needs to be secured before taking additional steps towards achieving a suitable security baseline.


### Audit

---

### 1.1.1 REMOVED — Not in CIS Azure Foundations v5.0.0 L1

**Status:** Removed — Not in CIS Azure Foundations v5.0.0 L1 (was: Ensure Only Approved Extensions Are Installed)

---

### 1.1.2 Ensure Virtual Machines Are Utilizing Managed Disks
**Platform:** Azure

**Rationale:** Managed disks are by default encrypted on the underlying hardware, so no additional encryption is required for basic protection. Management of the disks is handled by Azure, reducing the risk of human error and increasing reliability. Managed disks also provide better security by tightly controlling access via Azure RBAC.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.1

**Evidence**

**From Azure Portal**

1. Go to `Virtual machines`.
2. For each virtual machine, click on its name to go to its overview.
3. Under `Settings`, click `Disks`.
4. Ensure that each disk listed uses `Managed` disk type.

**From Azure CLI**

```
az vm list --query '[*].{Name:name, ResourceGroup:resourceGroup, ManagedDisk:storageProfile.osDisk.managedDisk.id}' --output table
```

Ensure that the `ManagedDisk` column has a value for each VM (not null).

**Verification**

Evidence shows that all virtual machines are utilizing Managed Disks.

---

### 1.1.3 Ensure Only Approved Extensions Are Installed on Virtual Machines
**Platform:** Azure

**Rationale:** Azure virtual machine extensions are small applications that provide post-deployment configuration and automation tasks on Azure virtual machines. These extensions run with administrative privileges and could potentially access anything on a virtual machine. Each organization should carefully evaluate these extensions and ensure that only those approved for use are actually implemented.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.6

**Evidence**

**From Azure Portal**

1. Go to `Virtual machines`.
2. For each virtual machine, click on the server name to select it.
3. Under `Settings`, click `Extensions + applications`.
4. Ensure that all listed extensions are approved by the organization for use.

**From Azure CLI**

```
az vm extension list --vm-name <vmName> --resource-group <resourceGroupName> --query [*].name
```

**Verification**

Developer states that they have reviewed the list of extensions and that each one is approved for use.

## 1.2 Ensure Authorized Software is Currently Supported

### Description

Ensure that only currently supported software is designated as authorized in the software inventory for enterprise assets. If software is unsupported, yet necessary for the fulfillment of the enterprise’s mission, document an exception detailing mitigating controls and residual risk acceptance. For any unsupported software without an exception documentation, designate as unauthorized. Review the software list to verify software support at least monthly, or more frequently.


### Rationale

When software ceases to be supported, the maintainer of that software will no longer issue patches to remediate security vulnerabilities that are discovered in it. This leaves any organization relying on that software at a high risk of a security incident.


### Audit

---

### 1.2.2 Ensure that all Azure Functions are configured to use a current (not deprecated) runtime
**Platform:** Azure

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

**External Reference:** CIS Controls v8, Section 2.1

**Evidence**

**From Azure CLI**

1. List Azure Function Apps

```
az functionapp list --output table --query '[*].{name:name, resourceGroup:resourceGroup}'
```

2. For each function and resource group, fetch the app settings configuration
```
az functionapp config appsettings list --name <app name> --resource-group <resource group> --query '[*].[name,value]'
```

3. For each runtime language used, confirm that the in-use runtime version has not passed Microsoft's community EOL date according to [https://learn.microsoft.com/en-us/azure/azure-functions/functions-versions](https://learn.microsoft.com/en-us/azure/azure-functions/functions-versions)

**Verification**

Evidence or test output indicates that all Azure Functions are:



1. Configured to use a supported (i.e., not unsupported) runtime host version
2. Using a language version that is not past its EOL date

---

### 1.2.3 Ensure That 'PHP version' is the Latest, If Used to Run the Web App
**Platform:** Azure

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.3 (PHP)

**Evidence**

**From Azure Portal**



1. From Azure Home open the Portal Menu in the top left
2. Go to `App Services`
3. Click on each App
4. Under `Settings` section, click on `Configuration`
5. Click on the `General settings` pane, ensure that for a `Stack` of `PHP` the `Major Version` and `Minor Version` reflect the latest stable and supported release.

**The latest stable version can be confirmed by going to php.net. Navigate to the downloads, and then find the most recent version that is marked by `Current Stable PHP [version_number]`.**

_NOTE:_ No action is required If the PHP` version` is set to `Off` as PHP is not used by your web app.

**From Azure CLI**

To check PHP version for an existing app, run the following command,


```
az webapp config show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query "{LinuxFxVersion:linuxFxVersion,PHP_Version:phpVersion}"
```


**From PowerShell**


```
$application = Get-AzWebApp -ResourceGroupName <resource group name> -Name <app name>
$application.SiteConfig | select-object LinuxFXVersion, phpVersion
```


The output should return the latest available version of PHP. Any other version of PHP would be considered a finding.

**NOTE:** No action is required, If the output is empty as PHP is not used by your web app.

**Verification**

Evidence or test output indicates that the developer has configured App Service to use the latest PHP version supported by Azure. See: [https://github.com/Azure/app-service-linux-docs/blob/master/Runtime_Support/php_support.md#support-timeline](https://github.com/Azure/app-service-linux-docs/blob/master/Runtime_Support/php_support.md#support-timeline)

---

### 1.2.4 Ensure that 'Python version' is the Latest Stable Version, if Used to Run the Web App
**Platform:** Azure

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected. Using the latest full version will keep your stack secure to vulnerabilities and exploits.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.2 (Python)

**Evidence**

**From Azure Console**



1. From Azure Home open the Portal Menu in the top left
2. Go to `App Services`
3. Click on each App
4. Under `Settings` section, click on `Configuration`
5. Click on the General settings pane and ensure that for a Stack of Python, with Major Version of Python 3, that the Minor Version is set to the latest stable version available (Python 3.11, at the time of writing)

NOTE: No action is required if the Python` version` is set to `Off`, as Python is not used by your web app.

**From Azure CLI**

To check Python version for an existing app, run the following command


```
az webapp config show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query "{LinuxFxVersion:linuxFxVersion,WindowsFxVersion:windowsFxVersion,PythonVersion:pythonVersion}
```


The output should return the latest stable version of Python.

_NOTE:_ No action is required if the output is empty, as Python is not used by your web app.

**From PowerShell**


```
$app = Get-AzWebApp -Name <app name> -ResourceGroup <resource group name>
$app.SiteConfig |Select-Object LinuxFXVersion, WindowsFxVersion, PythonVersion
```


Ensure the output of the above command shows the latest version of Python.

_NOTE:_ No action is required if the output is empty, as Python is not used by your web app.

**Verification**

Evidence or test output indicates that -- if used to run the web app -- the developer is using the latest stable Python version supported by Azure. See: [https://github.com/Azure/app-service-linux-docs/blob/master/Runtime_Support/python_support.md](https://github.com/Azure/app-service-linux-docs/blob/master/Runtime_Support/python_support.md)

---

### 1.2.5 Ensure that 'Java version' is the latest, if used to run the Web App
**Platform:** Azure

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.1 (Java)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `App Services`
3. Click on each App
4. Under `Settings` section, click on `Configuration`
5. Click on the `General settings` pane and ensure that for a `Stack` of `Java` the `Major Version` and `Minor Version` reflect the latest stable and supported release, and that the `Java web server version` is set to the `auto-update` option.

NOTE: No action is required if the Java` version` is set to `Off`, as Java is not used by your web app.

**From Azure CLI**

To check Java version for an existing app, run the following command,


```
az webapp config show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query "{LinuxFxVersion:linuxFxVersion, WindowsFxVersion:windowsFxVersion, JavaVersion:javaVersion, JavaContainerVersion:javaContainerVersion, JavaContainer:javaContainer}"
```


The output should return the latest available version of Java (if java is being used for the web application being audited).

**From PowerShell**

For each application, store the application information within an object, and then interrogate the `SiteConfig` information for that application object.


```
$app = Get-AzWebApp -Name <app name> -ResourceGroup <resource group name>

$app.SiteConfig |Select-Object LinuxFXVersion, WindowsFxVersion, JavaVersion, JavaContainerVersion, JavaContainer
```


Ensure the Java version used within the application is a currently supported version (if java is being used for the web application being audited).

**Verification**

Evidence or test output indicates that -- if used to run the web app -- the developer is using the latest stable Java version supported by Azure. See: [https://learn.microsoft.com/en-us/azure/app-service/language-support-policy?tabs=linux#jdk-versions-and-maintenance](https://learn.microsoft.com/en-us/azure/app-service/language-support-policy?tabs=linux#jdk-versions-and-maintenance)

---

### 1.2.6 Ensure that 'HTTP Version' is the Latest, if Used to Run the Web App
**Platform:** Azure

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

HTTP 2.0 has additional performance improvements on the head-of-line blocking problem present in HTTP 1.1, along with improved header compression and prioritization of requests. HTTP 2.0 no longer supports HTTP 1.1's chunked transfer encoding mechanism, as it provides its own, more efficient, mechanisms for data streaming.\
External Reference: CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.6 (HTTP Version)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `App Services`
3. Click on each App
4. Under `Setting` section, Click on `Configuration`
5. Ensure that `HTTP Version` set to `2.0` version under `General settings`

NOTE: Most modern browsers support HTTP 2.0 protocol over TLS only, while non-encrypted traffic continues to use HTTP 1.1. To ensure that client browsers connect to your app with HTTP/2, either buy an App Service Certificate for your app's custom domain or bind a third party certificate.

**From Azure CLI**

To check HTTP 2.0 version status for an existing app, run the following command,


```
az webapp config show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query http20Enabled
```


The output should return `true` if HTTPS 2.0 traffic value is set to `On`.

**From PowerShell**

For each application, run the following command:


```
Get-AzWebApp -ResourceGroupName <app resource group> -Name <app name> |Select-Object -ExpandProperty SiteConfig
```


If the value of the **Http20Enabled** setting is **true**, the application is compliant. Otherwise if the value of the **Http20Enabled** setting is **false**, the application is non-compliant.

**Verification**

Evidence or test output indicates that HTTP 2.0 is enabled for each webapp.

## 1.3 Encrypt Confidential Data in Transit

### Description
Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale
Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 1.3.1 Ensure Web App Redirects All HTTP traffic to HTTPS in Azure App Service
**Platform:** Azure

**Rationale:** Enabling HTTPS-only traffic will redirect all non-secure HTTP requests to HTTPS ports. HTTPS uses the TLS/SSL protocol to provide a secure connection which is both encrypted and authenticated. It is therefore important to support HTTPS for the security benefits.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.7 (HTTPS)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `App Services`
3. Click on each App
4. Under `Setting` section, click on `TLS/SSL settings`
5. Under the `Bindings` pane, ensure that `HTTPS Only` set to `On` under `Protocol Settings`

**From Azure CLI**

To check HTTPS-only traffic value for an existing app, run the following command,


```
az webapp show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query httpsOnly
```


The output should return `true` if HTTPS-only traffic value is set to `On`.

**From PowerShell**

List all the web apps configured within the subscription.


```
Get-AzWebApp | Select-Object ResourceGroup, Name, HttpsOnly
```


For each web app review the `HttpsOnly` setting and make sure it is set to `True`.

**Verification**

Evidence or test output indicates that each Azure App Service webapp is configured to redirect all HTTP traffic to HTTPS.

---

### 1.3.2 Ensure Web App is using the latest version of TLS encryption
**Platform:** Azure

**Rationale:** App service currently allows the web app to set TLS versions 1.0, 1.1 and 1.2. It is highly recommended to use the latest TLS 1.2 version for web app secure connections.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.8 (TLS)

**Evidence**

**From Azure Portal**

1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `App Services`
3. Click on each App
4. Under `Setting` section, Click on `TLS/SSL settings`
5. Under the `Bindings` pane, ensure that `Minimum TLS Version` set to `1.2` under `Protocol Settings`

**From Azure CLI**

To check TLS Version for an existing app, run the following command,


```
az webapp config show --resource-group <RESOURCE_GROUP_NAME> --name <APP_NAME> --query minTlsVersion
```


The output should return `1.2` if TLS Version is set to `1.2` (Which is currently the latest version).

**From PowerShell**

List all web apps.


```
Get-AzWebApp
```


For each web app run the following command.


```
Get-AzWebApp -ResourceGroupName <RESOURCE_GROUP_NAME> -Name <APP_NAME> |Select-Object -ExpandProperty SiteConfig
```


Make sure the `minTlsVersion` is set to at least `1.2`.

**Verification**

Evidence or test output indicates that each webapp is configured to require TLS 1.2 or higher.

---

### 1.3.3 Ensure FTP deployments are Disabled
**Platform:** Azure

**Rationale:** Azure FTP deployment endpoints are public. An attacker listening to traffic on a wifi network used by a remote employee or a corporate network could see login traffic in clear-text which would then grant them full control of the code base of the app or service. This finding is more severe if User Credentials for deployment are set at the subscription level rather than using the default Application Credentials which are unique per App.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.5 (FTP)

**Evidence**

**From Azure Portal**


1. Go to the Azure Portal
2. Select `App Services`
3. Click on an app
4. Select `Settings` and then `Configuration`
5. Under `General Settings`, for the `Platform Settings`, the `FTP state` should not be set to `All allowed`

**From Azure CLI**

List webapps to obtain the ids.


```
az webapp list
```


List the publish profiles to obtain the username, password and ftp server url.


```
az webapp deployment list-publishing-profiles --ids <ids>
{
 "publishUrl": <URL_FOR_WEB_APP>,
 "userName": <USER_NAME>,
 "userPWD": <USER_PASSWORD>,
}
```


**From PowerShell**

List all Web Apps:


```
Get-AzWebApp
```


For each app:


```
Get-AzWebApp -ResourceGroupName <resource group name> -Name <app name> | Select-Object -ExpandProperty SiteConfig
```


In the output, look for the value of **FtpsState**. If its value is **AllAllowed** the setting is out of compliance. Any other value is considered in compliance with this check.

**Verification**

Evidence or test output indicates that no webapp is deployed with FtpsState of AllAllowed.

---

### 1.3.5 Ensure End-to-End TLS Is Enabled for App Service Apps
**Platform:** Azure

**Rationale:** End-to-end TLS ensures data is encrypted from the client to the backend, not just to the front-end load balancer. Without end-to-end encryption, traffic between the App Service front-end and the application code could be intercepted within the Azure infrastructure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.9

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Minimum Inbound TLS Version` is set to `1.2` and end-to-end TLS encryption is enabled.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --query minTlsVersion
```

Ensure that `1.2` is returned.

**Verification**

Evidence or test output confirms that end-to-end tls is enabled for app service apps.

---

### 1.3.6 Ensure End-to-End TLS Is Enabled for App Service Slots
**Platform:** Azure

**Rationale:** End-to-end TLS ensures data is encrypted from the client to the backend, not just to the front-end load balancer. Without end-to-end encryption, traffic between the App Service front-end and the application code could be intercepted within the Azure infrastructure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.9

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `General settings`, ensure `Minimum Inbound TLS Version` is set to `1.2` and end-to-end TLS encryption is enabled.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query minTlsVersion
```

Ensure that `1.2` is returned.

**Verification**

Evidence or test output confirms that end-to-end tls is enabled for app service slots.

---

### 1.3.7 Ensure End-to-End TLS Is Enabled for Function Apps
**Platform:** Azure

**Rationale:** End-to-end TLS ensures data is encrypted from the client to the backend, not just to the front-end load balancer. Without end-to-end encryption, traffic between the App Service front-end and the application code could be intercepted within the Azure infrastructure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.8

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Minimum Inbound TLS Version` is set to `1.2` and end-to-end TLS encryption is enabled.

**From Azure CLI**

```
az functionapp config show --resource-group <resource-group> --name <app-name> --query minTlsVersion
```

Ensure that `1.2` is returned.

**Verification**

Evidence or test output confirms that end-to-end tls is enabled for function apps.

---

### 1.3.8 Ensure End-to-End TLS Is Enabled for Function App Slots
**Platform:** Azure

**Rationale:** End-to-end TLS ensures data is encrypted from the client to the backend, not just to the front-end load balancer. Without end-to-end encryption, traffic between the App Service front-end and the application code could be intercepted within the Azure infrastructure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.8

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `General settings`, ensure `Minimum Inbound TLS Version` is set to `1.2` and end-to-end TLS encryption is enabled.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query minTlsVersion
```

Ensure that `1.2` is returned.

**Verification**

Evidence or test output confirms that end-to-end tls is enabled for function app slots.

---

### 1.3.9 Ensure Remote Debugging Is Disabled for App Service Apps
**Platform:** Azure

**Rationale:** Remote debugging requires inbound communication to the application. Turning off remote debugging shuts down inbound access through the debugging port. If remote debugging is left enabled, an attacker could attach a debugger to the application, providing full access to the runtime environment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.10

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Remote Debugging` is set to `Off`.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --query remoteDebuggingEnabled
```

Ensure that `false` is returned.

**Verification**

Evidence or test output confirms that remote debugging is disabled for all app service apps.

---

### 1.3.10 Ensure Remote Debugging Is Disabled for App Service Slots
**Platform:** Azure

**Rationale:** Remote debugging requires inbound communication to the application. Turning off remote debugging shuts down inbound access through the debugging port. If remote debugging is left enabled, an attacker could attach a debugger to the application, providing full access to the runtime environment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.10

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Configuration`.
6. Under `General settings`, ensure `Remote Debugging` is set to `Off`.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query remoteDebuggingEnabled
```

Ensure that `false` is returned.

**Verification**

Evidence or test output confirms that remote debugging is disabled for all app service slots.

---

### 1.3.11 Ensure Remote Debugging Is Disabled for Function Apps
**Platform:** Azure

**Rationale:** Remote debugging requires inbound communication to the application. Turning off remote debugging shuts down inbound access through the debugging port. If remote debugging is left enabled, an attacker could attach a debugger to the application, providing full access to the runtime environment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.9

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Remote Debugging` is set to `Off`.

**From Azure CLI**

```
az functionapp config show --resource-group <resource-group> --name <app-name> --query remoteDebuggingEnabled
```

Ensure that `false` is returned.

**Verification**

Evidence or test output confirms that remote debugging is disabled for all function apps.

---

### 1.3.12 Ensure Remote Debugging Is Disabled for Function App Slots
**Platform:** Azure

**Rationale:** Remote debugging requires inbound communication to the application. Turning off remote debugging shuts down inbound access through the debugging port. If remote debugging is left enabled, an attacker could attach a debugger to the application, providing full access to the runtime environment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.9

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Configuration`.
6. Under `General settings`, ensure `Remote Debugging` is set to `Off`.

**From Azure CLI**

```
az functionapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query remoteDebuggingEnabled
```

Ensure that `false` is returned.

**Verification**

Evidence or test output confirms that remote debugging is disabled for all function app slots.

---

### 1.3.13 Ensure App Service Environment Is Provisioned with v3 or Higher
**Platform:** Azure

**Rationale:** App Service Environment (ASE) v1 and v2 are deprecated and will be retired. ASE v3 provides enhanced security, performance, and networking capabilities. Running an older version of ASE exposes the environment to potential vulnerabilities that are not addressed in legacy versions.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.7

**Evidence**

**From Azure Portal**

1. Go to `App Service Environments`.
2. For each ASE, check the `Version` column or click the name and review the overview.
3. Ensure the ASE version is `v3` or higher.

**From Azure CLI**

```
az appservice ase list --query '[*].{Name:name, Kind:kind}' --output table
```

Ensure that the output shows ASEv3 (kind includes `ASEV3`).

**Verification**

Evidence confirms all App Service Environments are provisioned with v3 or higher.

---

### 1.3.14 Ensure App Service Environment Has TLS 1.0 and 1.1 Disabled
**Platform:** Azure

**Rationale:** TLS 1.0 and 1.1 are known to be susceptible to attacks. Disabling older TLS versions on the App Service Environment ensures that only secure protocol versions are used for encrypted communication.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.9

**Evidence**

**From Azure Portal**

1. Go to `App Service Environments`.
2. Click the name of an ASE.
3. Under `Settings`, click `TLS/SSL settings`.
4. Ensure that `Minimum TLS Version` is set to `1.2`.

**From Azure CLI**

```
az appservice ase show --name <ase-name> --resource-group <resource-group> --query clusterSettings
```

Review the output and ensure `MinTlsVersion` is set to `1.2`.

**Verification**

Evidence confirms TLS 1.0 and 1.1 are disabled on all App Service Environments.

---

### 1.3.15 Ensure App Service Environment Has Cipher Suite Ordering Configured
**Platform:** Azure

**Rationale:** Configuring cipher suite ordering ensures that the App Service Environment uses strong, modern cipher suites and prioritizes them appropriately. Without explicit ordering, weaker cipher suites may be negotiated, reducing the security of encrypted connections.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.10

**Evidence**

**From Azure Portal**

1. Go to `App Service Environments`.
2. Click the name of an ASE.
3. Under `Settings`, click `TLS/SSL settings`.
4. Ensure cipher suite ordering is configured with strong, approved cipher suites.

**From Azure CLI**

```
az appservice ase show --name <ase-name> --resource-group <resource-group> --query clusterSettings
```

Review the output for `FrontEndSSLCipherSuiteOrder` setting.

**Verification**

Evidence confirms cipher suite ordering is configured for all App Service Environments.

---

### 1.3.16 Ensure SSL Is Configured for CycleCloud
**Platform:** Azure

**Rationale:** CycleCloud provides a web interface for managing HPC clusters. Without SSL/TLS configured, communications with the CycleCloud web interface are transmitted in plain text, exposing credentials and configuration data to potential interception.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 4.1

**Evidence**

**From Azure Portal**

1. Navigate to the VM running CycleCloud.
2. Connect to the CycleCloud instance.
3. Verify that the web interface is accessible only via HTTPS.
4. Ensure a valid SSL/TLS certificate is installed.

**From Azure CLI**

Verify the CycleCloud configuration:
```
cyclecloud config show | grep -i ssl
```

Ensure SSL is enabled and configured with a valid certificate.

**Verification**

Evidence confirms SSL/TLS is configured for all CycleCloud instances.

## 1.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases containing confidential data. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 1.4.1 REMOVED — Not in CIS Azure Foundations v5.0.0 L1

**Status:** Removed — Not in CIS Azure Foundations v5.0.0 L1 (was: Ensure Virtual Machines are utilizing Managed Disks)

---

### 1.4.2 Ensure Batch Pool Disk Encryption Is Enabled
**Platform:** Azure

**Rationale:** Enabling disk encryption for Batch pools ensures that temporary disks and cached data on compute nodes are encrypted at rest. This protects sensitive data processed by batch workloads from unauthorized access if the underlying storage media is compromised.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 15.2

**Evidence**

**From Azure Portal**

1. Go to `Batch accounts`.
2. Click the name of a Batch account.
3. Under `Features`, click `Pools`.
4. For each pool, verify that disk encryption is enabled.

**From Azure CLI**

```
az batch pool list --account-name <batch-account> --query '[*].{Name:id, DiskEncryption:diskEncryptionConfiguration}'
```

Ensure `diskEncryptionConfiguration` is set for each pool.

**Verification**

Evidence confirms disk encryption is enabled for all Batch pools.

---

### 1.4.3 Ensure Local Authentication Methods for Batch Accounts Are Disabled
**Platform:** Azure

**Rationale:** Disabling local authentication methods forces the use of Microsoft Entra ID authentication for Batch accounts, which provides centralized identity management, audit logging, and enforcement of conditional access policies.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 15.3

**Evidence**

**From Azure Portal**

1. Go to `Batch accounts`.
2. Click the name of a Batch account.
3. Under `Settings`, click `Keys`.
4. Ensure local authentication (Shared Key) is disabled.

**From Azure CLI**

```
az batch account show --name <batch-account> --resource-group <resource-group> --query allowedAuthenticationModes
```

Ensure the output does not include `SharedKey` or `TaskAuthenticationToken`.

**Verification**

Evidence confirms local authentication methods are disabled for all Batch accounts.

---

### 1.4.4 Ensure Trusted Launch Is Enabled on Virtual Machines
**Platform:** Azure

**Rationale:** Trusted Launch protects against advanced and persistent attack techniques. It provides Secure Boot, vTPM, and boot integrity monitoring to ensure VMs boot with verified components and are not compromised by rootkits or boot-level malware.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.10

**Evidence**

**From Azure Portal**

1. Go to `Virtual machines`.
2. For each virtual machine, click on its name.
3. Under `Security`, verify that `Security type` is set to `Trusted launch virtual machines`.
4. Ensure `Secure boot` and `vTPM` are enabled.

**From Azure CLI**

```
az vm list --query '[*].{Name:name, ResourceGroup:resourceGroup, SecurityType:securityProfile.securityType}' --output table
```

Ensure `SecurityType` is `TrustedLaunch` for each VM.

**Verification**

Evidence confirms Trusted Launch is enabled on all virtual machines.

---

### 1.4.5 Ensure Encryption at Host Is Enabled for Virtual Machines
**Platform:** Azure

**Rationale:** With encryption at host enabled, data stored on the VM host is encrypted at rest and flows encrypted to the Storage service. This provides end-to-end encryption for temporary disks, ephemeral OS disks, and cached data, complementing Azure Disk Encryption.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.11

**Evidence**

**From Azure Portal**

1. Go to `Virtual machines`.
2. For each virtual machine, click on its name.
3. Under `Settings`, click `Disks`.
4. Verify that `Encryption at host` is enabled.

**From Azure CLI**

```
az vm list --query '[*].{Name:name, ResourceGroup:resourceGroup, EncryptionAtHost:securityProfile.encryptionAtHost}' --output table
```

Ensure `EncryptionAtHost` is `true` for each VM.

**Verification**

Evidence confirms encryption at host is enabled for all virtual machines.

## 1.5 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 1.5.2 Ensure Public Network Access Is Disabled for App Service Apps
**Platform:** Azure

**Rationale:** Disabling public network access ensures that the app is only accessible via private endpoints or VNet integration. This reduces the attack surface by preventing direct access from the public internet.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.14

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Networking`.
4. Ensure `Public network access` is set to `Disabled`.

**From Azure CLI**

```
az webapp show --resource-group <resource-group> --name <app-name> --query publicNetworkAccess
```

Ensure that `Disabled` is returned.

**Verification**

Evidence confirms public network access is disabled.

---

### 1.5.3 Ensure Public Network Access Is Disabled for App Service Slots
**Platform:** Azure

**Rationale:** Disabling public network access ensures that the app is only accessible via private endpoints or VNet integration. This reduces the attack surface by preventing direct access from the public internet.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.13

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Ensure `Public network access` is set to `Disabled`.

**From Azure CLI**

```
az webapp show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query publicNetworkAccess
```

Ensure that `Disabled` is returned.

**Verification**

Evidence confirms public network access is disabled.

---

### 1.5.4 Ensure Public Network Access Is Disabled for Function Apps
**Platform:** Azure

**Rationale:** Disabling public network access ensures that the app is only accessible via private endpoints or VNet integration. This reduces the attack surface by preventing direct access from the public internet.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.13

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Networking`.
4. Ensure `Public network access` is set to `Disabled`.

**From Azure CLI**

```
az functionapp show --resource-group <resource-group> --name <app-name> --query publicNetworkAccess
```

Ensure that `Disabled` is returned.

**Verification**

Evidence confirms public network access is disabled.

---

### 1.5.5 Ensure Public Network Access Is Disabled for Function App Slots
**Platform:** Azure

**Rationale:** Disabling public network access ensures that the app is only accessible via private endpoints or VNet integration. This reduces the attack surface by preventing direct access from the public internet.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.12

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Ensure `Public network access` is set to `Disabled`.

**From Azure CLI**

```
az functionapp show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query publicNetworkAccess
```

Ensure that `Disabled` is returned.

**Verification**

Evidence confirms public network access is disabled.

---

### 1.5.6 Ensure App Service Apps Are Integrated with a Virtual Network
**Platform:** Azure

**Rationale:** VNet integration enables the app to access resources in or through a virtual network without exposing them to the public internet. This improves security by keeping traffic within the Azure backbone network.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.18

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Networking`.
4. Under `Outbound Traffic`, verify `VNet integration` is configured.

**From Azure CLI**

```
az webapp vnet-integration list --resource-group <resource-group> --name <app-name>
```

Ensure that the output shows a VNet integration is configured.

**Verification**

Evidence confirms VNet integration is configured.

---

### 1.5.7 Ensure App Service Slots Are Integrated with a Virtual Network
**Platform:** Azure

**Rationale:** VNet integration enables the app to access resources in or through a virtual network without exposing them to the public internet. This improves security by keeping traffic within the Azure backbone network.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.14

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Under `Outbound Traffic`, verify `VNet integration` is configured.

**From Azure CLI**

```
az webapp vnet-integration list --resource-group <resource-group> --name <app-name> --slot <slot-name>
```

Ensure that the output shows a VNet integration is configured.

**Verification**

Evidence confirms VNet integration is configured.

---

### 1.5.8 Ensure Function Apps Are Integrated with a Virtual Network
**Platform:** Azure

**Rationale:** VNet integration enables the app to access resources in or through a virtual network without exposing them to the public internet. This improves security by keeping traffic within the Azure backbone network.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.14

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Networking`.
4. Under `Outbound Traffic`, verify `VNet integration` is configured.

**From Azure CLI**

```
az functionapp vnet-integration list --resource-group <resource-group> --name <app-name>
```

Ensure that the output shows a VNet integration is configured.

**Verification**

Evidence confirms VNet integration is configured.

---

### 1.5.9 Ensure Function App Slots Are Integrated with a Virtual Network
**Platform:** Azure

**Rationale:** VNet integration enables the app to access resources in or through a virtual network without exposing them to the public internet. This improves security by keeping traffic within the Azure backbone network.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.13

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Under `Outbound Traffic`, verify `VNet integration` is configured.

**From Azure CLI**

```
az functionapp vnet-integration list --resource-group <resource-group> --name <app-name> --slot <slot-name>
```

Ensure that the output shows a VNet integration is configured.

**Verification**

Evidence confirms VNet integration is configured.

---

### 1.5.10 Ensure All Traffic Is Routed Through VNet for App Service Apps
**Platform:** Azure

**Rationale:** By default, even with VNet integration, only RFC 1918 traffic is routed through the VNet. Enabling the "Route All" setting ensures all outbound traffic from the app flows through the VNet, allowing NSGs and UDRs to apply to all traffic for inspection and control.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.20

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Networking`.
4. Under `Outbound Traffic`, click `VNet integration`.
5. Ensure `Route All` is enabled.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --query vnetRouteAllEnabled
```

Ensure that `true` is returned.

**Verification**

Evidence confirms all traffic is routed through VNet.

---

### 1.5.11 Ensure All Traffic Is Routed Through VNet for App Service Slots
**Platform:** Azure

**Rationale:** By default, even with VNet integration, only RFC 1918 traffic is routed through the VNet. Enabling the "Route All" setting ensures all outbound traffic from the app flows through the VNet, allowing NSGs and UDRs to apply to all traffic for inspection and control.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.16

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Under `Outbound Traffic`, click `VNet integration`.
7. Ensure `Route All` is enabled.

**From Azure CLI**

```
az webapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query vnetRouteAllEnabled
```

Ensure that `true` is returned.

**Verification**

Evidence confirms all traffic is routed through VNet.

---

### 1.5.12 Ensure All Traffic Is Routed Through VNet for Function Apps
**Platform:** Azure

**Rationale:** By default, even with VNet integration, only RFC 1918 traffic is routed through the VNet. Enabling the "Route All" setting ensures all outbound traffic from the app flows through the VNet, allowing NSGs and UDRs to apply to all traffic for inspection and control.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.16

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Networking`.
4. Under `Outbound Traffic`, click `VNet integration`.
5. Ensure `Route All` is enabled.

**From Azure CLI**

```
az functionapp config show --resource-group <resource-group> --name <app-name> --query vnetRouteAllEnabled
```

Ensure that `true` is returned.

**Verification**

Evidence confirms all traffic is routed through VNet.

---

### 1.5.13 Ensure All Traffic Is Routed Through VNet for Function App Slots
**Platform:** Azure

**Rationale:** By default, even with VNet integration, only RFC 1918 traffic is routed through the VNet. Enabling the "Route All" setting ensures all outbound traffic from the app flows through the VNet, allowing NSGs and UDRs to apply to all traffic for inspection and control.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.15

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Networking`.
6. Under `Outbound Traffic`, click `VNet integration`.
7. Ensure `Route All` is enabled.

**From Azure CLI**

```
az functionapp config show --resource-group <resource-group> --name <app-name> --slot <slot-name> --query vnetRouteAllEnabled
```

Ensure that `true` is returned.

**Verification**

Evidence confirms all traffic is routed through VNet.

---

### 1.5.14 Ensure Private VNets Are Used for Container Instances
**Platform:** Azure

**Rationale:** Deploying container instances in a private VNet prevents exposure to the public internet. This ensures that container workloads are only accessible within the organization's network boundary, reducing the risk of unauthorized access.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 3.1

**Evidence**

**From Azure Portal**

1. Go to `Container instances`.
2. For each container group, click on its name.
3. Under `Settings`, click `Networking`.
4. Ensure the container group is deployed in a virtual network.

**From Azure CLI**

```
az container list --query '[*].{Name:name, ResourceGroup:resourceGroup, SubnetIds:subnetIds}'
```

Ensure `subnetIds` is populated for each container group.

**Verification**

Evidence confirms container instances are deployed in private VNets.

---

### 1.5.15 Ensure a Managed Identity Is Used for Container Instances
**Platform:** Azure

**Rationale:** Using managed identities for container instances eliminates the need to store credentials in code or configuration. This reduces the risk of credential exposure and simplifies the management of service-to-service authentication.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 3.2

**Evidence**

**From Azure Portal**

1. Go to `Container instances`.
2. For each container group, click on its name.
3. Under `Settings`, click `Identity`.
4. Ensure a managed identity (system-assigned or user-assigned) is configured.

**From Azure CLI**

```
az container list --query '[*].{Name:name, Identity:identity.type}'
```

Ensure the `Identity` field shows a managed identity type for each container group.

**Verification**

Evidence confirms managed identities are used for container instances.

---

### 1.5.16 Ensure Least Privilege for Container Instance Managed Identity
**Platform:** Azure

**Rationale:** The managed identity assigned to a container instance should have only the minimum permissions necessary. Over-privileged identities increase the blast radius if the container is compromised.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 3.3

**Evidence**

**From Azure Portal**

1. Go to `Container instances`.
2. For each container group, click on its name.
3. Under `Settings`, click `Identity`.
4. Note the managed identity.
5. Go to the resource(s) the container accesses and review role assignments for the identity.
6. Ensure the identity has only the minimum required permissions.

**From Azure CLI**

```
az role assignment list --assignee <managed-identity-principal-id> --query '[*].{Role:roleDefinitionName, Scope:scope}'
```

Review the roles assigned and ensure they follow least privilege.

**Verification**

Evidence confirms managed identities for container instances follow the principle of least privilege.

---

### 1.5.17 Ensure Public Network Access Is Disabled for Batch Accounts
**Platform:** Azure

**Rationale:** Disabling public network access for Batch accounts ensures that the management plane is only accessible through private endpoints. This reduces the risk of unauthorized access and data exfiltration from batch workloads.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 15.5

**Evidence**

**From Azure Portal**

1. Go to `Batch accounts`.
2. Click the name of a Batch account.
3. Under `Settings`, click `Networking`.
4. Ensure `Public network access` is set to `Disabled`.

**From Azure CLI**

```
az batch account show --name <batch-account> --resource-group <resource-group> --query publicNetworkAccess
```

Ensure that `Disabled` is returned.

**Verification**

Evidence confirms public network access is disabled for all Batch accounts.

---

### 1.5.18 Ensure VM Disk Network Access Is Not Set to Enable Public Access
**Platform:** Azure

**Rationale:** Disabling public access to VM disks prevents unauthorized users from accessing disk data over the internet. Disk export and upload operations should be restricted to private endpoints or trusted networks.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.4

**Evidence**

**From Azure Portal**

1. Go to `Disks`.
2. For each disk, click on its name.
3. Under `Settings`, click `Networking`.
4. Ensure `Network access` is NOT set to `Enable public access from all networks`.

**From Azure CLI**

```
az disk list --query '[*].{Name:name, ResourceGroup:resourceGroup, NetworkAccess:networkAccessPolicy}'
```

Ensure `NetworkAccess` is not set to `AllowAll`.

**Verification**

Evidence confirms VM disk network access is not set to allow public access from all networks.

---

### 1.5.19 Ensure VM Data Access Authentication Mode Is Enabled
**Platform:** Azure

**Rationale:** Enabling data access authentication mode ensures that all data plane access to managed disks requires Azure Active Directory authentication. This prevents anonymous access and ensures audit logging of disk operations.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 20.5

**Evidence**

**From Azure Portal**

1. Go to `Disks`.
2. For each disk, click on its name.
3. Under `Settings`, click `Networking`.
4. Ensure `Enable data access authentication mode` is checked.

**From Azure CLI**

```
az disk list --query '[*].{Name:name, ResourceGroup:resourceGroup, DataAccessAuthMode:dataAccessAuthMode}'
```

Ensure `DataAccessAuthMode` is set to `AzureActiveDirectory`.

**Verification**

Evidence confirms data access authentication mode is enabled for all VM disks.

## 1.6 Manage Default Accounts on Enterprise Assets and Software

### Description

Manage default accounts on enterprise assets and software, such as root, administrator, and other pre-configured vendor accounts. Example implementations can include: disabling default accounts or making them unusable.


### Rationale

Products typically ship with insecure defaults that, if not configured securely, can be used by malicious users to take over a system.


### Audit

---

### 1.6.3 Ensure Managed Identities Are Configured for App Service Apps
**Platform:** Azure

**Rationale:** Managed identities allow the application to authenticate to Azure services without storing credentials in code. Using managed identities eliminates the need for hard-coded credentials and reduces the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.13

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Identity`.
4. Ensure a managed identity (System assigned or User assigned) is configured and `Status` is `On`.

**From Azure CLI**

```
az webapp identity show --resource-group <resource-group> --name <app-name>
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are configured.

---

### 1.6.4 Ensure Managed Identities Are Configured for App Service Slots
**Platform:** Azure

**Rationale:** Managed identities allow the application to authenticate to Azure services without storing credentials in code. Using managed identities eliminates the need for hard-coded credentials and reduces the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.12

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Identity`.
6. Ensure a managed identity (System assigned or User assigned) is configured and `Status` is `On`.

**From Azure CLI**

```
az webapp identity show --resource-group <resource-group> --name <app-name> --slot <slot-name>
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are configured.

---

### 1.6.5 Ensure Managed Identities Are Configured for Function Apps
**Platform:** Azure

**Rationale:** Managed identities allow the application to authenticate to Azure services without storing credentials in code. Using managed identities eliminates the need for hard-coded credentials and reduces the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.12

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Identity`.
4. Ensure a managed identity (System assigned or User assigned) is configured and `Status` is `On`.

**From Azure CLI**

```
az functionapp identity show --resource-group <resource-group> --name <app-name>
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are configured.

---

### 1.6.6 Ensure Managed Identities Are Configured for Function App Slots
**Platform:** Azure

**Rationale:** Managed identities allow the application to authenticate to Azure services without storing credentials in code. Using managed identities eliminates the need for hard-coded credentials and reduces the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.11

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Identity`.
6. Ensure a managed identity (System assigned or User assigned) is configured and `Status` is `On`.

**From Azure CLI**

```
az functionapp identity show --resource-group <resource-group> --name <app-name> --slot <slot-name>
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are configured.

## 1.8 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit

---

### 1.8.1 REMOVED — Reclassified to Level 2 in CIS Azure Compute v2.0.1 (2.1.12)

**Status:** Removed — Reclassified to Level 2 in CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.12 (was: Ensure that Register with Azure Active Directory is enabled on App Service)

# 2 Identity and Access Management
## 2.1 Establish and Maintain a Data Recovery Process

### Description

Establish and maintain a data recovery process. In the process, address the scope of data recovery activities, recovery prioritization, and the security of backup data. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"Organizations need to establish and maintain data recovery practices sufficient to restore in-scope enterprise assets to a pre-incident and trusted state."


### Audit

---

### 2.1.1 Ensure the Key Vault is Recoverable
**Platform:** Azure

**Rationale:** There could be scenarios where users accidentally run delete/purge commands on Key Vault or an attacker/malicious user deliberately does so in order to cause disruption. Deleting or purging a Key Vault leads to immediate data loss, as keys encrypting data and secrets/certificates allowing access/services will become non-accessible. There are 2 Key Vault properties that play a role in permanent unavailability of a Key Vault:



1. `enableSoftDelete`:

Setting this parameter to "true" for a Key Vault ensures that even if Key Vault is deleted, Key Vault itself or its objects remain recoverable for the next 90 days. Key Vault/objects can either be recovered or purged (permanent deletion) during those 90 days. If no action is taken, the key vault and its objects will subsequently be purged.



2. `enablePurgeProtection`:

enableSoftDelete only ensures that Key Vault is not deleted permanently and will be recoverable for 90 days from date of deletion. However, there are scenarios in which the Key Vault and/or its objects are accidentally purged and hence will not be recoverable. Setting enablePurgeProtection to "true" ensures that the Key Vault and its objects cannot be purged.

Enabling both the parameters on Key Vaults ensures that Key Vaults and their objects cannot be deleted/purged permanently.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.8

**Evidence**

**From Azure Portal**



1. Go to `Key Vaults`
2. For each Key Vault
3. Click `Properties`
4. Ensure the status of soft-delete reads `Soft delete has been enabled on this key vault`

**From Azure CLI**



1. List all Resources of type Key Vaults:

  ```
  az resource list --query "[?type=='Microsoft.KeyVault/vaults']"

  ```

2. For Every Key Vault ID ensure check parameters `enableSoftDelete` and `enablePurgeProtection` are set to enabled.


```
az resource show --id /subscriptions/xxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx/resourceGroups/<resourceGroupName>/providers/Microsoft.KeyVault
/vaults/<keyVaultName>
```


**From PowerShell**

Get all Key Vaults.


```
Get-AzKeyVault
```


For each Key Vault run the following command.


```
Get-AzKeyVault -VaultName <Vault Name>
```


Examine the results of the above command for the `EnablePurgeProtection` setting and the `EnableSoftDelete` setting. Make sure both settings are set to `True`.

**Verification**

Evidence or test output indicates that the Key Vault is recoverable.

---

### 2.1.2 Ensure Key Vault Public Network Access is Disabled
**Platform:** Azure

**Rationale:** Disabling public network access for Azure Key Vault ensures that the Key Vault is not accessible over the public internet. By restricting access to private endpoints and selected virtual networks, the risk of unauthorized access to sensitive keys, secrets, and certificates is significantly reduced. This helps protect cryptographic material from exposure to internet-based threats.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.11

**Evidence**

**From Azure Portal**

1. Go to `Key Vaults`
2. For each Key Vault, click on `Networking`
3. Ensure that `Public network access` is set to `Disabled`

**From Azure CLI**

List all Key Vaults and check their public network access settings:

```
az keyvault list --query "[].{name:name, publicNetworkAccess:properties.publicNetworkAccess}"
```

Ensure that `publicNetworkAccess` is set to `Disabled` for all Key Vaults.

**Verification**

Evidence or test output indicates that public network access is disabled for all Key Vaults.

---

### 2.1.3 Ensure 'Purge protection' is Set to 'Enabled' for Azure Key Vault Managed HSM
**Platform:** Azure

**Rationale:** With purge protection disabled, a Managed HSM Contributor can delete and immediately purge the HSM, and a Managed HSM Crypto Officer can do the same to its keys. Unless a full HSM backup and its security domain are held, the key material is destroyed and all data encrypted with it becomes permanently unreadable, whether by mistake or sabotage.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.1.4

**Evidence**

**From Azure Portal:**

Note: Data-plane access is not required; Azure Resource Manager read access is sufficient. No Azure Portal method is given: the portal Properties page shows purge protection, but Microsoft documents enabling it for Managed HSM through Azure CLI and PowerShell only. Audit from Azure CLI Run the following command to list Managed HSMs:

```bash
az keyvault list --resource-type hsm --query "[].{name:name,
```

resourceGroup:resourceGroup}" --output table For each Managed HSM, run the following command to get the purge protection setting:

```bash
az keyvault show --resource-group <resource-group> --hsm-name <hsm-name> --query
```

properties.enablePurgeProtection --output tsv Ensure that true is returned. Audit from PowerShell Run the following command to list Managed HSMs:

```bash
Get-AzKeyVaultManagedHsm
```

For each Managed HSM, run the following command to get the purge protection setting:

```bash
Get-AzKeyVaultManagedHsm -ResourceGroupName <resource-group> -Name <hsm-name> |
```

Select-Object Name, EnablePurgeProtection Ensure that EnablePurgeProtection is True. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: c39ba22d-4428-4149-b981-70acb31fc383 - Name: 'Azure Key Vault Managed HSM should have purge protection enabled'

**Verification**

Evidence or CLI output confirms that `enablePurgeProtection` is set to `true` on all in-scope Azure Key Vault Managed HSM instances (or Managed HSM is not used).

## 2.4 Address Unauthorized Software

### Description

Ensure that unauthorized software is either removed from use on enterprise assets or receives a documented exception. Review monthly, or more frequently.


### Rationale

Actively manage (inventory, track, and correct) all software (operating systems and applications) on the network so that only authorized software is installed and can execute, and that unauthorized and unmanaged software is found and prevented from installation or execution.


### Audit

---

### 2.4.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (Entra app consent moved to CIS Microsoft 365 Foundations) (was: Ensure User consent for applications is set to Do not allow user consent)

---

### 2.4.2 REMOVED — Not in CIS Azure Foundations v5.0.0

**Status:** Removed — Not in CIS Azure Foundations v5.0.0 (was: Ensure that 'Users can add gallery apps to their Access Panel' is set to 'No')

---

### 2.4.3 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (Entra app registration moved to CIS Microsoft 365 Foundations) (was: Ensure That ‘Users Can Register Applications’ Is Set to ‘No’)

---

### 2.4.4 REMOVED — Removed from CIS Azure Foundations v7.0.0

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure Restrict Non-Admin Users from Creating Tenants is Set to Yes)

## 2.5 Establish and Maintain a Data Management Process

### Description

Establish and maintain a data management process. In the process, address data sensitivity, data owner, handling of data, data retention limits, and disposal requirements, based on sensitivity and retention standards for the enterprise. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Develop processes and technical controls to identify, classify, securely handle, retain, and dispose of data.


### Audit

---

### 2.5.1 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in RBAC Key Vaults
**Platform:** Azure

**Rationale:** Azure Key Vault enables users to store and use cryptographic keys within the Microsoft Azure environment. The `exp` (expiration date) attribute identifies the expiration date on or after which the key MUST NOT be used for encryption of new data, wrapping of new keys, and signing. By default, keys never expire. It is thus recommended that keys be rotated in the key vault and set an explicit expiration date for all keys to help enforce the key rotation. This ensures that the keys cannot be used beyond their assigned lifetimes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.2

**Evidence**

**From Azure Portal:**



1. Go to `Key vaults`.
2. For each Key vault, click on `Keys`.
3. In the main pane, ensure that an appropriate `Expiration date` is set for any keys that are `Enabled`.

**From Azure CLI:**

Get a list of all the key vaults in your Azure environment by running the following command:


```
az keyvault list
```


Then for each key vault listed ensure that the output of the below command contains Key ID (kid), enabled status as `true` and Expiration date (expires) is not empty or null:


```
az keyvault key list --vault-name <VaultName> --query '[*].{"kid":kid,"enabled":attributes.enabled,"expires":attributes.expires}'
```


**From PowerShell:**

Retrieve a list of Azure Key vaults:


```
Get-AzKeyVault
```


For each Key vault run the following command to determine which vaults are configured to use RBAC.


```
Get-AzKeyVault -VaultName <VaultName>
```


For each Key vault with the `EnableRbacAuthorizatoin` setting set to `True`, run the following command.


```
Get-AzKeyVaultKey -VaultName <VaultName>
```


Make sure the `Expires` setting is configured with a value as appropriate wherever the `Enabled` setting is set to `True`.

**Verification**

Evidence or test output indicates that an expiration date is set for all keys in RBAC key vaults and none of the expiration dates are more than 90 days in the future.

---

### 2.5.2 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in Non-RBAC Key Vaults.
**Platform:** Azure

**Rationale:** Azure Key Vault enables users to store and use cryptographic keys within the Microsoft Azure environment. The `exp` (expiration date) attribute identifies the expiration date on or after which the key MUST NOT be used for a cryptographic operation. By default, keys never expire. It is thus recommended that keys be rotated in the key vault and set an explicit expiration date for all keys. This ensures that the keys cannot be used beyond their assigned lifetimes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.3

**Evidence**

**From Azure Portal:**

1. Go to `Key vaults`.
2. For each Key vault, click on `Keys`.
3. In the main pane, ensure that the status of the key is `Enabled`.
4. For each enabled key, ensure that an appropriate `Expiration date` is set.

**From Azure CLI:**

Get a list of all the key vaults in your Azure environment by running the following command:


```
az keyvault list
```


For each key vault, ensure that the output of the below command contains Key ID (kid), enabled status as `true` and Expiration date (expires) is not empty or null:


```
az keyvault key list --vault-name <KEYVAULTNAME> --query '[*].{"kid":kid,"enabled":attributes.enabled,"expires":attributes.expires}'
```


**From PowerShell:**

Retrieve a list of Azure Key vaults:


```
Get-AzKeyVault
```


For each Key vault, run the following command to determine which vaults are configured to not use RBAC:


```
Get-AzKeyVault -VaultName <Vault Name>
```


For each Key vault with the `EnableRbacAuthorizatoin` setting set to `False` or empty, run the following command.


```
Get-AzKeyVaultKey -VaultName <Vault Name>
```


Make sure the `Expires` setting is configured with a value as appropriate wherever the `Enabled` setting is set to `True`.

**Verification**

Evidence or test output indicates that an expiration date is set for all keys in Non-RBAC key vaults and none of the expiration dates are more than 90 days in the future.

---

### 2.5.3 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in RBAC Key Vaults
**Platform:** Azure

**Rationale:** The Azure Key Vault enables users to store and keep secrets within the Microsoft Azure environment. Secrets in the Azure Key Vault are octet sequences with a maximum size of 25k bytes each. The `exp` (expiration date) attribute identifies the expiration date on or after which the secret MUST NOT be used. By default, secrets never expire. It is thus recommended to rotate secrets in the key vault and set an explicit expiration date for all secrets. This ensures that the secrets cannot be used beyond their assigned lifetimes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.4

**Evidence**

**From Azure Portal:**

1. Go to `Key vaults`.
2. For each Key vault, click on `Secrets`.
3. In the main pane, ensure that the status of the secret is `Enabled`.
4. For each enabled secret, ensure that an appropriate `Expiration date` is set.

**From Azure CLI:**

Ensure that the output of the below command contains ID (id), enabled status as `true` and Expiration date (expires) is not empty or null:


```
az keyvault secret list --vault-name <KEYVAULTNAME> --query '[*].{"kid":kid,"enabled":attributes.enabled,"expires":attributes.expires}'
```


**From PowerShell:**

Retrieve a list of Key vaults:


```
Get-AzKeyVault
```


For each Key vault, run the following command to determine which vaults are configured to use RBAC:


```
Get-AzKeyVault -VaultName <Vault Name>
```


For each Key vault with the `EnableRbacAuthorizatoin` setting set to `True`, run the following command:


```
Get-AzKeyVaultSecret -VaultName <Vault Name>
```


Make sure the `Expires` setting is configured with a value as appropriate wherever the `Enabled` setting is set to `True`.

**Verification**

Evidence or test output indicates that an expiration date is set for all secrets in RBAC key vaults and none of the expiration dates are more than 90 days in the future.

---

### 2.5.4 Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in Non-RBAC Key Vaults
**Platform:** Azure

**Rationale:** The Azure Key Vault enables users to store and keep secrets within the Microsoft Azure environment. Secrets in the Azure Key Vault are octet sequences with a maximum size of 25k bytes each. The `exp` (expiration date) attribute identifies the expiration date on or after which the secret MUST NOT be used. By default, secrets never expire. It is thus recommended to rotate secrets in the key vault and set an explicit expiration date for all secrets. This ensures that the secrets cannot be used beyond their assigned lifetimes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.5

**Evidence**

**From Azure Portal:**



1. Go to `Key vaults`.
2. For each Key vault, click on `Secrets`.
3. In the main pane, ensure that the status of the secret is `Enabled`.
4. Set an appropriate `Expiration date` on all secrets.

**From Azure CLI:**

Get a list of all the key vaults in your Azure environment by running the following command:


```
az keyvault list
```


For each key vault, ensure that the output of the below command contains ID (id), enabled status as `true` and Expiration date (expires) is not empty or null:


```
az keyvault secret list --vault-name <KEYVALUTNAME> --query '[*].{"kid":kid,"enabled":attributes.enabled,"expires":attributes.expires}'
```


**From PowerShell:**

Retrieve a list of Key vaults:


```
Get-AzKeyVault
```


For each Key vault run the following command to determine which vaults are configured to use RBAC:


```
Get-AzKeyVault -VaultName <Vault Name>
```


For each Key Vault with the `EnableRbacAuthorization` setting set to `False` or empty, run the following command.


```
Get-AzKeyVaultSecret -VaultName <Vault Name>
```


Make sure the `Expires` setting is configured with a value as appropriate wherever the `Enabled` setting is set to `True`.

**Verification**

Evidence or test output indicates that an expiration date is set for all secrets in Non-RBAC key vaults and none of the expiration dates are more than 90 days in the future.

---

### 2.5.5 Ensure Certificate Validity Period Does Not Exceed 12 Months
**Platform:** Azure

**Rationale:** Certificates with excessively long validity periods increase the risk of compromise going undetected and reduce the opportunity to update cryptographic algorithms. Limiting certificate validity to 12 months or less ensures regular rotation, reduces the window of exposure if a certificate's private key is compromised, and aligns with industry best practices for certificate lifecycle management.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.6

**Evidence**

**From Azure Portal**

1. Go to `Key vaults`
2. For each Key Vault, click on `Certificates`
3. For each certificate, review the validity period
4. Ensure that no certificate has a validity period exceeding 12 months

**From Azure CLI**

List all certificates in each Key Vault and check their validity periods:

```
az keyvault list --query "[].name" -o tsv
```

For each Key Vault:

```
az keyvault certificate list --vault-name <KeyVaultName> --query "[].{name:name, notBefore:attributes.notBefore, expires:attributes.expires}"
```

Calculate the validity period for each certificate and ensure it does not exceed 12 months.

**Verification**

Evidence or test output indicates that all certificate validity periods do not exceed 12 months.

## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 2.7.4 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (Entra guest access moved to CIS Microsoft 365 Foundations) (was: Ensure That 'Guest users access restrictions' is set to 'Guest user access is restricted to properties and memberships of their own directory objects')

---

### 2.7.23 Ensure the default management group for new subscriptions is not the root management group
**Platform:** Azure

**Rationale:** With the root management group as the default, a new subscription inherits only root- scope policy and role assignments, which organizations often keep minimal because they reach every resource in the tenant. Resources deployed before the subscription is moved run without the organization's guardrails, and compliance reporting scoped to child management groups does not cover them.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.8

**Evidence**

**From Azure Portal:**

Note: These steps require the Reader or Hierarchy Settings Administrator role on the root management group. Audit from Azure Portal
1. Navigate to Management groups.
2. Click the root management group (displayed by default as Tenant Root Group).
3. Click Settings.
4. Verify Default management group names a management group other than the root management group. The setting is non-compliant when it shows the root management group. Audit from Azure CLI Run the following command; the root management group ID equals the tenant ID:

```bash
az account management-group hierarchy-settings list --name <tenant-id>
```

Compliant output shows defaultManagementGroup naming a management group other than <tenant-id>. An empty result or value, or the root ID, is non-compliant. Audit from PowerShell Run the following command against the root management group:

```bash
Get-AzManagementGroupHierarchySetting -GroupName <tenant-id>
```

Compliant output shows DefaultManagementGroup naming a management group other than <tenant-id>. An empty value or the root ID is non-compliant.

**Verification**

Evidence or CLI output confirms that the default management group for new Azure subscriptions is set to a dedicated non-root management group.

---

### 2.7.24 Ensure the Default Network Access Rule for Key Vaults is Set to Deny
**Platform:** Azure

**Rationale:** With the default network access rule set to allow, the vault's data plane accepts connections from any internet address, and its virtual network and IP address rules have no effect, so the vault can appear network-restricted while it is not. A leaked token or a misassigned role can then be used against its keys, secrets, and certificates from anywhere.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.10

**Evidence**

**From Azure Portal:**

Note: Data-plane access is not required; Azure Resource Manager read access is sufficient. Audit from Azure Portal
1. Go to Key vaults.
2. Click the name of a key vault.
3. Under Settings, click Networking.
4. On the Firewalls and virtual networks tab, ensure that Allow access from: is set to Allow public access from specific virtual networks and IP addresses or Disable public access.
5. Repeat steps 1-4 for each key vault. Audit from Azure CLI Run the following command to list key vaults:

```bash
az keyvault list --resource-type vault --query "[].{name:name,
```

resourceGroup:resourceGroup}" --output table For each key vault, run the following command:

```bash
az keyvault show --resource-group <resource-group> --name <key-vault> --query
"{publicNetworkAccess:properties.publicNetworkAccess,
```

defaultAction:properties.networkAcls.defaultAction}" Ensure that defaultAction is Deny, or that publicNetworkAccess is Disabled. An empty defaultAction means that all networks are allowed. Audit from PowerShell Run the following command to list key vaults:

```bash
Get-AzKeyVault
```

For each key vault, run the following commands:

```bash
$vault = Get-AzKeyVault -ResourceGroupName <resource-group> -VaultName <key-vault>
$vault.PublicNetworkAccess
$vault.NetworkAcls.DefaultAction
```

Ensure that the default action is Deny, or that public network access is Disabled. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: 55615ac9-af46-4a59-874e-391cc3dfb490 - Name: 'Azure Key Vault should have firewall enabled or public network access disabled'

**Verification**

Evidence or CLI output confirms that the default network access rule (`networkAcls.defaultAction`) for all in-scope Azure Key Vaults is set to `Deny`.

## 2.8 Establish and Maintain a Secure Configuration Process

### **Description**

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### **Rationale**

"""This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."""


### **Audit**

---

### 2.8.1 Ensure Security Defaults is enabled on Azure Active Directory
**Platform:** Azure

**Rationale:** Security defaults provide secure default settings that we manage on behalf of organizations to keep customers safe until they are ready to manage their own identity security settings.

For example, doing the following:



* Requiring all users and admins to register for MFA.
* Challenging users with MFA - when necessary, based on factors such as location, device, role, and task.
* Disabling authentication from legacy authentication clients, which can’t do MFA.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.1

**Evidence**

**From Azure Portal**

To ensure security defaults is enabled in your directory:



1. From Azure Home select the Portal Menu.
2. Browse to `Azure Active Directory` > `Properties`.
3. Select `Manage security defaults`.
4. Verify the `Enable security defaults` toggle is `Yes`.

**Verification**

Evidence or test output indicates that security defaults is enabled on Azure Active Directory.

---

### 2.8.7 REMOVED — Removed from CIS Azure Foundations v7.0.0

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure That Account Lockout Threshold is Set Appropriately)

---

### 2.8.8 REMOVED — Removed from CIS Azure Foundations v7.0.0

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure That Account Lockout Duration is Set Appropriately)

---

### 2.8.9 Ensure Basic Auth Publishing Credentials Are Disabled for App Service Apps
**Platform:** Azure

**Rationale:** Basic authentication uses a username and password for publishing and deployment operations. These credentials can be intercepted or brute-forced. Disabling basic authentication forces the use of more secure methods such as Entra ID-based deployment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.1.4

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Basic Auth Publishing Credentials` is set to `Off`.

**From Azure CLI**

```
az resource show --resource-group <resource-group> --name ftp --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name> --query properties.allow
az resource show --resource-group <resource-group> --name scm --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name> --query properties.allow
```

Ensure both return `false`.

**Verification**

Evidence confirms basic auth publishing credentials are disabled.

---

### 2.8.10 Ensure Basic Auth Publishing Credentials Are Disabled for App Service Slots
**Platform:** Azure

**Rationale:** Basic authentication uses a username and password for publishing and deployment operations. These credentials can be intercepted or brute-forced. Disabling basic authentication forces the use of more secure methods such as Entra ID-based deployment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.2.4

**Evidence**

**From Azure Portal**

1. Go to `App Services`.
2. Click the name of an app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Configuration`.
6. Under `General settings`, ensure `Basic Auth Publishing Credentials` is set to `Off`.

**From Azure CLI**

```
az resource show --resource-group <resource-group> --name ftp --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name>/slots/<slot-name> --query properties.allow
az resource show --resource-group <resource-group> --name scm --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name>/slots/<slot-name> --query properties.allow
```

Ensure both return `false`.

**Verification**

Evidence confirms basic auth publishing credentials are disabled.

---

### 2.8.11 Ensure Basic Auth Publishing Credentials Are Disabled for Function Apps
**Platform:** Azure

**Rationale:** Basic authentication uses a username and password for publishing and deployment operations. These credentials can be intercepted or brute-forced. Disabling basic authentication forces the use of more secure methods such as Entra ID-based deployment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.3.3

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Settings`, click `Configuration`.
4. Under `General settings`, ensure `Basic Auth Publishing Credentials` is set to `Off`.

**From Azure CLI**

```
az resource show --resource-group <resource-group> --name ftp --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name> --query properties.allow
az resource show --resource-group <resource-group> --name scm --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name> --query properties.allow
```

Ensure both return `false`.

**Verification**

Evidence confirms basic auth publishing credentials are disabled.

---

### 2.8.12 Ensure Basic Auth Publishing Credentials Are Disabled for Function App Slots
**Platform:** Azure

**Rationale:** Basic authentication uses a username and password for publishing and deployment operations. These credentials can be intercepted or brute-forced. Disabling basic authentication forces the use of more secure methods such as Entra ID-based deployment.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 2.4.3

**Evidence**

**From Azure Portal**

1. Go to `Function Apps`.
2. Click the name of a function app.
3. Under `Deployment`, click `Deployment slots`.
4. Click the name of a slot.
5. Under `Settings`, click `Configuration`.
6. Under `General settings`, ensure `Basic Auth Publishing Credentials` is set to `Off`.

**From Azure CLI**

```
az resource show --resource-group <resource-group> --name ftp --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name>/slots/<slot-name> --query properties.allow
az resource show --resource-group <resource-group> --name scm --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app-name>/slots/<slot-name> --query properties.allow
```

Ensure both return `false`.

**Verification**

Evidence confirms basic auth publishing credentials are disabled.

## 2.9 Use Unique Passwords

### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.


### Audit

---

### 2.9.2 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (custom bad password list moved to CIS Microsoft 365 Foundations) (was: Ensure that a Custom Bad Password List is set to 'Enforce' for your Organization)

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.


### Audit

---

### 2.10.2 Ensure Guest Users Are Reviewed on a Regular Basis
**Platform:** Azure

**Rationale:** Guest users in the Azure AD are generally required for collaboration purposes in Office 365, and may also be required for Azure functions in enterprises with multiple Azure tenants. Guest users are typically added outside your employee on-boarding/off-boarding process and could potentially be overlooked indefinitely, leading to a potential vulnerability. To prevent this, guest users should be reviewed on a regular basis. During this audit, guest users should also be determined to not have administrative privileges.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.2

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu
2. Select `Azure Active Directory`
3. Select `Users`
4. Click on `Add filter`
5. Select `User type`
6. Select `Guest` from the Value dropdown
7. Click `Apply`
8. Audit the listed guest users

**From Azure CLI**


```
az ad user list --query "[?userType=='Guest']"
```


Ensure all users listed are still required and not inactive.

**From Azure PowerShell**


```
Get-AzureADUser |Where-Object {$_.UserType -like "Guest"} |Select-Object DisplayName, UserPrincipalName, UserType -Unique
```


**Verification**

Evidence or test output indicates there are no active guest users that have been inactive for greater than 90 days.

Developer states that they have reviewed guest users and that all users are still required and not inactive.

---

### 2.10.4 Ensure Disabled Accounts Do Not Have Permissions
**Platform:** Azure

**Rationale:** Disabled accounts should not retain access to resources, as this poses a security risk. Removing role assignments mitigates potential unauthorized access and enforces the principle of least privilege.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.5

**Evidence**

**From Azure Portal**

1. Go to `Microsoft Entra ID`.
2. Under `Manage`, click `Users`.
3. Click `Add filter`, select `Account enabled`, set the toggle to `No`, and click `Apply`.
4. For each disabled user account, click on the display name.
5. Click `Azure role assignments`.
6. Ensure that no read, write, or owner roles are assigned to the user account.

**From PowerShell**

```
$user = Get-AzureADUser -ObjectId <object-id>
$user.AccountEnabled
Get-AzRoleAssignment -ObjectId $user.ObjectId
```

If `AccountEnabled` is `False`, ensure no read, write, or owner roles are assigned.

**Verification**

Evidence confirms that disabled user accounts do not have read, write, or owner permissions.

---

### 2.10.5 Ensure 'Tenant Creator' Role Assignments Are Reviewed Periodically
**Platform:** Azure

**Rationale:** Unnecessary Tenant Creator role assignments increase the risk of privilege escalation and unauthorized access. Periodic review ensures assignments are accurate and appropriate.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.6

**Evidence**

**From Azure Portal**

1. Go to `Microsoft Entra ID`.
2. Under `Manage`, click `Roles and administrators`.
3. In the search bar, type `Tenant Creator`.
4. Click the role.
5. Review the assignments and ensure that they are appropriate.

**From Azure CLI**

There is no direct CLI command for this check. Use the Azure Portal procedure above.

**Verification**

Evidence confirms Tenant Creator role assignments have been reviewed and are appropriate.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.


### Audit

---

### 2.11.2 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure That 'Notify all admins when other admins reset their password?' is set to 'Yes')

---

### 2.11.3 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure That 'Restrict access to Azure AD administration portal' is Set to 'Yes')

---

### 2.11.4 Ensure That No Custom Subscription Administrator Roles Exist
**Platform:** Azure

**Rationale:** Classic subscription admin roles offer basic access management and include Account Administrator, Service Administrator, and Co-Administrators. It is recommended the least necessary permissions be given initially. Permissions can be added as needed by the account holder. This ensures the account holder cannot perform actions which were not intended.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.4

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu.
2. Select `Subscriptions`.
3. Select `Access control (IAM)`.
4. Select `Roles`.
5. Click `Type` and select `CustomRole` from the drop down menu.
6. Select `View` next to a role.
7. Select `JSON`.
8. Check for `assignableScopes` set to `/` or the subscription, and `actions` set to `*`.
9. Repeat steps 6-8 for each custom role.

**From Azure CLI**

List custom roles:


```
az role definition list --custom-role-only True
```


Check for entries with `assignableScope` of `/` or the `subscription`, and an action of `*`

**From PowerShell**


```
Connect-AzAccount
Get-AzRoleDefinition |Where-Object {($_.IsCustom -eq $true) -and ($_.Actions.contains('*'))}
```


Check the output for `AssignableScopes` value set to '/' or the subscription.

**Verification**

Evidence or test output indicates that no custom subscription administrator roles exist.

---

### 2.11.6 Ensure Administrative Accounts Are Separate and Cloud-Only
**Platform:** Azure

**Rationale:** Administrative accounts with elevated privileges should not be used for daily tasks such as reading email, browsing the web, or other non-administrative activities. Using dedicated cloud-only accounts for administration reduces the attack surface by ensuring that administrative credentials are not exposed to threats that target regular user activities. Separating administrative accounts from daily-use accounts limits the impact of a compromised user account.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.1

**Evidence**

**From Azure Portal**

1. Navigate to `Microsoft Entra ID` > `Roles and administrators`
2. Review accounts assigned to privileged roles (e.g., Global Administrator, Privileged Role Administrator)
3. Ensure that these accounts are dedicated administrative accounts and are not used for daily activities
4. Verify that administrative accounts are cloud-only (not synced from on-premises Active Directory)

**From Azure CLI**

List role assignments for privileged roles:

```
az role assignment list --all --query "[?contains(roleDefinitionName, 'Administrator') || contains(roleDefinitionName, 'Owner')].{principalName:principalName, roleDefinitionName:roleDefinitionName}"
```

Cross-reference the listed accounts to verify they are dedicated administrative accounts not used for daily tasks.

**Verification**

Evidence or test output indicates that administrative accounts are separate from daily-use accounts and are cloud-only.

---

### 2.11.7 Ensure User Access Administrator Role Assignment is Restricted and Limited
**Platform:** Azure

**Rationale:** The User Access Administrator role allows users to manage access to Azure resources by assigning roles. This is a highly privileged role that can be used to escalate privileges or grant unauthorized access. Restricting this role to a limited number of trusted individuals reduces the risk of unauthorized access management and ensures that role assignments are controlled and auditable.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.3

**Evidence**

**From Azure Portal**

1. Navigate to `Subscriptions`
2. Select a subscription
3. Click on `Access control (IAM)`
4. Click on `Role assignments`
5. Filter by Role: `User Access Administrator`
6. Review the list of users/groups assigned this role and ensure it is limited to authorized personnel only

**From Azure CLI**

List all User Access Administrator role assignments:

```
az role assignment list --all --query "[?roleDefinitionName=='User Access Administrator'].{principalName:principalName, principalType:principalType, scope:scope}"
```

Ensure the number of assignments is minimal and limited to authorized personnel.

**Verification**

Evidence or test output indicates that User Access Administrator role assignment is restricted and limited to authorized personnel.

---

### 2.11.8 Ensure a Regular Review of Privileged Role Assignments is Performed
**Platform:** Azure

**Rationale:** Privileged role assignments should be regularly reviewed to ensure that only authorized users retain elevated access. Over time, role assignments can accumulate as users change positions, leave the organization, or no longer require elevated privileges. Regular reviews help identify and remove unnecessary privileged access, reducing the risk of unauthorized actions and maintaining the principle of least privilege.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.4

**Evidence**

**From Azure Portal**

1. Navigate to `Microsoft Entra ID` > `Roles and administrators`
2. For each privileged role (e.g., Global Administrator, Privileged Role Administrator, Security Administrator):
   - Click on the role
   - Review the list of assigned users
   - Verify that each assignment is still necessary and appropriate
3. Check `Privileged Identity Management` (PIM) if available for access review configurations

**From Azure CLI**

List all privileged role assignments:

```
az role assignment list --all --query "[?contains(roleDefinitionName, 'Administrator') || contains(roleDefinitionName, 'Owner')].{principalName:principalName, roleDefinitionName:roleDefinitionName, createdOn:createdOn}"
```

Review the output to identify any stale or unnecessary privileged role assignments.

**Verification**

Evidence or test output indicates that a regular review of privileged role assignments has been performed and documented.

---

### 2.11.9 REMOVED — Removed from CIS Azure Foundations v7.0.0

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure Fewer Than 5 Users Have Global Administrator Assignment)

---

### 2.11.10 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (5.6)

**Status:** Removed — Reclassified to Level 2 in CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.6 (was: Ensure That 'Subscription Entering AAD Directory' and 'Subscription Leaving AAD Directory' Have 2-3 Owners)

---

### 2.11.28 Ensure there are between 2 and 3 Subscription Owners
**Platform:** Azure

**Rationale:** Limit the number of security principals (users, groups, service principals, and managed identities) assigned the Owner role to between 2 and 3. If groups are used, ensure their membership is tightly controlled and regularly reviewed to avoid privilege sprawl.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.7

**Evidence**

**From Azure Portal:**

Audit from Azure Portal
1. Go to Subscriptions.
2. Click the name of a subscription.
3. Click Access Controls (IAM).
4. Click Role assignments.
5. Click Role : All.
6. Click the arrow next to All.
7. Click Owner.
8. Ensure a minimum of 2 and a maximum of 3 members are returned.
9. Repeat steps 1-8 for each subscription. Audit from Azure CLI Run the following command to list members with role Owner at a given subscription scope:

```bash
az role assignment list --role Owner --scope /subscriptions/<subscription-id> --
```

query "[].{PrincipalName:principalName, Type:principalType}" Ensure a minimum of 2 and a maximum of 3 members are returned. For each Owner assignment, check: If principalType == Group, review group membership. If principalType == ServicePrincipal or ManagedIdentity, validate necessity and scope. Repeat for each subscription. Audit from PowerShell Run the following command to list members with role Owner at a given subscription scope:

```bash
Get-AzRoleAssignment -RoleDefinitionName Owner -Scope /subscriptions/<subscription-
```

id> Ensure a minimum of 2 and a maximum of 3 members are returned. Repeat for each subscription. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: 09024ccc-0c5f-475e-9457-b7c0d9ed487b - Name: 'There should be more than one owner assigned to your subscription'
- Policy ID: 4f11b553-d42e-4e3a-89be-32ca364cad4c - Name: 'A maximum of 3 owners should be designated for your subscription'

**Verification**

Evidence or CLI output confirms that each in-scope Azure subscription has between 2 and 3 users assigned the `Owner` role.

---

### 2.11.29 Ensure creating management groups requires write permission on the root management group
**Platform:** Azure

**Rationale:** With the setting off, any user or service principal in the tenant can create a management group under the root or default management group and receives the Owner role on it. A compromised low-privilege account thereby gains a persistent privileged scope in the hierarchy, holding Owner over any subscription later placed in that management group.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.9

**Evidence**

**From Azure Portal:**

Note: These steps require the Reader or Hierarchy Settings Administrator role on the root management group. Audit from Azure Portal
1. Navigate to Management groups.
2. Click the root management group (displayed by default as Tenant Root Group).
3. Click Settings.
4. Verify Require write permissions for creating new management groups is enabled. The setting is non-compliant when the toggle is off. Audit from Azure CLI Run the following command; the root management group ID equals the tenant ID:

```bash
az account management-group hierarchy-settings list --name <tenant-id>
```

Compliant output shows requireAuthorizationForGroupCreation set to true. An empty result, a missing value, or false is non-compliant. Audit from PowerShell Run the following command against the root management group:

```bash
Get-AzManagementGroupHierarchySetting -GroupName <tenant-id>
```

Compliant output shows RequireAuthorizationForGroupCreation set to true. An empty value or false is non-compliant.

**Verification**

Evidence or CLI output confirms that creating new Azure management groups requires explicit write permission on the tenant root management group (`requireAuthorizationForGroupCreation: true`).

---

### 2.11.30 Ensure Emergency Access Accounts Can Regain Azure Resource Access
**Platform:** Azure

**Rationale:** Because Entra ID and Azure RBAC are secured separately, a tenant can reach a state where no account holds Owner or User Access Administrator at any scope, after the last privileged account leaves or root-scope access is removed for least privilege. If no Global Administrator can sign in, no one can elevate access, and recovery depends on Microsoft support.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.10

**Evidence**

**From Azure Portal:**

Note: Enumerating Azure role assignments at the root scope (/) requires read access there — a Global Administrator can read elevated-access assignments, or the auditor elevates access to enumerate them and removes that elevation afterward, discounting their own temporary User Access Administrator assignment at / from the results. Audit from Azure Portal
1. In the Microsoft Entra admin center, go to Users and confirm at least two dedicated emergency access accounts exist that are cloud-only (on-premises sync not enabled), not assigned to named individuals, and hold the Global Administrator role as an active, permanent assignment (not PIM-eligible).
2. Open the recovery runbook and confirm it documents the elevate-access recovery and records a successful test within the last 90 days.
3. Confirm an alert rule is configured to fire on any sign-in by each emergency access account.
4. In the Azure portal, go to Management groups, select the Tenant Root Group, then Access control (IAM) > Role assignments, and confirm no emergency access account holds a standing Owner or User Access Administrator assignment. Within the retained (or exported) log period, confirm each past elevate-access entry was followed by its removal — in Microsoft Entra ID > Monitoring > Audit logs (Service filter Azure RBAC (Elevated Access), currently in preview) or in Monitor > Activity log with Activity set to Directory Activity (operation Assigns the caller to User Access Administrator role).
5. For each Conditional Access policy that blocks or restricts sign-in, confirm the emergency access accounts are excluded (for example through a dedicated group); report-only policies need no exclusion. The recommendation passes when at least two cloud-only emergency access accounts with active, permanent Global Administrator assignments and a runbook tested within 90 days are present, sign-in alerting is configured for each account, each account is excluded from the Conditional Access policies that block or restrict sign-in, and no emergency access account holds a standing Owner or User Access Administrator assignment at the root scope (/) or the Tenant Root Group, discounting any temporary elevation held by the auditor. Audit from Azure CLI List any standing privileged assignments at the root scope and the Tenant Root Group management group (its ID equals the tenant ID):

```bash
az role assignment list --scope "/" --query "[?roleDefinitionName=='Owner' ||
roleDefinitionName=='User Access Administrator'].{principal:principalName,
```

role:roleDefinitionName, scope:scope}" --output table

```bash
az role assignment list --scope
"/providers/Microsoft.Management/managementGroups/<tenant-root-group-id>" --query
"[?roleDefinitionName=='Owner' || roleDefinitionName=='User Access
```

Administrator'].{principal:principalName, role:roleDefinitionName, scope:scope}" -- output table Neither command should list an emergency access account; disregard the auditor's own temporary User Access Administrator entry at /. Audit from PowerShell List any standing privileged assignments at the root scope and the Tenant Root Group management group:

```bash
Get-AzRoleAssignment -Scope "/" | Where-Object { $_.RoleDefinitionName -in "Owner",
"User Access Administrator" }
Get-AzRoleAssignment -Scope
"/providers/Microsoft.Management/managementGroups/<tenant-root-group-id>" | Where-
```

Object { $_.RoleDefinitionName -in "Owner", "User Access Administrator" } Neither list should include an emergency access account; disregard the auditor's own temporary User Access Administrator entry at /.

**Verification**

Evidence confirms that documented Emergency Access (break-glass) accounts exist and are configured to regain Azure resource access if standard identity paths fail.

## 2.13 Establish an Access Revoking Process

### Description

Establish and follow a process, preferably automated, for revoking access to enterprise assets, through disabling accounts immediately upon termination, rights revocation, or role change of a user. Disabling accounts, instead of deleting accounts, may be necessary to preserve audit trails.


### Rationale

Ensuring that access grants are revoked when they're no longer needed reduces the target area for malicious users.


### Audit

---

### 2.13.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure that 'Number of days before users are asked to re-confirm their authentication information' is set to '90')

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit

---

### 2.14.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure That 'Number of methods required to reset' is set to '2')

---

### 2.14.2 Ensure that 'Require Multi-Factor Authentication to register or join devices with Azure AD' is set to 'Yes'
**Platform:** Azure

**Rationale:** Multi-factor authentication is recommended when adding devices to Azure AD. When set to `Yes`, users who are adding devices from the internet must first use the second method of authentication before their device is successfully added to the directory. This ensures that rogue devices are not added to the domain using a compromised user account. _Note:_ Some Microsoft documentation suggests using conditional access policies for joining a domain from certain whitelisted networks or devices. Even with these in place, using Multi-Factor Authentication is still recommended, as it creates a process for review before joining the domain.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.2

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu
2. Select `Azure Active Directory`
3. Select `Devices`
4. Select `Device settings`
5. Ensure that `Require Multi-Factor Authentication to register or join devices with Azure AD` is set to `Yes`

**Verification**

Evidence or test output indicates that `Require MFA to register or join devices with Azure AD `is set to `Yes`.

---

### 2.14.3 REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3)

**Status:** Removed — Consolidated into 2.14.10 (CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.3 covers all users) (was: Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Privileged Users)

---

### 2.14.4 Ensure that 'Allow users to remember multi-factor authentication on devices they trust' is Disabled
**Platform:** Azure

**Rationale:** Remembering Multi-Factor Authentication (MFA) for devices and browsers allows users to have the option to bypass MFA for a set number of days after performing a successful sign-in using MFA. This can enhance usability by minimizing the number of times a user may need to perform two-step verification on the same device. However, if an account or device is compromised, remembering MFA for trusted devices may affect security. Hence, it is recommended that users not be allowed to bypass MFA.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.4

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu
2. Select `Azure Active Directory`
3. Select `Users`
4. Click the `Per-user MFA` button on the top bar
5. Click on `service settings`
6. Ensure that `Allow users to remember multi-factor authentication on devices they trust` is not enabled

**Verification**

Evidence or test output indicates that `Allow users to remember MFA on devices they trust` is disabled.

---

### 2.14.5 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.4)

**Status:** Removed — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.4) (was: Ensure that A Multi-factor Authentication Policy Exists for All Users)

---

### 2.14.6 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.5)

**Status:** Removed — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.5) (was: Ensure Multi-factor Authentication is Required for Risky Sign-ins)

---

### 2.14.8 REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3)

**Status:** Removed — Consolidated into 2.14.10 (CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.3 covers all users) (was: Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Non-Privileged Users)

---

### 2.14.10 Ensure That Multi-Factor Authentication is Enabled for All Users
**Platform:** Azure

**Rationale:** Multi-factor authentication (MFA) adds a critical layer of security by requiring users to provide two or more forms of authentication before access is granted. Enabling MFA for all users, not just privileged or non-privileged subsets, ensures comprehensive protection across the entire organization. This prevents unauthorized access even if a user's password is compromised through phishing, brute force, or credential stuffing attacks.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.1.3

**Evidence**

**From Azure Portal**

1. From Azure Home select the Portal Menu
2. Select `Microsoft Entra ID` (Azure Active Directory)
3. Select `Users`
4. Select `All Users`
5. Click on `Per-User MFA` button on the top bar
6. Ensure that for all users, `MULTI-FACTOR AUTH STATUS` is `Enabled` or `Enforced`

Alternatively, check via Conditional Access policies:

1. Navigate to `Microsoft Entra ID` > `Security` > `Conditional Access`
2. Review policies to ensure an MFA policy exists targeting `All users`
3. Verify the policy is `Enabled` and requires MFA for sign-in

**Verification**

Evidence or test output indicates that multi-factor authentication is enabled for all users.

## 2.15 Require MFA for Remote Network Access

### Description

Require MFA for remote network access.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit

---

### 2.15.1 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.7)

**Status:** Removed — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.7) (was: Ensure that A Multi-factor Authentication Policy Exists for Administrative Groups)

---

### 2.15.2 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.6)

**Status:** Removed — Reclassified to Level 2 in CIS Azure Foundations v5.0.0 (Section 5.2.6) (was: Ensure that A Multi-factor Authentication Policy Exists for Azure Management)

## 2.17 Centralize Access Control

### Description

Centralize access control for all enterprise assets through a directory service or SSO provider, where supported.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit

---

### 2.17.1 REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365)

**Status:** Removed — Removed from CIS Microsoft Azure Foundations Benchmark v7.0.0 (was: Ensure that 'Notify users on password resets?' is set to 'Yes')

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.


### Audit

---

### 2.18.2 Ensure All Non-Privileged Role Assignments Are Reviewed Periodically
**Platform:** Azure

**Rationale:** To ensure the principle of least privilege is followed, non-privileged role assignments should be reviewed periodically to confirm that users are granted only the minimum level of permissions they need to perform their tasks.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.3.7

**Evidence**

**From Azure Portal**

1. Go to `Subscriptions`.
2. Click the name of a subscription.
3. Click `Access control (IAM)`.
4. Click `Role assignments`.
5. Click `Job function roles`.
6. For each role, ensure the assignments are appropriate.
7. Repeat for each subscription.

**From Azure CLI**

```
az role assignment list --scope /subscriptions/<subscription-id> --query '[*].{Principal:principalName, Role:roleDefinitionName}'
```

Review the output and ensure all assignments follow least privilege.

**Verification**

Evidence confirms non-privileged role assignments have been reviewed and are appropriate.

---

### 2.18.10 Ensure Role Assignment Management is Delegated with the 'Role Based Access Control Administrator' Role and Conditions
**Platform:** Azure

**Rationale:** User Access Administrator and an unconstrained Role Based Access Control Administrator let the holder assign any role, including Owner, to any principal at their scope, themselves included. A compromised or careless delegate can therefore take full control of every resource in that scope and hand assignment rights to others, with no limit short of removing the assignment.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 5.12

**Evidence**

**From Azure Portal:**

Audit from Azure Portal
1. Navigate to Subscriptions.
2. Select a subscription.
3. Click Access control (IAM).
4. Click Role assignments.
5. Click Privileged.
6. Verify that no User Access Administrator assignment with scope This resource is listed.
7. Verify that each Role Based Access Control Administrator assignment with scope This resource shows View/Edit in the Condition column.
8. Repeat steps 1-7 for each subscription. The portal cannot show a condition on an assignment inherited from a management group; audit management group, resource group, and resource scopes from Azure CLI or PowerShell. Audit from Azure CLI For each subscription, list User Access Administrator assignments and unconditioned Role Based Access Control Administrator assignments below the root scope:

```bash
az role assignment list --all --include-inherited --query "[?scope!='/' &&
(roleDefinitionName=='User Access Administrator' || (roleDefinitionName=='Role
Based Access Control Administrator' && condition==null))].{principal:principalName,
```

type:principalType, role:roleDefinitionName, scope:scope, id:id}" --output table A compliant result returns no rows. Any row is non-compliant. Audit from PowerShell For each subscription, list the same assignments:

```bash
Get-AzRoleAssignment | Where-Object { $_.Scope -ne '/' -and ($_.RoleDefinitionName
-eq 'User Access Administrator' -or ($_.RoleDefinitionName -eq 'Role Based Access
```

Control Administrator' -and -not $_.Condition)) } | Select-Object DisplayName, ObjectType, RoleDefinitionName, Scope, RoleAssignmentId A compliant result returns no output. Any output is non-compliant.

**Verification**

Evidence confirms that delegated role-assignment administration uses the `Role Based Access Control Administrator` role with ABAC conditions rather than broad `User Access Administrator` or `Owner` roles.

# 3 Logging and Monitoring
## 3.2 Tune Security Event Alerting Thresholds

### Description

Tune security event alerting thresholds monthly, or more frequently.


### Rationale

Tools must be tuned to reduce the prevalence of both false negatives and false positives.


### Audit

---

### 3.2.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure That 'Notify about alerts with the following severity' is Set to 'High')

---

### 3.2.2 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure That 'Notify About Alerts with Attack Paths Risk Level' is Set)

## 3.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.


### Audit

---

### 3.3.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure That 'All users with the following roles' is set to 'Owner')

---

### 3.3.2 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure 'Additional email addresses' is Configured with a Security Contact Email)

## 3.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 3.5.2 REMOVED — Not in CIS Azure Foundations v5.0.0 L1

**Status:** Removed — Not in CIS Azure Foundations v5.0.0 L1 (was: Ensure the Storage Container Storing the Activity Logs is not Publicly Accessible)

## 3.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 3.6.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure Any of the ASC Default Policy Settings are Not Set to 'Disabled')

## 3.7 Perform Automated Operating System Patch Management

### Description

Perform operating system updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit

---

### 3.7.1 REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP)

**Status:** Removed — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) is deferred uniformly across cloud providers (was: Ensure that Microsoft Defender Recommendation for 'Apply system updates' status is 'Completed')

## 3.8 Perform Automated Vulnerability Scans of Internal Enterprise Assets

### Description

Perform automated vulnerability scans of internal enterprise assets on a quarterly, or more frequent, basis. Conduct both authenticated and unauthenticated scans, using a SCAP-compliant vulnerability scanning tool.


### Rationale

Tools can help to identify vulnerabilities that require remediation.


### Audit

---

### 3.8.1 REMOVED — Removed from CIS Azure Foundations v5.0.0

**Status:** Removed — Removed from CIS Azure Foundations v5.0.0 (was: Ensure that Auto provisioning of 'Log Analytics agent for Azure VMs' is Set to 'On')

---

### 3.8.3 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure Azure Databricks Is Deployed in a Customer-Managed VNet)

---

### 3.8.4 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure NSGs Are Configured for Databricks Subnets)

---

### 3.8.5 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure Users and Groups Are Synced from Entra ID to Databricks)

---

### 3.8.6 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure Unity Catalog Is Configured for Azure Databricks)

---

### 3.8.7 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure PAT Usage Is Restricted and Expiry Is Enforced for Databricks)

---

### 3.8.8 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure Diagnostic Log Delivery Is Configured for Azure Databricks)

---

### 3.8.9 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure 'No Public IP' Is Enabled for Azure Databricks)

---

### 3.8.10 REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred)

**Status:** Removed — Moved from CIS Azure Foundations v7.0.0 to CIS Microsoft Azure AI & ML Services Benchmark (cloud AI/ML deferred uniformly) (was: Ensure Public Network Access Is Disabled for Azure Databricks)

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit

---

### 3.10.7 Ensure That Audit Logs are retained for a Minimum of 90 Days
**Platform:** Azure

**Rationale:** It is necesary to retain logs for a minimum time frame for security purposes (e.g., looking for evidence of exploitation given a potential vulnerability)

**External Reference:** CIS Controls v8, Section 8.10

**Evidence**

[Activity logs are retained for 90 days by default within Azure](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-insights#retention-period), therefore no evidence is required when running in Azure.


**Verification**

No verification is required for this requirement, so long as Microsoft's default log retention period remains greater than or equal to this requirement's specified retention period.

## 3.11 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit

---

### 3.11.3 Ensure that Azure Monitor Resource Logging is Enabled for All Services that Manage, Store, or Secure Confidential Data
**Platform:** Azure

**Rationale:** A lack of monitoring reduces the visibility into the data plane, and therefore an organization's ability to detect reconnaissance, authorization attempts or other malicious activity. Unlike Activity Logs, Resource Logs are not enabled by default. Specifically, without monitoring it would be impossible to tell which entities had accessed a data store that was breached. In addition, alerts for failed attempts to access APIs for Web Services or Databases are only possible when logging is enabled.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.4

**Evidence**

**From Azure Portal**

The specific steps for configuring resources within the Azure console vary depending on resource, but typically the steps are:



1. Go to the resource
2. Click on Diagnostic settings
3. In the blade that appears, click "Add diagnostic setting"
4. Configure the diagnostic settings
5. Click on Save

**From Azure CLI**

List all `resources` for a `subscription`


```
az resource list --subscription <subscription id>
```


For each `resource` run the following


```
az monitor diagnostic-settings list --resource <resource ID>
```


An empty result means that no `diagnostic settings` are configured for that resource. An error message means that the configured `diagnostic settings` are not supported for that resource.

**From PowerShell**

Get a list of `resources` in a `subscription` context and store in a variable


```
$resources = Get-AzResource
```


Loop through each `resource` to determine if a diagnostic setting is configured or not.


```
foreach ($resource in $resources) {$diagnosticSetting = Get-AzDiagnosticSetting -ResourceId $resource.id -ErrorAction "SilentlyContinue"; if ([string]::IsNullOrEmpty($diagnosticSetting)) {$message = "Diagnostic Settings not configured for resource: " + $resource.Name;Write-Output $message}else{$diagnosticSetting}}
```


A result of `Diagnostic Settings not configured for resource: <resource name>` means  that no `diagnostic settings` are configured for that resource. Otherwise, the output of the above command will show configured `Diagnostic Settings` for a resource.

**Verification**

Evidence or test output indicates that Azure Monitor Resource Logging is enabled for all services that support it.

---

### 3.11.4 Ensure that logging for Azure Key Vault is 'Enabled'
**Platform:** Azure

**Rationale:** Monitoring how and when key vaults are accessed, and by whom, enables an audit trail of interactions with confidential information, keys, and certificates managed by Azure Keyvault. Enabling logging for Key Vault saves information in an Azure storage account which the user provides. This creates a new container named insights-logs-auditevent automatically for the specified storage account. This same storage account can be used for collecting logs for multiple key vaults.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.1.4

**Evidence**

**From Azure Portal**



1. Go to `Key vaults`
2. For each Key vault
3. Go to `Diagnostic settings`
4. Click on `Edit Settings`
5. Ensure that `Archive to a storage account` is `Enabled`
6. Ensure that `AuditEvent` is checked, and the retention days is set to `180 days` or as appropriate

**From Azure CLI**

List all key vaults


```
az keyvault list
```


For each keyvault `id`


```
az monitor diagnostic-settings list --resource <id>
```


Ensure that `storageAccountId` is set as appropriate. Also, ensure that `category` and `days` are set. One of the sample outputs is as below.


```
"logs": [
 {
 "category": "AuditEvent",
 "enabled": true,
 "retentionPolicy": {
 "days": 180,
 "enabled": true
 }
 }
 ]
```


**From PowerShell**

List the key vault(s) in the subscription


```
Get-AzKeyVault
```


For each key vault, run the following:


```
Get-AzDiagnosticSetting -ResourceId <key vault resource ID>
```


Ensure that `StorageAccountId`, `ServiceBusRuleId`, `MarketplacePartnerId`, or `WorkspaceId` is set as appropriate. Also, ensure that `enabled` is set to `true`, and that `category` and `days` are set under the `Log` heading.

**Verification**

Evidence or test output indicates that logging for Azure Key Vault is enabled.

---

### 3.11.5 Ensure that Activity Log Alert exists for Create Policy Assignment
**Platform:** Azure

**Rationale:** Monitoring for create policy assignment events gives insight into changes done in "Azure policy - assignments" and can reduce the time it takes to detect unsolicited changes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.1

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **<code>Operation name=Microsoft.Authorization/policyAssignments/write</code></strong>
5. Click on the Alert <code>Name</code> associated with the previous step
6. Click on the Condition name of <strong><code>Whenever the Activity Log has an event with Category='Administrative', Signal name='Create policy assignment (policyAssignments)</code></strong>
7. In the Configure signal logic window, ensure the following is configured:
* Event level: <code>All selected</code>
* Status: <code>All selected</code>
* Event initiated by: <code>* (All services and users)</code>
1. Click <code>Done</code>
2. Back in the < Alert Name > window, review <code>Actions</code> to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

<strong>From Azure CLI</strong>


```
az monitor activity-log alert list --subscription <subscription ID> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Authorization/policyAssignments/write` in the output. If it's missing, generate a finding.

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Authorization/policyAssignments/write"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


If the output is empty, an `alert rule` for `Create Policy Assignments` is not configured.

**Verification**

Evidence or test output indicates that an activity log alert exists for Create Policy Assignment.

---

### 3.11.6 Ensure that Activity Log Alert exists for Delete Policy Assignment
**Platform:** Azure

**Rationale:** Monitoring for delete policy assignment events gives insight into changes done in "azure policy - assignments" and can reduce the time it takes to detect unsolicited changes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.2

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Authorization/policyAssignments/delete`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Delete policy assignment (policyAssignments)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription ID> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Authorization/policyAssignments/delete` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Authorization/policyAssignments/delete"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Delete Policy Assignment

---

### 3.11.7 Ensure that Activity Log Alert exists for Create or Update Network Security Group
**Platform:** Azure

**Rationale:** Monitoring for Create or Update Network Security Group events gives insight into network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.3

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Network/networkSecurityGroups/write`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Create or Update Network Security Group (networkSecurityGroups)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected<`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription ID> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Network/networkSecurityGroups/write` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Network/networkSecurityGroups/write"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Create or Update Network Security Group

---

### 3.11.8 Ensure that Activity Log Alert exists for Delete Network Security Group
**Platform:** Azure

**Rationale:** Monitoring for "Delete Network Security Group" events gives insight into network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.4

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Network/networkSecurityGroups/delete`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Delete Network Security Group (networkSecurityGroups)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription ID> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Network/networkSecurityGroups/delete` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Network/networkSecurityGroups/delete"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Delete Network Security Group

---

### 3.11.9 Ensure that Activity Log Alert exists for Create or Update Security Solution
**Platform:** Azure

**Rationale:** Monitoring for Create or Update Security Solution events gives insight into changes to the active security solutions and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.5

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Security/securitySolutions/write`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Security', Signal name='Create or Update Security Solutions (securitySolutions)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Security/securitySolutions/write` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Security/securitySolutions/write"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Create or Update Security Solution

---

### 3.11.10 Ensure that Activity Log Alert exists for Delete Security Solution
**Platform:** Azure

**Rationale:** Monitoring for Delete Security Solution events gives insight into changes to the active security solutions and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.6

**Evidence**

**From Azure Console**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Security/securitySolutions/delete`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Security', Signal name='Delete Security Solutions (securitySolutions)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Security/securitySolutions/delete` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Security/securitySolutions/delete"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Delete Security Solution

---

### 3.11.11 Ensure that Activity Log Alert exists for Create or Update SQL Server Firewall Rule
**Platform:** Azure

**Rationale:** Monitoring for Create or Update SQL Server Firewall Rule events gives insight into network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.7

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Sql/servers/firewallRules/write`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Create/Update server firewall rule (servers/firewallRules)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Sql/servers/firewallRules/write` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Sql/servers/firewallRules/write"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Create or Update SQL Server Firewall Rule

---

### 3.11.12 Ensure that Activity Log Alert exists for Delete SQL Server Firewall Rule
**Platform:** Azure

**Rationale:** Monitoring for Delete SQL Server Firewall Rule events gives insight into SQL network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.8

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Sql/servers/firewallRules/delete`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Delete server firewall rule (servers/firewallRules)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review <code>Actions</code> to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Sql/servers/firewallRules/delete` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Sql/servers/firewallRules/delete"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Delete SQL Server Firewall Rule

---

### 3.11.13 Ensure that Activity Log Alert exists for Create or Update Public IP Address rule
**Platform:** Azure

**Rationale:** Monitoring for Create or Update Public IP Address events gives insight into network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.9

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Network/publicIPAddresses/write`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Create or Update Public Ip Address (publicIPAddresses)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Network/publicIPAddresses/write` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Network/publicIPAddresses/write"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Create or Update Public IP Address Rule

---

### 3.11.14 Ensure that Activity Log Alert exists for Delete Public IP Address rule
**Platform:** Azure

**Rationale:** Monitoring for Delete Public IP Address events gives insight into network access changes and may reduce the time it takes to detect suspicious activity.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.10

**Evidence**

**From Azure Portal**



1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. In the Alerts window, click on `Alert rules`
4. Hover mouse over the values in the Condition column to find an alert where **`Operation name=Microsoft.Network/publicIPAddresses/delete`**
5. Click on the Alert `Name` associated with the previous step
6. Click on the Condition name of **`Whenever the Activity Log has an event with Category='Administrative', Signal name='Delete Public Ip Address (Microsoft.Network/publicIPAddresses)'`**
7. In the Configure signal logic window, ensure the following is configured:
   * Event level: `All selected`
   * Status: `All selected`
   * Event initiated by: `* (All services and users)`
8. Click `Done`
9. Back in the < Alert Name > window, review `Actions` to ensure that an Action group is assigned to notify the appropriate personnel in your organization.

**From Azure CLI**


```
az monitor activity-log alert list --subscription <subscription Id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf,Actions:actions}"
```


Look for `Microsoft.Network/publicIPAddresses/delete` in the output

**From PowerShell**


```
Get-AzActivityLogAlert -SubscriptionId <subscription ID>|where-object {$_.ConditionAllOf.Equal -match "Microsoft.Network/publicIPAddresses/delete"}|select-object Location,Name,Enabled,ResourceGroupName,ConditionAllOf
```


**Verification**

Evidence or test output indicates that an activity log alert exists for Delete Public IP Address Rule

---

### 3.11.15 Ensure a Diagnostic Setting Exists
**Platform:** Azure

**Rationale:** A diagnostic setting controls how a diagnostic log is exported. Diagnostic settings allow for the configuration of logs and metrics to be sent to various destinations such as Log Analytics workspaces, Storage Accounts, or Event Hubs. Ensuring a diagnostic setting exists for key resources is fundamental to maintaining visibility into the operational and security state of Azure resources.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.1.1

**Evidence**

**From Azure Portal**

1. Navigate to the `Monitor` blade
2. Click on `Diagnostic settings`
3. Ensure that a diagnostic setting exists for the subscription

**From Azure CLI**

List all diagnostic settings for the subscription:

```
az monitor diagnostic-settings subscription list --subscription <subscription-id>
```

Ensure that at least one diagnostic setting is configured and that logs are being sent to an appropriate destination (Log Analytics workspace, Storage Account, or Event Hub).

**Verification**

Evidence or test output indicates that a diagnostic setting exists for the subscription.

---

### 3.11.16 Ensure Diagnostic Setting Captures Appropriate Categories
**Platform:** Azure

**Rationale:** A diagnostic setting should capture all relevant log categories to ensure comprehensive audit logging. The categories include Administrative, Security, ServiceHealth, Alert, Recommendation, Policy, Autoscale, and ResourceHealth. Capturing all categories ensures that all relevant events are logged for security analysis and compliance purposes.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.1.2

**Evidence**

**From Azure Portal**

1. Navigate to the `Monitor` blade
2. Click on `Diagnostic settings`
3. Click on the existing diagnostic setting
4. Ensure that the following categories are enabled: Administrative, Security, ServiceHealth, Alert, Recommendation, Policy, Autoscale, and ResourceHealth

**From Azure CLI**

List diagnostic settings and review their categories:

```
az monitor diagnostic-settings subscription list --subscription <subscription-id> --query "[].logs"
```

Ensure that all required categories (Administrative, Security, ServiceHealth, Alert, Recommendation, Policy, Autoscale, ResourceHealth) are enabled.

**Verification**

Evidence or test output indicates that the diagnostic setting captures all appropriate categories.

---

### 3.11.17 Ensure a Service Health Alert Exists
**Platform:** Azure

**Rationale:** Service Health alerts notify you about Azure service incidents, planned maintenance, and health advisories that could impact your resources. Creating alerts for Service Health events ensures that the appropriate personnel are notified promptly about issues that could affect the availability and security of Azure resources.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.11

**Evidence**

**From Azure Portal**

1. Navigate to the `Monitor` blade
2. Click on `Alerts`
3. Click on `Alert rules`
4. Look for an alert rule with a condition targeting `Service Health`
5. Ensure the alert covers all service health event types (Service issue, Planned maintenance, Health advisories)
6. Verify that an appropriate Action Group is configured

**From Azure CLI**

List activity log alerts and look for service health alerts:

```
az monitor activity-log alert list --subscription <subscription-id> --query "[].{Name:name,Enabled:enabled,Condition:condition.allOf}"
```

Ensure that at least one alert rule exists with conditions targeting Service Health events.

**Verification**

Evidence or test output indicates that a service health alert exists covering all relevant event types.

---

### 3.11.19 Ensure Diagnostics Logs Are Enabled for Batch Accounts
**Platform:** Azure

**Rationale:** Diagnostic logs for Batch accounts provide critical information about operations, errors, and security events. These logs are essential for troubleshooting, auditing, and detecting potentially malicious activity.

**External Reference:** CIS Microsoft Azure Compute Services Benchmark v2.0.1, Section 15.7

**Evidence**

**From Azure Portal**

1. Go to `Batch accounts`.
2. Click the name of a Batch account.
3. Under `Monitoring`, click `Diagnostic settings`.
4. Ensure a diagnostic setting is configured with appropriate log categories.

**From Azure CLI**

```
az monitor diagnostic-settings list --resource <batch-account-resource-id>
```

Ensure diagnostic settings are configured.

**Verification**

Evidence confirms diagnostic logs are enabled for all Batch accounts.

---

### 3.11.24 Ensure that Activity Log Alert Exists for Create Role Assignment
**Platform:** Azure

**Rationale:** A role assignment grants a principal its permissions at the assigned scope, so a new Owner, Contributor or User Access Administrator assignment is a privilege escalation that changes no protected resource. Without an alert, the grant goes unnoticed until the next access review, and the new access can be used and removed before then.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.12

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope and must keep the subscription in the rule's scope: role assignments made on the subscription itself are logged with resource IDs directly under /subscriptions/<subscription- id>/providers/, and a rule's scopes match resource-ID prefixes, so a resource group or resource scope cannot see them. Broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.Authorization/roleAssignments/write.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Create role assignment' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.Authorization/roleAssignments/write']].{Name:name,ResourceGroup:
```

resourceGroup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:sc opes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id>, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.Authorization/roleAssignments/write' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.Authorization/roleAssignments/write` (Create Role Assignment).

---

### 3.11.25 Ensure that Activity Log Alert Exists for Delete Role Assignment
**Platform:** Azure

**Rationale:** Deleting a role assignment removes a principal's access without touching any protected resource. An attacker can remove the assignments of legitimate administrators or responders to slow the response, or remove an assignment they granted themselves to hide the escalation, and neither change is visible until someone reviews the assignments.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.13

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope and must keep the subscription in the rule's scope: role assignments made on the subscription itself are logged with resource IDs directly under /subscriptions/<subscription- id>/providers/, and a rule's scopes match resource-ID prefixes, so a resource group or resource scope cannot see them. Broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.Authorization/roleAssignments/delete.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Delete role assignment' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.Authorization/roleAssignments/delete']].{Name:name,ResourceGroup
```

:resourceGroup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:s copes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id>, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.Authorization/roleAssignments/delete' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.Authorization/roleAssignments/delete` (Delete Role Assignment).

---

### 3.11.26 Ensure that Activity Log Alert Exists for Create or Update Policy Exemption
**Platform:** Azure

**Rationale:** A policy exemption removes a resource or scope from evaluation by a policy or initiative assignment, so a Deny effect stops blocking and an Audit effect stops reporting, while the assignment itself is unchanged. Compliance views then show the resource as Exempt rather than Non-compliant, which hides a deliberately weakened configuration from routine compliance review.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.14

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope and must keep the subscription in the rule's scope: policy exemptions made on the subscription itself are logged with resource IDs directly under /subscriptions/<subscription- id>/providers/, and a rule's scopes match resource-ID prefixes, so a resource group or resource scope cannot see them. Broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.Authorization/policyExemptions/write.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Create policy exemption' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.Authorization/policyExemptions/write']].{Name:name,ResourceGroup
```

:resourceGroup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:s copes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id>, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.Authorization/policyExemptions/write' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.Authorization/policyExemptions/write` (Create or Update Policy Exemption).

---

### 3.11.27 Ensure that Activity Log Alert Exists for Delete Diagnostic Setting
**Platform:** Azure

**Rationale:** A diagnostic setting is what sends resource logs and the activity log to a workspace, storage account or event hub. Deleting one silently stops that export, which blinds the detections and retention that depend on it, and disabling cloud logs is a documented defense evasion technique used before acting on the resources those logs covered.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.15

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope and must keep the subscription in the rule's scope: diagnostic settings on the subscription itself, which export its activity log, are logged with resource IDs directly under /subscriptions/<subscription-id>/providers/, and a rule's scopes match resource-ID prefixes, so a resource group or resource scope cannot see them. Broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.Insights/diagnosticSettings/delete.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Delete diagnostic setting' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.Insights/diagnosticSettings/delete']].{Name:name,ResourceGroup:r
```

esourceGroup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:sco pes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id>, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.Insights/diagnosticSettings/delete' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.Insights/diagnosticSettings/delete` (Delete Diagnostic Setting).

---

### 3.11.28 Ensure that Activity Log Alert Exists for Delete Resource Lock
**Platform:** Azure

**Rationale:** A CanNotDelete or ReadOnly lock blocks deletion or modification for every user regardless of role, so removing it is the step that comes before deleting or overwriting a locked resource. Without an alert, the lock removal and the destructive change that follows can happen minutes apart with no notification in between.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.16

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope and must keep the subscription in the rule's scope: locks on the subscription itself are logged with resource IDs directly under /subscriptions/<subscription-id>/providers/, and a rule's scopes match resource-ID prefixes, so a resource group or resource scope cannot see them. Broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.Authorization/locks/delete.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Delete management locks' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.Authorization/locks/delete']].{Name:name,ResourceGroup:resourceG
```

roup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:scopes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id>, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.Authorization/locks/delete' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.Authorization/locks/delete` (Delete Resource Lock).

---

### 3.11.29 Ensure that Activity Log Alert Exists for Update Key Vault Access Policy
**Platform:** Azure

**Rationale:** On a vault that uses the access policy permission model, an access policy grants data plane permissions to keys, secrets and certificates, and any principal with key vault write permission, such as Contributor, can grant itself that access. An added or widened policy therefore exposes the vault's secrets while appearing as a routine vault change.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 6.1.2.17

**Evidence**

**From Azure Portal:**

Note: This recommendation is written at subscription scope; narrow it (one or more resource groups or resources as the rule's scope) or broaden it (the same rule in every subscription) to fit the scoping decision the organization records for it, as the 'Logging and Monitoring' section overview describes. A resource group or resource scope does not see operations on the subscription itself, and without a recorded decision the subscription scope applies. No built-in Azure Policy definition audits an activity log alert for this operation. Audit from Azure Portal
1. Navigate to Monitor.
2. Click Alerts.
3. Click Alert rules.
4. Select a subscription in the Subscription filter.
5. Ensure an enabled alert rule exists where the Condition column contains Operation name=Microsoft.KeyVault/vaults/accessPolicies/write.
6. Click the name of that alert rule.
7. Ensure the Condition panel displays Whenever the Activity Log has an event with Category='Administrative', Operation name='Update Access Policy' and does not filter on Level, Status or Caller.
8. Ensure the rule's Scope includes the subscription itself, or covers the narrower scope recorded in the organization's scoping decision.
9. Ensure the Actions panel lists an action group that notifies the appropriate personnel.
10. Repeat steps 4-9 for each subscription. Audit from Azure CLI Run the following command for each subscription:

```bash
az monitor activity-log alert list --subscription <subscription-id> --query
"[?enabled && condition.allOf[?field=='operationName' &&
equals=='Microsoft.KeyVault/vaults/accessPolicies/write']].{Name:name,ResourceGroup
```

:resourceGroup,Condition:condition.allOf,ActionGroups:actions.actionGroups,Scopes:s copes}" Ensure a returned rule has Scopes including /subscriptions/<subscription- id> or covering the narrower scope recorded in the organization's scoping decision, no condition other than category Administrative and the operationName, and a non-empty ActionGroups. If none is returned, the subscription is non-compliant. Audit from PowerShell Run the following command for each subscription:

```bash
Get-AzActivityLogAlert -SubscriptionId <subscription-id> | Where-Object
{ $_.Enabled -and $_.ConditionAllOf.Equal -contains
'Microsoft.KeyVault/vaults/accessPolicies/write' } | Select-Object
```

Name,ResourceGroupName,Scope,ConditionAllOf,ActionGroup Ensure a returned rule has Scope including the subscription itself or covering the narrower scope recorded in the organization's scoping decision, no entry in ConditionAllOf other than category Administrative and the operationName, and a non-empty ActionGroup. If none is returned, the subscription is non-compliant.

**Verification**

Evidence or CLI output confirms that an enabled Azure Activity Log Alert exists for `Microsoft.KeyVault/vaults/accessPolicies/write` (Update Key Vault Access Policy).

---

### 3.11.30 Ensure that Logging for Azure Key Vault Managed HSM is 'Enabled'
**Platform:** Azure

**Rationale:** Without a diagnostic setting, the HSM's key operations, local role assignment changes, and security domain downloads leave no retained record. Misuse of a key, an over- broad role assignment, or a security domain export by an insider then cannot be detected or attributed, for the keys that protect an estate's most sensitive data.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.3.1.2

**Evidence**

**From Azure Portal:**

Note: Data-plane access is not required; Azure Resource Manager read access is sufficient. Audit from Azure Portal
1. Go to Managed HSM Pools.
2. Click the name of a Managed HSM.
3. Under Monitoring, click Diagnostic settings.
4. Click Edit setting next to a diagnostic setting.
5. Ensure that a destination is configured.
6. Ensure that audit or allLogs is checked under Category groups, or that the AuditEvent category is checked.
7. Repeat steps 1-6 for each Managed HSM. Audit from Azure CLI List Managed HSMs:

```bash
az keyvault list --resource-type hsm --query "[].id" --output tsv
```

For each Managed HSM, list its diagnostic settings:

```bash
az monitor diagnostic-settings list --resource <managed-hsm-resource-id>
```

Ensure that at least one setting has a destination (workspaceId, storageAccountId, eventHubAuthorizationRuleId, or marketplacePartnerId) and an enabled logs entry for the audit or allLogs category group or the AuditEvent category. Audit from PowerShell List Managed HSMs:

```bash
Get-AzKeyVaultManagedHsm | Select-Object Name, ResourceId
```

For each Managed HSM, list its diagnostic settings:

```bash
Get-AzDiagnosticSetting -ResourceId <managed-hsm-resource-id> |
```

Select-Object Name, WorkspaceId, StorageAccountId, EventHubAuthorizationRuleId, MarketplacePartnerId, @{Name = 'EnabledLogs'; Expression = { ($_.Log | Where-Object

```bash
{ $_.Enabled } | ForEach-Object { if ($_.CategoryGroup) { $_.CategoryGroup } else
{ $_.Category } }) -join ', ' }}
```

Ensure that at least one setting shows a destination and EnabledLogs containing audit, allLogs, or AuditEvent. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: a2a5b911-5617-447e-a49e-59dbe0e0434b - Name: 'Resource logs in Azure Key Vault Managed HSM should be enabled' This Policy does not check the destination, and it reports a setting that sends logs to a storage account with legacy retention enabled for fewer than 365 days as non- compliant; confirm those cases with the Azure CLI or PowerShell method.

**Verification**

Evidence or CLI output confirms that diagnostic logging is enabled for all in-scope Azure Key Vault Managed HSM instances (or Managed HSM is not used).

# 4 Networking

## 4.1 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 4.1.4 Ensure the SSL Policy's 'Min protocol version' is Set to 'TLSv1_2' or Higher on Azure Application Gateway
**Platform:** Azure

**Rationale:** In NIST SP 800-52 Rev. 2, NIST has mandated that servers that support both government-only applications as well as citizen or business-facing applications "shall be configured to use [or negotiate] TLS 1.2 and should be configured to use [or negotiate] TLS 1.3 as well." Further, NIST specifies that "agencies shall support TLS 1.3 by January 1, 2024 [for both government-only and citizen or business-facing applications]." In general, NIST indicates that "servers that support TLS 1.3 should be configured to use TLS 1.2 as well. However, TLS 1.2 may be disabled on servers that support TLS 1.3 [if TLS 1.2 is not needed for interoperability]." POST-QUANTUM CRYPTOGRAPHY: TLS v1.3 introduces cryptographic suites which make Post-Quantum Cryptography (PQC) algorithms accessible. Where possible, TLS v1.3 should be implemented as the sole protocol in use for the security of data in transit, but only if TLS 1.2 interoperability is not required. These protocols are outdated, vulnerable, and shall not be used: TLS 1.0, TLS 1.1, SSL 2.0, SSL 3.0.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.2.2

**Evidence**

**From Azure Portal:**

Audit from Azure Portal
1. Navigate to Application gateways.
2. Click the name of an application gateway.
3. Under Settings, click Listeners.
4. Under SSL Policy, ensure Min protocol version is TLSv1_2 or TLSv1_3.
5. Under Settings, click SSL settings.
6. Click the name of an SSL profile.
7. Click the SSL Policy tab.
8. If Enable listener-specific SSL Policy is checked, ensure Min protocol version is TLSv1_2 or TLSv1_3.
9. Repeat steps 6-8 for each SSL profile.
10. Repeat steps 1-9 for each application gateway. A Min protocol version of TLSv1_0 or TLSv1_1 is non-compliant. Audit from Azure CLI List the SSL policies of every gateway and SSL profile:

```bash
az network application-gateway list --query "[].{name:name,
```

policyType:sslPolicy.policyType, policyName:sslPolicy.policyName, minProtocolVersion:sslPolicy.minProtocolVersion, sslProfiles:sslProfiles[].{name:name, policyType:sslPolicy.policyType, policyName:sslPolicy.policyName, minProtocolVersion:sslPolicy.minProtocolVersion}}" Any minProtocolVersion of TLSv1_0 or TLSv1_1, or policyName of AppGwSslPolicy20150501 or AppGwSslPolicy20170401, is non-compliant. Any other result is compliant; an empty gateway policy uses the default. Audit from PowerShell List the SSL policies of every gateway and SSL profile:

```bash
Get-AzApplicationGateway | ForEach-Object {
$gw = $_
[pscustomobject]@{ Gateway = $gw.Name; Scope = 'Gateway'; PolicyType =
$gw.SslPolicy.PolicyType; PolicyName = $gw.SslPolicy.PolicyName; MinProtocolVersion
```

= $gw.SslPolicy.MinProtocolVersion } foreach ($p in $gw.SslProfiles) {

```bash
[pscustomobject]@{ Gateway = $gw.Name; Scope = $p.Name; PolicyType =
$p.SslPolicy.PolicyType; PolicyName = $p.SslPolicy.PolicyName; MinProtocolVersion =
$p.SslPolicy.MinProtocolVersion }
}
} | Format-Table
```

Any MinProtocolVersion of TLSv1_0 or TLSv1_1, or PolicyName of AppGwSslPolicy20150501 or AppGwSslPolicy20170401, is non-compliant. Any other result is compliant. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: 6313cbe8-6fb7-451b-a9e3-3f23b59843ca - Name: 'Azure Application Gateway should be running TLS version 1.2 or newer' [Preview]

**Verification**

Evidence or CLI output confirms that every in-scope Azure Application Gateway SSL policy enforces a minimum protocol version of `TLSv1_2` or higher (or Application Gateway is not used).

## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 4.2.6 Ensure Public IP Addresses Are Evaluated Periodically
**Platform:** Azure

**Rationale:** Public IP Addresses allocated to the tenant should be periodically reviewed for necessity. Public IP Addresses that are not intentionally assigned and controlled present a publicly facing vector for threat actors and significant risk to the tenant.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.3

**Evidence**

**From Azure Portal**

1. Open the `All Resources` blade.
2. Click `Add Filter` and select: Filter: `Type`, Operator: `Equals`, Value: `Public IP address`.
3. Click `Apply`.
4. For each Public IP address, review the `Associated to` field and determine if the associated resource is still relevant.

**From Azure CLI**

```
az network public-ip list
```

For each Public IP address, review the associated resource and ensure it is still necessary.

**Verification**

Evidence confirms all Public IP addresses have been reviewed and are necessary, with appropriate controls in place for associated resources.

---

### 4.2.14 Ensure 'Shareable Link' is Disabled on Azure Bastion Hosts
**Platform:** Azure

**Rationale:** A shareable link exposes a virtual machine's RDP or SSH sign-in to anyone who obtains the URL, with no Microsoft Entra ID authentication, Conditional Access, or Azure role assignment in front of it. A leaked or forwarded link leaves only the virtual machine's local credentials between an attacker and an interactive session until the link expires or is deleted.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.4.2

**Evidence**

**From Azure Portal:**

Note: No built-in Azure Policy definition evaluates the Shareable Link setting, so this recommendation has no Azure Policy method. Audit from Azure Portal
1. Go to Bastions.
2. Click the name of a Bastion host.
3. Click Configuration.
4. Confirm Tier is Standard or Premium; Basic and Developer hosts are out of scope.
5. Ensure Shareable Link is not selected.
6. Repeat steps 1-5 for each Bastion host. Audit from Azure CLI List the SKU and Shareable Link setting of every Bastion host:

```bash
az network bastion list --query "[].{Name:name, ResourceGroup:resourceGroup,
```

Sku:sku.name, ShareableLink:enableShareableLink}" --output table Ensure no Standard or Premium host returns True for ShareableLink; False or an empty value is compliant. Audit from PowerShell List the SKU and Shareable Link setting of every Bastion host:

```bash
Get-AzBastion | Select-Object Name, ResourceGroupName, @{n='Sku'; e={$_.Sku.Name}},
```

EnableShareableLink Ensure no Standard or Premium host returns True for EnableShareableLink; False or an empty value is compliant.

**Verification**

Evidence or CLI output confirms that `enableShareableLink` is disabled (`false`) on all in-scope Azure Bastion hosts (or Azure Bastion is not used).

---

### 4.2.15 Ensure Azure DDoS Protection is Enabled on Public IP Addresses
**Platform:** Azure

**Rationale:** Without IP Protection or Network Protection, a public IP address relies only on Azure DDoS infrastructure protection, whose mitigation thresholds are set for the platform rather than the application. Attack traffic below those thresholds can still exhaust the bandwidth, connections, or compute behind the address, and no attack telemetry, alerting, or mitigation report is produced.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 8.5

**Evidence**

**From Azure Portal:**

Note: Exclude public IP addresses that Azure DDoS Protection does not support, such as those attached to a NAT gateway. Audit from Azure Portal
1. Go to Public IP addresses.
2. Click the name of a public IP address.
3. In the Overview pane, select the Properties tab, then click DDoS protection.
4. Ensure Protection status shows that the public IP address is protected.
5. Repeat steps 1-4 for each public IP address. Audit from Azure CLI Run the following command to list the DDoS protection mode of each public IP address:

```bash
az network public-ip list --query "[].{Name:name, ResourceGroup:resourceGroup,
```

ProtectionMode:ddosSettings.protectionMode}" --output table A value of Enabled means the address is protected directly. For any other or empty value, run the following command:

```bash
az network public-ip ddos-protection show --resource-group <resource-group> --name
```

<public-ip-address> --query isWorkloadProtected Ensure True is returned. Audit from PowerShell Run the following command to list the DDoS protection mode of each public IP address:

```bash
Get-AzPublicIpAddress | Select-Object Name, ResourceGroupName,
```

@{Name='ProtectionMode'; Expression={$_.DdosSettings.ProtectionMode}} A value of Enabled means the address is protected directly. For any other or empty value, run the following command: (Invoke-AzRestMethod -Method POST -Path "/subscriptions/<subscription- id>/resourceGroups/<resource- group>/providers/Microsoft.Network/publicIPAddresses/<public-ip- address>/ddosProtectionStatus?api-version=2026-01-01" -WaitForCompletion).Content | ConvertFrom-Json | Select-Object isWorkloadProtected Ensure True is returned.

**Verification**

Evidence or CLI output confirms that Azure DDoS Protection is enabled on all in-scope public IP addresses / VNets requiring public exposure.

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 4.3.1 Ensure that RDP access from the Internet is evaluated and restricted
**Platform:** Azure

**Rationale:** The potential security problem with using RDP over the Internet is that attackers can use various brute force techniques to gain access to Azure Virtual Machines. Once the attackers gain access, they can use a virtual machine as a launch point for compromising other machines on an Azure Virtual Network or even attack networked devices outside of Azure.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.1

**Evidence**

**From Azure Portal**



1. For each VM, open the `Networking` blade
2. Verify that the `INBOUND PORT RULES` **does not** have a rule for RDP such as
   * port = `3389`,
   * protocol = `TCP`,
   * Source = `Any` OR `Internet`

**From Azure CLI**

List Network security groups with corresponding non-default Security rules:


```
az network nsg list --query [*].[name,securityRules]
```


Ensure that none of the NSGs have security rule as below


```
"access" : "Allow"
"destinationPortRange" : "3389" or "*" or "[port range containing 3389]"
"direction" : "Inbound"
"protocol" : "TCP"
"sourceAddressPrefix" : "*" or "0.0.0.0" or "<nw>/0" or "/0" or "internet" or "any"
```


**Verification**

Evidence or test output indicates that no network security group is configured to allow inbound connections to port 3389 from the unrestricted public internet.

---

### 4.3.2 Ensure that SSH access from the Internet is evaluated and restricted
**Platform:** Azure

**Rationale:** The potential security problem with using SSH over the Internet is that attackers can use various brute force techniques to gain access to Azure Virtual Machines. Once the attackers gain access, they can use a virtual machine as a launch point for compromising other machines on the Azure Virtual Network or even attack networked devices outside of Azure.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.5

**Evidence**

**From Azure Portal**



1. Open the `Networking` blade for the specific Virtual machine in Azure portal
2. Verify that the `INBOUND PORT RULES` **does not** have a rule for SSH such as
   * port = `22`,
   * protocol = `TCP`,
   * Source = `Any` OR `Internet`

**From Azure CLI**

List Network security groups with corresponding non-default Security rules:


```
az network nsg list --query [*].[name,securityRules]
```


Ensure that none of the NSGs have security rule as below


```
"access" : "Allow"
"destinationPortRange" : "22" or "*" or "[port range containing 22]"
"direction" : "Inbound"
"protocol" : "TCP"
"sourceAddressPrefix" : "*" or "0.0.0.0" or "<nw>/0" or "/0" or "internet" or "any"
```


**Verification**

Evidence or test output indicates that no network security group is configured to allow inbound connections to port 22 from the unrestricted public internet.

---

### 4.3.9 Ensure that UDP Access from the Internet is Evaluated and Restricted
**Platform:** Azure

**Rationale:** The potential security problem with broadly opening UDP to the Internet is that attackers can use DDoS amplification techniques to reflect traffic through unprotected UDP services. UDP services such as DNS, NTP, and SNMP can be abused for amplification attacks if exposed to the public internet without proper restrictions.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.4

**Evidence**

**From Azure Portal**

1. Open the `Networking` blade for the specific Virtual Machine in Azure portal
2. Verify that the `INBOUND PORT RULES` **does not** have a rule allowing UDP from any source

**From Azure CLI**

List Network security groups with corresponding non-default Security rules:

```
az network nsg list --query [*].[name,securityRules]
```

Ensure that none of the NSGs have security rules allowing:

```
"access" : "Allow"
"destinationPortRange" : "*" or any UDP port range
"direction" : "Inbound"
"protocol" : "UDP"
"sourceAddressPrefix" : "*" or "0.0.0.0" or "<nw>/0" or "/0" or "internet" or "any"
```

**Verification**

Evidence or test output indicates that no network security group is configured to allow unrestricted inbound UDP access from the internet.

---

### 4.3.10 Ensure that HTTP(S) Access from the Internet is Evaluated and Restricted
**Platform:** Azure

**Rationale:** Allowing unrestricted HTTP and HTTPS access from the internet to Azure resources increases the attack surface. While some web-facing services may require HTTP(S) access, this should be restricted to known IP ranges and not broadly opened to all internet sources. Unrestricted HTTP(S) access can lead to web application attacks, data exfiltration, and unauthorized access.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.3

**Evidence**

**From Azure Portal**

1. Open the `Networking` blade for the specific Virtual Machine in Azure portal
2. Verify that the `INBOUND PORT RULES` **does not** have a rule allowing HTTP (port 80) or HTTPS (port 443) from any source

**From Azure CLI**

List Network security groups with corresponding non-default Security rules:

```
az network nsg list --query [*].[name,securityRules]
```

Ensure that none of the NSGs have security rules allowing:

```
"access" : "Allow"
"destinationPortRange" : "80" or "443" or "*" or "[port range containing 80 or 443]"
"direction" : "Inbound"
"protocol" : "TCP"
"sourceAddressPrefix" : "*" or "0.0.0.0" or "<nw>/0" or "/0" or "internet" or "any"
```

**Verification**

Evidence or test output indicates that no network security group is configured to allow unrestricted inbound HTTP(S) access from the internet.

---

### 4.3.11 Ensure that All Subnets Have a Network Security Group Associated
**Platform:** Azure

**Rationale:** Network Security Groups (NSGs) provide a layer of network filtering that controls traffic flow to and from Azure resources within a virtual network. Every subnet should have an NSG associated with it to ensure that all traffic is subject to security rules. Subnets without an NSG have no network-level access control, which could allow unrestricted traffic flow.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.4

**Evidence**

**From Azure Portal**

1. Go to `Virtual networks`
2. For each virtual network, click on `Subnets`
3. Ensure that each subnet has a Network Security Group associated with it

**From Azure CLI**

List all subnets and their associated NSGs:

```
az network vnet list --query "[].{name:name, subnets:subnets[].{subnetName:name, nsg:networkSecurityGroup.id}}"
```

Ensure that no subnet has a `null` or empty NSG association (excluding special-purpose subnets like GatewaySubnet).

**Verification**

Evidence or test output indicates that all subnets have a Network Security Group associated.

---

### 4.3.12 REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (7.2.6)

**Status:** Removed — Reclassified to Level 2 in CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.2.6 (was: Ensure Application Gateway has WAF Enabled and Uses OWASP 3.2 or Higher Rule Set with No Disabled Rules)

---

### 4.3.13 Ensure Application Gateway Uses HTTP/2
**Platform:** Azure

**Rationale:** HTTP/2 is a major revision of the HTTP protocol that provides significant performance improvements over HTTP/1.1, including header compression and multiplexing. HTTP/2 also provides improved security through mandatory TLS negotiation. Enabling HTTP/2 on Application Gateway ensures improved performance and security for web applications served through the gateway.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.2.1

**Evidence**

**From Azure Portal**

1. Go to `Application Gateways`
2. For each Application Gateway, click on `Configuration`
3. Ensure that `HTTP2` is set to `Enabled`

**From Azure CLI**

List all Application Gateways and check their HTTP/2 setting:

```
az network application-gateway list --query "[].{name:name, http2:enableHttp2}"
```

Ensure that `enableHttp2` is set to `true` for all Application Gateways.

**Verification**

Evidence or test output indicates that HTTP/2 is enabled for all Application Gateways.

---

### 4.3.35 Ensure that WinRM Access from the Internet is Evaluated and Restricted
**Platform:** Azure

**Rationale:** Windows Server enables PowerShell Remoting over WinRM by default and accepts remoting connections only from administrators, so a WinRM port reachable from the Internet exposes administrator remote command execution to password guessing. A compromised virtual machine can then be used to attack other resources on the virtual network or outside Azure.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.2

**Evidence**

**From Azure Portal:**

Audit from Azure Portal
1. Go to Network security groups.
2. Click the name of a network security group.
3. Under Settings, click Inbound security rules.
4. Ensure that no inbound security rule exists that matches the following:
- Port: 5985, 5986, Any, or range including 5985 or 5986
- Protocol: TCP or Any
- Source: 0.0.0.0/0, ::/0, Internet, or Any
- Action: Allow
5. Repeat steps 1-4 for each network security group. To audit from Azure Resource Graph:
1. Go to Resource Graph Explorer.
2. Click New query.
3. Paste the following into the query window: resources | where type =~ "microsoft.network/networksecuritygroups" | project id, name, securityRule = properties.securityRules | mv-expand securityRule limit 1000 | extend access = securityRule.properties.access, direction = securityRule.properties.direction, protocol = securityRule.properties.protocol, destinationPort = case(isempty(securityRule.properties.destinationPortRange), securityRule.properties.destinationPortRanges, securityRule.properties.destinationPortRange), sourceAddress = case(isempty(securityRule.properties.sourceAddressPrefix), securityRule.properties.sourceAddressPrefixes, securityRule.properties.sourceAddressPrefix) | where access =~ "Allow" and direction =~ "Inbound" and protocol in~ ("tcp", "*") | mv-expand destinationPort | mv-expand sourceAddress | extend destinationPort = tostring(destinationPort) | extend destinationPortMin = toint(split(destinationPort, "-")[0]), destinationPortMax = toint(split(destinationPort, "-")[-1]) | where destinationPort in ("*", "") or (destinationPortMin <= 5985 and destinationPortMax >= 5985) or (destinationPortMin <= 5986 and destinationPortMax >= 5986) | where sourceAddress in~ ("*", "0.0.0.0", "internet", "any") or sourceAddress endswith "/0"
4. Click Run query.
5. Ensure that no results are returned. Audit from Azure CLI List network security groups with non-default security rules:

```bash
az network nsg list --query "[*].[name,securityRules]"
```

Ensure that no network security group has an inbound security rule that matches the following: "access" : "Allow" "destinationPortRange" : "5985", "5986", "*", or "<range-including-5985-or-5986>" "direction" : "Inbound" "protocol" : "Tcp" or "*" "sourceAddressPrefix" : "0.0.0.0/0", "::/0", "Internet", or "*" Check each entry of destinationPortRanges and sourceAddressPrefixes the same way. Audit from PowerShell List inbound Allow rules for TCP or any protocol:

```bash
Get-AzNetworkSecurityGroup | ForEach-Object {
$nsg = $_
$nsg.SecurityRules | Where-Object { $_.Direction -eq 'Inbound' -and $_.Access -
```

eq 'Allow' -and $_.Protocol -in 'Tcp', '*' } | Select-Object @{n='NetworkSecurityGroup'; e={$nsg.Name}}, @{n='ResourceGroup'; e={$nsg.ResourceGroupName}}, Name, DestinationPortRange, SourceAddressPrefix } Ensure that no listed rule combines a DestinationPortRange entry of 5985, 5986, *, or a range including either port with a SourceAddressPrefix entry of 0.0.0.0/0, ::/0, Internet, or *. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: 9daedab3-fb2d-461e-b861-71790eead4f6 - Name: 'All network ports should be restricted on network security groups associated to your virtual machine' This definition flags inbound rules from Any or Internet on any port for network security groups associated with virtual machines, so it also reports exposures other than WinRM.

**Verification**

Evidence or CLI output confirms that no Network Security Group permits unrestricted inbound internet access (`*`, `0.0.0.0/0`, `Internet`) to WinRM ports (5985/5986).

---

### 4.3.36 Ensure that Database Port Access from the Internet is Evaluated and Restricted
**Platform:** Azure

**Rationale:** A database port reachable from the Internet exposes the engine's authentication to password guessing and its listener to exploitation of unpatched vulnerabilities. An attacker who gets in can read, alter, or delete the data directly and use the virtual machine to reach other resources on the virtual network.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 7.1.6

**Evidence**

**From Azure Portal:**

Audit from Azure Portal
1. Go to Network security groups.
2. Click the name of a network security group.
3. Under Settings, click Inbound security rules.
4. Ensure that no inbound security rule exists that matches the following:
- Port: 1433, 1434, 1521, 3306, 5432, 6379, 27017, Any, or a range including any of these ports
- Protocol: TCP, UDP, or Any
- Source: 0.0.0.0/0, ::/0, Internet, or Any
- Action: Allow
5. Repeat steps 1-4 for each network security group. To audit from Azure Resource Graph:
1. Go to Resource Graph Explorer.
2. Click New query.
3. Paste the following into the query window: resources | where type =~ "microsoft.network/networksecuritygroups" | project id, name, securityRule = properties.securityRules | mv-expand securityRule limit 1000 | extend access = securityRule.properties.access, direction = securityRule.properties.direction, protocol = securityRule.properties.protocol, destinationPort = case(isempty(securityRule.properties.destinationPortRange), securityRule.properties.destinationPortRanges, securityRule.properties.destinationPortRange), sourceAddress = case(isempty(securityRule.properties.sourceAddressPrefix), securityRule.properties.sourceAddressPrefixes, securityRule.properties.sourceAddressPrefix) | where access =~ "Allow" and direction =~ "Inbound" and protocol in~ ("tcp", "udp", "*") | mv-expand destinationPort | mv-expand sourceAddress | extend destinationPort = tostring(destinationPort) | extend destinationPortMin = toint(split(destinationPort, "-")[0]), destinationPortMax = toint(split(destinationPort, "-")[-1]) | where destinationPort in ("*", "") or (destinationPortMin <= 1433 and destinationPortMax >= 1433) or (destinationPortMin <= 1434 and destinationPortMax >= 1434) or (destinationPortMin <= 1521 and destinationPortMax >= 1521) or (destinationPortMin <= 3306 and destinationPortMax >= 3306) or (destinationPortMin <= 5432 and destinationPortMax >= 5432) or (destinationPortMin <= 6379 and destinationPortMax >= 6379) or (destinationPortMin <= 27017 and destinationPortMax >= 27017) | where sourceAddress in~ ("*", "0.0.0.0", "internet", "any") or sourceAddress endswith "/0"
4. Click Run query.
5. Ensure that no results are returned. Audit from Azure CLI List network security groups with non-default security rules:

```bash
az network nsg list --query "[*].[name,securityRules]"
```

Ensure that no network security group has an inbound security rule that matches the following: "access" : "Allow" "destinationPortRange" : "1433", "1434", "1521", "3306", "5432", "6379", "27017", "*", or "<range-including-one-of-these-ports>" "direction" : "Inbound" "protocol" : "Tcp", "Udp", or "*" "sourceAddressPrefix" : "0.0.0.0/0", "::/0", "Internet", or "*" Check each entry of destinationPortRanges and sourceAddressPrefixes the same way. Audit from PowerShell List inbound Allow rules for TCP, UDP, or any protocol:

```bash
Get-AzNetworkSecurityGroup | ForEach-Object {
$nsg = $_
$nsg.SecurityRules | Where-Object { $_.Direction -eq 'Inbound' -and $_.Access -
```

eq 'Allow' -and $_.Protocol -in 'Tcp', 'Udp', '*' } | Select-Object @{n='NetworkSecurityGroup'; e={$nsg.Name}}, @{n='ResourceGroup'; e={$nsg.ResourceGroupName}}, Name, DestinationPortRange, SourceAddressPrefix } Ensure no listed rule pairs a DestinationPortRange entry of 1433, 1434, 1521, 3306, 5432, 6379, 27017, *, or a range including one of them with a SourceAddressPrefix entry of 0.0.0.0/0, ::/0, Internet, or *. Audit from Azure Policy If referencing a digital copy of this Benchmark, clicking a Policy ID will open a link to the associated Policy definition in Azure. If referencing a printed copy, you can search Policy IDs from this URL: https://portal.azure.com/#view/Microsoft_Azure_Policy/PolicyMenuBlade/~/Definitions
- Policy ID: 9daedab3-fb2d-461e-b861-71790eead4f6 - Name: 'All network ports should be restricted on network security groups associated to your virtual machine' This definition flags inbound rules from Any or Internet on any port for network security groups associated with virtual machines, so it also reports exposures other than database ports.

**Verification**

Evidence or CLI output confirms that no Network Security Group permits unrestricted inbound internet access to database service ports (e.g., 1433, 3306, 5432, 1521, 27017, 6379).

# 5 Storage
## 5.1 Establish and Maintain a Data Recovery Process

### Description

Establish and maintain a data recovery process. In the process, address the scope of data recovery activities, recovery prioritization, and the security of backup data. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Organizations need to establish and maintain data recovery practices sufficient to restore in-scope enterprise assets to a pre-incident and trusted state.


### Audit

---

### 5.1.1 Ensure Soft Delete is Enabled for Azure Containers and Blob Storage
**Platform:** Azure

**Rationale:** Containers and Blob Storage data can be incorrectly deleted. An attacker/malicious user may do this deliberately in order to cause disruption. Deleting an Azure Storage blob causes immediate data loss. Enabling this configuration for Azure storage ensures that even if blobs/data were deleted from the storage account, Blobs/data objects are recoverable for a particular time which is set in the "Retention policies," ranging from 7 days to 365 days.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.1.1

**Evidence**

**From Azure Portal:**



1. From the Azure home page, open the hamburger menu in the top left or click on the arrow pointing right with 'More services' underneath.
2. Select Storage.
3. Select Storage Accounts.
4. For each Storage Account, navigate to Data protection in the left scroll column.
5. Ensure that soft delete is checked for both blobs and containers. Also check if the retention period is a sufficient length for your organization.

**From Azure CLI**

**Blob Storage** Ensure that the output of the below command contains enabled status as true and days is not empty or null


```
az storage blob service-properties delete-policy show --account-name <StorageAccountName> --account-key <accountkey>
```


**Azure Containers** Make certain that the --enable-container-delete-retention is 'true'.


```
az storage account blob-service-properties show
 --account-name <StorageAccountName>
 --account-key <accountkey>
 --resource-group <resource_group>
```


**Verification**

Evidence or test output indicates that soft delete is enabled for all Azure Containers and Blob Storage.

---

### 5.1.2 Ensure Soft Delete is Enabled for Azure File Shares
**Platform:** Azure

**Rationale:** Azure file shares can be accidentally deleted or corrupted. Enabling soft delete for file shares ensures that deleted shares can be recovered within the retention period, preventing permanent data loss due to accidental or malicious deletion.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 7.2.1

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `File shares` under `Data storage`
3. Click on `Properties` or navigate to `Data protection`
4. Ensure that soft delete for file shares is enabled with an appropriate retention period

**From Azure CLI**

List all storage accounts and check file share soft delete settings:

```
az storage account file-service-properties show --account-name <StorageAccountName> --resource-group <ResourceGroup> --query "shareDeleteRetentionPolicy"
```

Ensure that `enabled` is set to `true` and `days` is set to an appropriate retention period.

**Verification**

Evidence or test output indicates that soft delete is enabled for all Azure file shares.

---

### 5.1.3 Ensure SMB Protocol Version is 3.1.1 for File Shares
**Platform:** Azure

**Rationale:** SMB 3.1.1 is the most secure version of the SMB protocol and includes important security improvements such as pre-authentication integrity and encryption negotiation. Using older versions of SMB may expose file shares to known vulnerabilities and attacks. Enforcing SMB 3.1.1 ensures that file share connections use the strongest available security protections.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 7.2.3

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `File shares` under `Data storage`
3. Click on `Settings` or `Configuration`
4. Ensure that the minimum SMB protocol version is set to `SMB 3.1.1`

**From Azure CLI**

Check the SMB settings for each storage account:

```
az storage account file-service-properties show --account-name <StorageAccountName> --resource-group <ResourceGroup> --query "protocolSettings.smb"
```

Ensure that the minimum SMB channel encryption and protocol versions enforce SMB 3.1.1.

**Verification**

Evidence or test output indicates that SMB protocol version 3.1.1 is enforced for all Azure file shares.

---

### 5.1.4 Ensure SMB Channel Encryption is Enabled for File Shares
**Platform:** Azure

**Rationale:** SMB channel encryption ensures that data transferred between the client and the Azure file share is encrypted in transit. Without encryption, data transmitted over the SMB protocol could be intercepted by attackers. Enabling SMB encryption provides confidentiality and integrity protection for file share data.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 7.2.2

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `File shares` under `Data storage`
3. Click on `Settings` or `Configuration`
4. Ensure that SMB channel encryption is enabled (AES-256-GCM or AES-128-GCM)

**From Azure CLI**

Check the SMB encryption settings for each storage account:

```
az storage account file-service-properties show --account-name <StorageAccountName> --resource-group <ResourceGroup> --query "protocolSettings.smb.channelEncryption"
```

Ensure that channel encryption is enabled and set to a secure value.

**Verification**

Evidence or test output indicates that SMB channel encryption is enabled for all Azure file shares.

---

### 5.1.5 Ensure Soft Delete is Enabled for Azure Containers
**Platform:** Azure

**Rationale:** Container soft delete protects against accidental or malicious deletion of containers within a storage account. When enabled, deleted containers are retained for a specified period, allowing recovery of the container and its contents. This provides an additional layer of data protection and helps prevent permanent data loss.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.7

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `Data protection` under `Data management`
3. Ensure that `Enable soft delete for containers` is checked with an appropriate retention period

**From Azure CLI**

Check container soft delete settings for each storage account:

```
az storage account blob-service-properties show --account-name <StorageAccountName> --resource-group <ResourceGroup> --query "containerDeleteRetentionPolicy"
```

Ensure that `enabled` is set to `true` and `days` is set to an appropriate retention period.

**Verification**

Evidence or test output indicates that soft delete is enabled for all Azure containers.

## 5.2 Establish and Maintain a Secure Network Architecture

### Description

Establish and maintain a secure network architecture. A secure network architecture must address segmentation, least privilege, and availability, at a minimum.


### Rationale

Malicious actors can exploit insecure services, poor firewall and network configurations, and default or legacy credentials.


### Audit

---

### 5.2.1 Ensure Default Network Access Rule for Storage Accounts is Set to Deny
**Platform:** Azure

**Rationale:** Storage accounts should be configured to deny access to traffic from all networks (including internet traffic). Access can be granted to traffic from specific Azure Virtual networks, allowing a secure network boundary for specific applications to be built. Access can also be granted to public internet IP address ranges to enable connections from specific internet or on-premises clients. When network rules are configured, only applications from allowed networks can access a storage account. When calling from an allowed network, applications continue to require proper authorization (a valid access key or SAS token) to access the storage account.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.1.2

**Evidence**

**From Azure Console**



1. Go to Storage Accounts
2. For each storage account, Click on the `Networking` blade.
3. Click the `Firewalls and virtual networks` heading.
4. Ensure that Allow access from `All networks` is not selected.

**From Azure CLI**

Ensure `defaultAction` is not set to `Allow`.


```
 az storage account list --query '[*].networkRuleSet'
```


**From PowerShell**


```
Connect-AzAccount
Set-AzContext -Subscription <subscription ID>
Get-AzStorageAccountNetworkRuleset -ResourceGroupName <resource group> -Name <storage account name> |Select-Object DefaultAction
```


**PowerShell Result - Non-Compliant**


```
DefaultAction : Allow
```


**PowerShell Result - Compliant**


```
DefaultAction : Deny
```


**Verification**

Evidence or test output indicates that all storage accounts are configured such that the default action is set to Deny.

---

### 5.2.2 Ensure Public Network Access is Disabled for Storage Accounts
**Platform:** Azure

**Rationale:** Disabling public network access for storage accounts improves security by ensuring that the storage account is not exposed to the public internet. Restricting access to the storage account to only authorized virtual networks and private endpoints reduces the attack surface and helps prevent unauthorized access to sensitive data.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.1.1

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `Networking` under `Security + networking`
3. Ensure that `Public network access` is set to `Disabled`

**From Azure CLI**

List all storage accounts and check the `publicNetworkAccess` property:

```
az storage account list --query "[].{name:name, resourceGroup:resourceGroup, publicNetworkAccess:publicNetworkAccess}"
```

Ensure that `publicNetworkAccess` is set to `Disabled` for all storage accounts.

**Verification**

Evidence or test output indicates that public network access is disabled for all storage accounts.

---

### 5.2.3 Ensure Cross-Tenant Replication Is Disabled for Storage Accounts
**Platform:** Azure

**Rationale:** Disabling Cross Tenant Replication minimizes the risk of unauthorized data access and ensures that data governance policies are strictly adhered to. This control prevents accidental sharing of sensitive information across tenant boundaries.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.12

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`.
2. For each storage account, under `Data management`, click `Object replication`.
3. Click `Advanced settings`.
4. Ensure `Allow cross-tenant replication` is not checked.

**From Azure CLI**

```
az storage account list --query "[*].[name,allowCrossTenantReplication]"
```

Ensure `false` is returned for each storage account.

**Verification**

Evidence confirms cross-tenant replication is disabled for all storage accounts.

## 5.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 5.3.1 Ensure that 'Secure transfer required' is set to 'Enabled'
**Platform:** Azure

**Rationale:** The secure transfer option enhances the security of a storage account by only allowing requests to the storage account by a secure connection. For example, when calling REST APIs to access storage accounts, the connection must use HTTPS. Any requests using HTTP will be rejected when 'secure transfer required' is enabled. When using the Azure files service, connection without encryption will fail, including scenarios using SMB 2.1, SMB 3.0 without encryption, and some flavors of the Linux SMB client. Because Azure storage doesn’t support HTTPS for custom domain names, this option is not applied when using a custom domain name.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.3

**Evidence**

**From Azure Portal**



1. Go to `Storage Accounts`
2. For each storage account, go to `Configuration`
3. Ensure that `Secure transfer required` is set to `Enabled`

**From Azure CLI**

Use the below command to ensure the `Secure transfer required` is enabled for all the `Storage Accounts` by ensuring the output contains `true` for each of the `Storage Accounts`.


```
az storage account list --query "[*].[name,enableHttpsTrafficOnly]"
```


**Verification**

Evidence or test output indicates that all storage accounts are configured such that secure transfer required is set to enabled.

---

### 5.3.2 Ensure the "Minimum TLS version" for storage accounts is set to "Version 1.2"
**Platform:** Azure

**Rationale:** TLS 1.0 has known vulnerabilities and has been replaced by later versions of the TLS protocol. Continued use of this legacy protocol affects the security of data in transit.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.4

**Evidence**

**From Azure Console**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `Storage Accounts`
3. Click on each Storage Account
4. Under `Setting` section, Click on `Configuration`
5. Ensure that the `minimum TLS version` is set to be Version 1.2

**From Azure CLI**

Get a list of all storage accounts and their resource groups


```
az storage account list | jq '.[] | {name, resourceGroup}'
```


Then query the minimumTLSVersion field


```
az storage account show \
 --name <storage-account> \
 --resource-group <resource-group> \
 --query minimumTlsVersion \
 --output tsv
```


**From Azure PowerShell**

To get the minimum TLS version, run the following command:


```
(Get-AzStorageAccount -Name <STORAGEACCOUNTNAME> -ResourceGroupName <RESOURCEGROUPNAME>).MinimumTlsVersion
```


**Verification**

Evidence or test output indicates that all storage accounts are configured such that the minimum TLS version is set to Version 1.2

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 5.5.2 Ensure that 'Public access level' is disabled for storage accounts with blob containers
**Platform:** Azure

**Rationale:** The default configuration for a storage account permits a user with appropriate permissions to configure public (anonymous) access to containers and blobs in a storage account. Keep in mind that public access to a container is always turned off by default and must be explicitly configured to permit anonymous requests. It grants read-only access to these resources without sharing the account key, and without requiring a shared access signature. It is recommended not to provide anonymous access to blob containers until, and unless, it is strongly desired. A shared access signature token or Azure AD RBAC should be used for providing controlled and timed access to blob containers. If no anonymous access is needed on any container in the storage account, it’s recommended to set allowBlobPublicAccess false at the account level, which forbids any container to accept anonymous access in the future.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.5

**Evidence**

**From Azure Portal**



1. Go to `Storage Accounts`
2. For each storage account, go to the `Networking` setting under `Security + networking`
3. Ensure the `Public Network Access` setting is set to `Disabled`.

**From Azure CLI**

Ensure `publicNetworkAccess` is `Disabled`


```
az storage account show --name <storage-account> --resource-group <resource-group> --query "{publicNetworkAccess:publicNetworkAccess}"
```


**From PowerShell**

For each Storage Account, ensure `PublicNetworkAccess` is `Disabled`


```
Get-AzStorageAccount -Name <storage account name> -ResourceGroupName <resource group name> |select PublicNetworkAccess
```


**Verification**

Evidence or test output indicates that `Public access level` is disabled for storage accounts with blob containers.

---

### 5.5.5 Ensure Default to Entra Authorization in the Azure Portal Is Enabled for Storage
**Platform:** Azure

**Rationale:** Microsoft Entra ID provides superior security and ease of use over Shared Key for authorizing access to storage data. When this property is enabled, the Azure portal authorizes requests to blobs, files, queues, and tables with Microsoft Entra ID by default.

**External Reference:** CIS Microsoft Azure Foundations Benchmark v7.0.0, Section 9.2.2.1

**Evidence**

**From Azure Portal**

1. Go to `Storage accounts`.
2. Click the name of a storage account.
3. Under `Settings`, click `Configuration`.
4. Ensure `Default to Microsoft Entra authorization in the Azure portal` is set to `Enabled`.

**From Azure CLI**

```
az storage account list --query "[*].[name,defaultToOAuthAuthentication]"
```

Ensure `true` is returned for each storage account.

**Verification**

Evidence confirms default Entra authorization is enabled for all storage accounts.

## 5.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."


### Audit

---

### 5.6.1 Ensure that 'Enable key rotation reminders' is enabled for each Storage Account
**Platform:** Azure

**Rationale:** Reminders such as those generated by this requirement will help maintain a regular and healthy cadence for activities which improve the overall efficacy of a security program.

Cryptographic key rotation periods will vary depending on your organization's security requirements and the type of data which is being stored in the Storage Account. For example, PCI DSS mandates that cryptographic keys be replaced or rotated 'regularly,' and advises that keys for static data stores be rotated every 'few months.'

For the purposes of this requirement, 90 days are prescribed as the reminder frequency. Review and adjustment of the 90 day period is recommended, and may even be necessary. Your organization's security requirements should dictate the appropriate setting.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.1.1

**Evidence**

**From Azure Portal**



1. Go to `Storage Accounts`
2. For each Storage Account, go to `Access keys`
3. Click `Set rotation reminder`

If the checkbox for `Enable key rotation reminders` is already checked, that Storage Account is compliant. Review the `Remind me every` field for a desirable periodic setting that fits your security program's needs.

**Verification**

Evidence or test output indicates that `Enable key rotation reminders` are enabled for each storage account.

## 5.7 Securely Manage Enterprise Assets and Software

### Description

Securely manage enterprise assets and software. Example implementations include managing configuration through version-controlled-infrastructure-as-code and accessing administrative interfaces over secure network protocols, such as Secure Shell (SSH) and Hypertext Transfer Protocol Secure (HTTPS). Do not use insecure management protocols, such as Telnet (Teletype Network) and HTTP, unless operationally essential.


### Rationale

Secure management of assets and software guards against malicious users from being able to observe administrative communications with remote servers, possibly leading to compromise of that server, or from making configuration changes to introduce a security vulnerability into the server.


### Audit

---

### 5.7.1 Ensure that Storage Account Access Keys are Periodically Regenerated
**Platform:** Azure

**Rationale:** When a storage account is created, Azure generates two 512-bit storage access keys which are used for authentication when the storage account is accessed. Rotating these keys periodically ensures that any inadvertent access or exposure does not result from the compromise of these keys.

Cryptographic key rotation periods will vary depending on your organization's security requirements and the type of data which is being stored in the Storage Account. For example, PCI DSS mandates that cryptographic keys be replaced or rotated 'regularly,' and advises that keys for static data stores be rotated every 'few months.'

For the purposes of this requirement, 90 days are prescribed as the reminder frequency. Review and adjustment of the 90 day period is recommended, and may even be necessary. Your organization's security requirements should dictate the appropriate setting.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.1.3

**Evidence**

**From Azure Portal**



1. Go to `Storage Accounts`
2. For each Storage Account, go to `Access keys`
3. Review the date in the `Last rotated` field for **each** key.

If the `Last rotated` field indicates value greater than 90 days [or greater than your organization's period of validity], the key should be rotated.

**From Azure CLI**



1. Get a list of storage accounts


```
az storage account list --subscription <subscription-id>
```


Make a note of `id`, `name` and `resourceGroup`.



2. For every storage account make sure that key is regenerated in the past 90 days.


```
az monitor activity-log list --namespace Microsoft.Storage --offset 90d --query "[?contains(authorization.action, 'regenerateKey')]" --resource-id <resource id>
```


The output should contain


```
"authorization"/"scope": <your_storage_account> AND "authorization"/"action": "Microsoft.Storage/storageAccounts/regeneratekey/action" AND "status"/"localizedValue": "Succeeded" "status"/"Value": "Succeeded"
```


**Verification**

Evidence or test output indicates that all storage account access keys have been generated within the past 90 days.

---

### 5.7.2 Ensure Storage Account Key Access is Disabled
**Platform:** Azure

**Rationale:** Shared key authorization provides a storage account access key that grants full access to the data within the storage account. Disabling shared key authorization forces clients to use Azure Active Directory (Azure AD) or a shared access signature (SAS) for authorization. Azure AD provides superior security and ease of use over shared key authorization, as it does not require storing access keys in application code or configuration.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.1.7

**Evidence**

**From Azure Portal**

1. Go to `Storage Accounts`
2. For each storage account, navigate to `Configuration` under `Settings`
3. Ensure that `Allow storage account key access` is set to `Disabled`

**From Azure CLI**

List all storage accounts and check the `allowSharedKeyAccess` property:

```
az storage account list --query "[].{name:name, resourceGroup:resourceGroup, allowSharedKeyAccess:allowSharedKeyAccess}"
```

Ensure that `allowSharedKeyAccess` is set to `false` for all storage accounts.

**Verification**

Evidence or test output indicates that storage account key access is disabled for all storage accounts.

---

### 5.7.3 Ensure ARM Delete Locks Are Applied to Storage Accounts
**Platform:** Azure

**Rationale:** Applying a Delete lock on storage accounts protects the availability of data by preventing the accidental or unauthorized deletion of the entire storage account. It is a fundamental protective control that can prevent data loss.

**External Reference:** CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 16.14

**Evidence**

**From Azure Portal**

1. Navigate to the storage account in the Azure portal.
2. Under `Settings`, click `Locks`.
3. Ensure that a `Delete` lock exists on the storage account.

**From Azure CLI**

```
az lock list --resource-group <resource-group> --resource-name <storage-account> --resource-type "Microsoft.Storage/storageAccounts"
```

Ensure a lock with `level` set to `CanNotDelete` exists.

**Verification**

Evidence confirms ARM delete locks are applied to all storage accounts.

## 5.8 Establish an Access Revoking Process

### Description

Establish and follow a process, preferably automated, for revoking access to enterprise assets, through disabling accounts immediately upon termination, rights revocation, or role change of a user. Disabling accounts, instead of deleting accounts, may be necessary to preserve audit trails.


### Rationale

Ensuring that access grants are revoked when they're no longer needed reduces the target area for malicious users.


### Audit

---

### 5.8.1 REMOVED — Reclassified to Level 2 in CIS Azure Storage v2.0.1 (10.2)

**Status:** Removed — Reclassified to Level 2 in CIS Microsoft Azure Storage Services Benchmark v2.0.1, Section 10.2 (was: Ensure that Shared Access Signature Tokens Expire Within an Hour)

# 6 Database Services
## 6.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 6.3.1 Ensure 'Enforce SSL connection' is set to 'ENABLED' for PostgreSQL Database Server
**Platform:** Azure

**Rationale:** `SSL connectivity` helps to provide a new layer of security by connecting database servers to client applications using Secure Sockets Layer (SSL). Enforcing SSL connections between database server and client applications helps protect against "man in the middle" attacks by encrypting the data stream between the server and application.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.10 (PostgreSQL SSL)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `Azure Database for PostgreSQL server`
3. For each database, click on `Connection security`
4. In `SSL` settings, ensure `Enforce SSL connection` is set to `ENABLED`.

**From Azure CLI**

Ensure the output of the below command returns `Enabled`.


```
az postgres server show --resource-group myresourcegroup --name <resourceGroupName> --query sslEnforcement
```


**From PowerShell**

Ensure the output of the below command returns `Enabled`.


```
Get-AzPostgreSqlServer -ResourceGroupName <ResourceGroupName > -ServerName <ServerName> | Select-Object SslEnforcement
```


**Verification**

Evidence or test output indicates that all PostgreSQL database servers are configured to enforce SSL connections.

---

### 6.3.2 Ensure 'Enforce SSL connection' is set to 'Enabled' for Standard MySQL Database Server
**Platform:** Azure

**Rationale:** SSL connectivity helps to provide a new layer of security by connecting database servers to client applications using Secure Sockets Layer (SSL). Enforcing SSL connections between database server and client applications helps protect against "man in the middle" attacks by encrypting the data stream between the server and application.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 5.8 (MySQL SSL)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `Azure Database for MySQL servers`
3. For each database, click on `Connection security`
4. In `SSL` settings, ensure `Enforce SSL connection` is set to `ENABLED`.

**From Azure CLI**

Ensure the output of the below command returns ENABLED.


```
az mysql server show --resource-group <resourceGroupName> --name <serverName> --query sslEnforcement
```


**Verification**

Evidence or test output indicates that all Standard MySQL database servers are configured to enforce SSL connections.

---

### 6.3.3 Ensure 'TLS Version' is set to 'TLSV1.2' for MySQL flexible Database Server
**Platform:** Azure

**Rationale:** TLS connectivity helps to provide a new layer of security by connecting database servers to client applications using Transport Layer Security (TLS). Enforcing TLS connections between database server and client applications helps protect against "man in the middle" attacks by encrypting the data stream between the server and application.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 5.9 (MySQL TLS)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/)
2. Go to `Azure Database for MySQL flexible servers`
3. For each database, click on `Server parameters` under `Settings`
4. In the search box, type in `tls_version`
5. Ensure `tls_version` is set to `TLSV1.2`

**From Azure CLI**

Ensure the output of the below command contains the key value pair `"values": "TLSV1.2"`.


```
az mysql flexible-server parameter show --name tls_version --resource-group <resourceGroupName> --server-name <serverName>
```


Example output:


```
{
 "allowedValues": "TLSv1,TLSv1.1,TLSv1.2",
 "dataType": "Set",
 "defaultValue": "TLSv1.2",
 "description": "Which protocols the server permits for encrypted connections. By default, TLS 1.2 is enforced",
 "id": "/subscriptions/<subscriptionId>/resourceGroups/<resourceGroupName>/providers/Microsoft.DBforMySQL/flexibleServers/<serverName>/configurations/tls_version",
 "isConfigPendingRestart": "False",
 "isDynamicConfig": "False",
 "isReadOnly": "False",
 "name": "tls_version",
 "resourceGroup": "<resourceGroupName>",
 "source": "system-default",
 "systemData": null,
 "type": "Microsoft.DBforMySQL/flexibleServers/configurations",
 "value": "TLSv1.2"
}
```


**Verification**

Evidence or test output indicates that all MySQL flexible database servers are configured with TLS version TLSV1.2 or higher.

---

### 6.3.5 Ensure Entra ID Authentication Is Configured for Azure Cache for Redis
**Platform:** Azure

**Rationale:** Microsoft Entra ID authentication for Azure Cache for Redis provides centralized identity management and enables the use of conditional access policies. It replaces the less secure access keys authentication method.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.1

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Authentication`.
4. Ensure `Microsoft Entra Authentication` is enabled.

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query redisConfiguration.aadEnabled
```

Ensure the value is `true`.

**Verification**

Evidence confirms Entra ID authentication is configured for all Azure Cache for Redis instances.

---

### 6.3.6 Ensure 'SSL Only' Is Enabled for Azure Cache for Redis
**Platform:** Azure

**Rationale:** Enabling SSL ensures that all communication between clients and the Redis cache is encrypted, protecting data in transit from interception.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.2

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Advanced settings`.
4. Ensure `Allow access only via SSL` is set to `Yes` (non-SSL port is disabled).

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query enableNonSslPort
```

Ensure the value is `false`.

**Verification**

Evidence confirms SSL-only access is enabled for all Azure Cache for Redis instances.

---

### 6.3.7 Ensure TLS 1.2 or Higher Is Required for Azure Cache for Redis
**Platform:** Azure

**Rationale:** TLS 1.0 and 1.1 are known to have security vulnerabilities. Requiring TLS 1.2 or higher ensures that connections to the Redis cache use a secure protocol version.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.3

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Advanced settings`.
4. Ensure `Minimum TLS version` is set to `1.2`.

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query minimumTlsVersion
```

Ensure the value is `1.2`.

**Verification**

Evidence confirms TLS 1.2 or higher is required for all Azure Cache for Redis instances.

---

### 6.3.8 Ensure Entra ID-Only Authentication Is Enabled for MySQL Flexible Server
**Platform:** Azure

**Rationale:** Enabling Entra ID-only authentication for MySQL Flexible Server disables local MySQL authentication, ensuring all access is managed through centralized identity governance. This provides better audit trails and enforces organizational security policies.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 5.2

**Evidence**

**From Azure Portal**

1. Go to `Azure Database for MySQL flexible servers`.
2. Click the name of a server.
3. Under `Settings`, click `Authentication`.
4. Ensure `Microsoft Entra authentication only` is selected.

**From Azure CLI**

```
az mysql flexible-server show --name <server-name> --resource-group <resource-group> --query authConfig
```

Ensure `activeDirectoryAuth` is `Enabled` and `passwordAuth` is `Disabled`.

**Verification**

Evidence confirms Entra ID-only authentication is enabled for all MySQL Flexible Servers.

---

### 6.3.9 Ensure Entra ID-Only Authentication Is Enabled for PostgreSQL Flexible Server
**Platform:** Azure

**Rationale:** Enabling Entra ID-only authentication for PostgreSQL Flexible Server ensures all access is managed through centralized identity governance, providing better audit trails and enforcement of organizational security policies.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.2

**Evidence**

**From Azure Portal**

1. Go to `Azure Database for PostgreSQL flexible servers`.
2. Click the name of a server.
3. Under `Settings`, click `Authentication`.
4. Ensure `Microsoft Entra authentication only` is selected.

**From Azure CLI**

```
az postgres flexible-server show --name <server-name> --resource-group <resource-group> --query authConfig
```

Ensure `activeDirectoryAuth` is `Enabled` and `passwordAuth` is `Disabled`.

**Verification**

Evidence confirms Entra ID-only authentication is enabled for all PostgreSQL Flexible Servers.

---

### 6.3.10 Ensure 'ssl_min_protocol_version' Is Set to TLSv1.2 for PostgreSQL Flexible Server
**Platform:** Azure

**Rationale:** Older TLS versions have known vulnerabilities. Setting the minimum SSL protocol version to TLSv1.2 ensures that connections use a secure protocol, protecting data in transit.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.11

**Evidence**

**From Azure Portal**

1. Go to `Azure Database for PostgreSQL flexible servers`.
2. Click the name of a server.
3. Under `Settings`, click `Server parameters`.
4. Search for `ssl_min_protocol_version`.
5. Ensure the value is set to `TLSv1.2`.

**From Azure CLI**

```
az postgres flexible-server parameter show --resource-group <resource-group> --server-name <server-name> --name ssl_min_protocol_version --query value
```

Ensure the value is `TLSv1.2`.

**Verification**

Evidence confirms ssl_min_protocol_version is set to TLSv1.2 for all PostgreSQL Flexible Servers.

---

### 6.3.11 Ensure Minimum TLS Version Is Set to 1.2 for Azure SQL Database
**Platform:** Azure

**Rationale:** TLS 1.0 and 1.1 have known vulnerabilities. Setting the minimum TLS version to 1.2 ensures that connections to the SQL Database use a secure protocol.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.8

**Evidence**

**From Azure Portal**

1. Go to `SQL servers`.
2. Click the name of a SQL server.
3. Under `Security`, click `Networking`.
4. Ensure `Minimum TLS version` is set to `1.2`.

**From Azure CLI**

```
az sql server show --name <server-name> --resource-group <resource-group> --query minimalTlsVersion
```

Ensure the value is `1.2`.

**Verification**

Evidence confirms minimum TLS version is set to 1.2 for all Azure SQL Database servers.

## 6.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 6.4.2 Ensure that 'Data encryption' is set to 'On' on a SQL Database
**Platform:** Azure

**Rationale:** Azure SQL Database transparent data encryption helps protect against the threat of malicious activity by performing real-time encryption and decryption of the database, associated backups, and transaction log files at rest without requiring changes to the application.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.6 (SQL encryption)

**Evidence**

**From Azure Portal**



1. Go to `SQL databases`
2. For each DB instance
3. Click on `Transparent data encryption`
4. Ensure that `Data encryption` is set to `On`

**From Azure CLI**

Ensure the output of the below command is `Enabled`


```
az sql db tde show --resource-group <resourceGroup> --server <dbServerName> --database <dbName> --query status
```


**From PowerShell**

Get a list of SQL Servers.


```
Get-AzSqlServer
```


For each server, list the databases.


```
Get-AzSqlDatabase -ServerName <SQL Server Name> -ResourceGroupName <Resource Group Name>
```


For each database not listed as a `Master` database, check for Transparent Data Encryption.


```
Get-AzSqlDatabaseTransparentDataEncryption -ResourceGroupName <Resource Group Name> -ServerName <SQL Server Name> -DatabaseName <Database Name>
```


Make sure `DataEncryption` is `Enabled` for each database except the `Master` database.

**Verification**

Evidence or test output indicates that all Azure SQL Databases are configured with Data Encryption set to on.

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 6.5.2 Ensure no Azure SQL Databases allow ingress from 0.0.0.0/0 (ANY IP)
**Platform:** Azure

**Rationale:** Azure SQL Server includes a firewall to block access to unauthorized connections. More granular IP addresses can be defined by referencing the range of addresses available from specific data centers.

By default, for a SQL server, a Firewall exists with StartIp of 0.0.0.0 and EndIP of 0.0.0.0 allowing access to all the Azure services.

Additionally, a custom rule can be set up with StartIp of 0.0.0.0 and EndIP of 255.255.255.255 allowing access from ANY IP over the Internet.

In order to reduce the potential attack surface for a SQL server, firewall rules should be defined with more granular IP addresses by referencing the range of addresses available from specific data centers.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.3 (SQL firewall)

**Evidence**

**From Azure Portal**



1. Go to `SQL servers`
2. For each SQL server
3. Click on `Networking`
4. Ensure that `Allow Azure services and resources to access this server` is `Unchecked`
5. Ensure that no firewall rule exists with
   * Start IP of `0.0.0.0`
   * or other combinations which allows access to wider public IP ranges

**From Azure CLI**

List all SQL servers


```
az sql server list
```


For each SQL server run the following command


```
az sql server firewall-rule list --resource-group <resource group name> --server <sql server name>
```


Ensure the output does not contain any firewall `allow` rules with a source of `0.0.0.0`, or any rules named `AllowAllWindowsAzureIps`

**From PowerShell**

Get the list of all SQL Servers


```
Get-AzSqlServer
```


For each Server


```
Get-AzSqlServerFirewallRule -ResourceGroupName <resource group name> -ServerName <server name>
```


Ensure that `StartIpAddress` is not set to `0.0.0.0`, `/0` or other combinations which allows access to wider public IP ranges including Windows Azure IP ranges. Also ensure that `FirewallRuleName` doesn't contain `AllowAllWindowsAzureIps` which is the rule created when the `Allow Azure services and resources to access this server` setting is enabled for that SQL Server.

**Verification**

Evidence or test output indicates that no Azure SQL Database instance allows ingress from the unrestricted internet.

---

### 6.5.7 Ensure Local Authentication Is Disabled for Cosmos DB
**Platform:** Azure

**Rationale:** Disabling local authentication for Cosmos DB forces the use of Entra ID authentication, providing centralized identity management and reducing the risk of key-based credential exposure.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 3.3

**Evidence**

**From Azure Portal**

1. Go to `Azure Cosmos DB`.
2. Click the name of an account.
3. Under `Settings`, click `Keys`.
4. Ensure local authentication (primary/secondary keys) is disabled.

**From Azure CLI**

```
az cosmosdb show --name <account-name> --resource-group <resource-group> --query disableLocalAuth
```

Ensure the value is `true`.

**Verification**

Evidence confirms local authentication is disabled for all Cosmos DB accounts.

## 6.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 6.6.4 Ensure 'connection_throttle.enable' Is Set to 'ON' for PostgreSQL Flexible Server
**Platform:** Azure

**Rationale:** Connection throttling helps protect the database from brute-force login attacks by temporarily blocking IP addresses with too many login failures. This limits the effectiveness of password-guessing attacks.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.5

**Evidence**

**From Azure Portal**

1. Go to `Azure Database for PostgreSQL flexible servers`.
2. Click the name of a server.
3. Under `Settings`, click `Server parameters`.
4. Search for `connection_throttle.enable`.
5. Ensure the value is set to `ON`.

**From Azure CLI**

```
az postgres flexible-server parameter show --resource-group <resource-group> --server-name <server-name> --name connection_throttle.enable --query value
```

Ensure the value is `ON`.

**Verification**

Evidence confirms connection_throttle.enable is set to ON for all PostgreSQL Flexible Servers.

## 6.7 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 6.7.1 REMOVED — Not in CIS Azure Database Services v2.0.0 L1

**Status:** Removed — Not in CIS Azure Database Services v2.0.0 L1 (was: Ensure 'Allow access to Azure services' for PostgreSQL Database Server is disabled)

---

### 6.7.2 Ensure Cosmos DB Firewall Rules Are Configured
**Platform:** Azure

**Rationale:** Configuring firewall rules for Cosmos DB restricts access to only approved networks and IP addresses, reducing the risk of unauthorized access to the database.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 3.6

**Evidence**

**From Azure Portal**

1. Go to `Azure Cosmos DB`.
2. Click the name of an account.
3. Under `Settings`, click `Networking`.
4. Ensure firewall rules are configured to restrict access to approved IP ranges or virtual networks.

**From Azure CLI**

```
az cosmosdb show --name <account-name> --resource-group <resource-group> --query "{PublicAccess:publicNetworkAccess, IPRules:ipRules, VNetRules:virtualNetworkRules}"
```

Ensure IP rules and/or virtual network rules are configured appropriately.

**Verification**

Evidence confirms Cosmos DB firewall rules are configured to restrict access to approved networks.

## 6.11 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit

---

### 6.11.1 Ensure that Azure Active Directory Admin is Configured for SQL Servers
**Platform:** Azure

**Rationale:** Azure Active Directory authentication is a mechanism to connect to Microsoft Azure SQL Database and SQL Data Warehouse by using identities in Azure Active Directory (Azure AD). With Azure AD authentication, identities of database users and other Microsoft services can be managed in one central location. Central ID management provides a single place to manage database users and simplifies permission management.



* It provides an alternative to SQL Server authentication.
* Helps stop the proliferation of user identities across database servers.
* Allows password rotation in a single place.
* Customers can manage database permissions using external (AAD) groups.
* It can eliminate storing passwords by enabling integrated Windows authentication and other forms of authentication supported by Azure Active Directory.
* Azure AD authentication uses contained database users to authenticate identities at the database level.
* Azure AD supports token-based authentication for applications connecting to SQL Database.
* Azure AD authentication supports ADFS (domain federation) or native user/password authentication for a local Azure Active Directory without domain synchronization.
* Azure AD supports connections from SQL Server Management Studio that use Active Directory Universal Authentication, which includes Multi-Factor Authentication (MFA). MFA includes strong authentication with a range of easy verification options — phone call, text message, smart cards with pin, or mobile app notification.


**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.5 (SQL Entra admin)

**Evidence**

**From Azure Portal**



1. Go to `SQL servers`
2. For each SQL server, click on `Active Directory admin` under the Settings section
3. Ensure that a value has been set for `Admin Name` under the `Azure Active Directory admin` section

**From Azure CLI**

To list SQL Server Admins on a specific server:


```
az sql server ad-admin list --resource-group <resource-group> --server <server>
```


**From PowerShell**

Print a list of all SQL Servers to find which one you want to audit


```
Get-AzSqlServer
```


Audit a list of Administrators on a Specific Server


```
Get-AzSqlServerActiveDirectoryAdministrator -ResourceGroupName <resource group name> -ServerName <server name>
```


Ensure Output shows `DisplayName` set to `AD account`.

**Verification**

Evidence or test output indicates that all SQL Servers are configured with an Azure AD Admin.

## 6.13 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit

---

### 6.13.1 Ensure Server Parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server
**Platform:** Azure

**Rationale:** Enabling `log_checkpoints` helps the PostgreSQL Database to `Log each checkpoint` in turn generates query and error logs. However, access to transaction logs is not supported. Query and error logs can be used to identify, troubleshoot, and repair configuration errors and sub-optimal performance.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.7 (PostgreSQL log_checkpoints)

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu.
2. Go to `Azure Database for PostgreSQL servers`.
3. For each database, click on `Server parameters`.
4. Search for `log_checkpoints`.
5. Ensure that value is set to `ON`.

**From Azure CLI**

Ensure value is set to `ON`


```
az postgres server configuration show --resource-group <resourceGroupName> --server-name <serverName> --name log_checkpoints
```


**From PowerShell**

Ensure value is set to `ON`


```
Get-AzPostgreSqlConfiguration -ResourceGroupName <ResourceGroupName> -ServerName <ServerName> -Name log_checkpoints
```


**Verification**

Evidence or test output indicates that all PostgreSQL instances are configured with the `log_checkpoints` setting `on`.

---

### 6.13.2 Ensure server parameter 'log_connections' is set to 'ON' for PostgreSQL Database Server
**Platform:** Azure

**Rationale:** Enabling `log_connections` helps PostgreSQL Database to log attempted connection to the server, as well as successful completion of client authentication. Log data can be used to identify, troubleshoot, and repair configuration errors and suboptimal performance.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.9 (PostgreSQL log_connections)

**Evidence**

**From Azure Portal**



1. Login to Azure Portal using [https://portal.azure.com](https://portal.azure.com/).
2. Go to `Azure Database for PostgreSQL servers`.
3. For each database, click on `Server parameters`.
4. Search for `log_connections`.
5. Ensure that value is set to `ON`.

**From Azure CLI**

Ensure `log_connections` value is set to `ON`


```
az postgres server configuration show --resource-group <resourceGroupName> --server-name <serverName> --name log_connections
```


**From PowerShell**

Ensure `log_connections` value is set to `ON`


```
Get-AzPostgreSqlConfiguration -ResourceGroupName <ResourceGroupName> -ServerName <ServerName> -Name log_connections
```


**Verification**

Evidence or test output indicates that all PostgreSQL instances are configured with the `log_connections` setting `on`.

---

### 6.13.3 Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server
**Platform:** Azure

**Rationale:** Enabling `log_disconnections` helps PostgreSQL Database to `Logs end of a session`, including duration, which in turn generates query and error logs. Query and error logs can be used to identify, troubleshoot, and repair configuration errors and sub-optimal performance.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.8 (PostgreSQL log_disconnections)

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu
2. Go to `Azure Database` for `PostgreSQL servers`
3. For each database, click on `Server parameters`
4. Search for `log_disconnections`.
5. Ensure that value is set to `ON`.

**From Azure CLI**

Ensure `log_disconnections` value is set to `ON`


```
az postgres server configuration show --resource-group <resourceGroupName> --server-name <serverName> --name log_disconnections
```


**From PowerShell**

Ensure `log_disconnections` value is set to `ON`


```
Get-AzPostgreSqlConfiguration -ResourceGroupName <ResourceGroupName> -ServerName <ServerName> -Name log_disconnections
```


**Verification**

Evidence or test output indicates that all PostgreSQL instances are configured with the `log_disconnections` setting `on`.

## 6.14 Ensure Adequate Audit Log Storage

### Description

Ensure that logging destinations maintain adequate storage to comply with the enterprise’s audit log management process.


### Rationale

Once configured, logs may generate large volumes of data. Organizations must ensure that logs are preserved according to the organization's retention policy and that there is sufficient storage for this requirement.


### Audit

---

### 6.14.1 Ensure Server Parameter 'log_retention_days' is greater than 3 days for PostgreSQL Database Server
**Platform:** Azure

**Rationale:** Configuring `log_retention_days` determines the duration in days that `Azure Database for PostgreSQL` retains log files. Query and error logs can be used to identify, troubleshoot, and repair configuration errors and sub-optimal performance.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 6.6 (PostgreSQL log_retention)

**Evidence**

**From Azure Portal**



1. From Azure Home select the Portal Menu.
2. Go to `Azure Database for PostgreSQL servers`.
3. For each database, click on `Server parameters`.
4. Search for `log_retention_days`.
5. Ensure that the `value` is between 4 and 7 (inclusive).

**From Azure CLI**

Ensure `log_retention_days` value is greater than 3.


```
az postgres server configuration show --resource-group <resourceGroupName> --server-name <serverName> --name log_retention_days
```


**From Powershell**

Ensure `log_retention_days` value is greater than 3.


```
Get-AzPostgreSqlConfiguration -ResourceGroupName <ResourceGroupName> -ServerName <ServerName> -Name log_retention_days
```


**Verification**

Evidence or test output indicates that all PostgreSQL instances are configured with the `log_retention_days` setting of 3 days or greater.

## 6.15 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit

---

### 6.15.1 Ensure that 'Auditing' is set to 'On'
**Platform:** Azure

**Rationale:** The Azure platform allows a SQL server to be created as a service. Enabling auditing at the server level ensures that all existing and newly created databases on the SQL server instance are audited. Auditing policy applied on the SQL database does not override auditing policy and settings applied on the particular SQL server where the database is hosted.

Auditing tracks database events and writes them to an audit log in the Azure storage account. It also helps to maintain regulatory compliance, understand database activity, and gain insight into discrepancies and anomalies that could indicate business concerns or suspected security violations.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.1 (SQL auditing)

**Evidence**

**From Azure Portal**



1. Go to `SQL servers`
2. For each server instance
3. Click on `Auditing`
4. Ensure that `Enable Azure SQL Auditing` is set to `On`

**From PowerShell**

Get the list of all SQL Servers


```
Get-AzSqlServer
```


For each Server


```
Get-AzSqlServerAudit -ResourceGroupName <ResourceGroupName> -ServerName <SQLServerName>
```


Ensure that `BlobStorageTargetState`, `EventHubTargetState`, or `LogAnalyticsTargetState` is set to `Enabled`.

**Verification**

Evidence or test output indicates that all SQL Server instances are configured with auditing set to on.

---

### 6.15.9 Ensure Diagnostic Logging Is Enabled for Cosmos DB
**Platform:** Azure

**Rationale:** Diagnostic logs for Cosmos DB capture requests, data access patterns, and errors. These logs are essential for security monitoring, compliance, and troubleshooting.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 3.7

**Evidence**

**From Azure Portal**

1. Go to `Azure Cosmos DB`.
2. Click the name of an account.
3. Under `Monitoring`, click `Diagnostic settings`.
4. Ensure a diagnostic setting is configured with appropriate log categories.

**From Azure CLI**

```
az monitor diagnostic-settings list --resource <cosmos-db-resource-id>
```

Ensure diagnostic settings are configured.

**Verification**

Evidence confirms diagnostic logging is enabled for all Cosmos DB accounts.

---

### 6.15.10 Ensure SQL Database Audit Retention Is Greater Than 90 Days
**Platform:** Azure

**Rationale:** Audit logs should be retained for at least 90 days to support forensic investigations and compliance requirements. Insufficient retention may result in loss of critical audit data needed for security incident analysis.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 9.7

**Evidence**

**From Azure Portal**

1. Go to `SQL servers`.
2. Click the name of a SQL server.
3. Under `Security`, click `Auditing`.
4. Review the audit log destination and ensure retention is set to 90 days or greater.

**From Azure CLI**

```
az sql server audit-policy show --name <server-name> --resource-group <resource-group> --query retentionDays
```

Ensure the value is `90` or greater.

**Verification**

Evidence confirms SQL database audit retention is set to 90 days or greater.

## 6.16 Centralize Account Management for Database Services

### Description

Centralize account management through a directory or identity service for database services. Ensure managed identities are used where supported.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage. Managed identities eliminate the need for hard-coded credentials.


### Audit

---

### 6.16.1 Ensure Managed Identity Is Used for Azure Cache for Redis
**Platform:** Azure

**Rationale:** Using managed identities for Azure Cache for Redis eliminates the need for managing and rotating credentials, reducing the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.5

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Identity`.
4. Ensure a managed identity (System assigned or User assigned) is configured.

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query identity
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are used for all Azure Cache for Redis instances.

---

### 6.16.2 Ensure Access Keys Authentication Is Disabled for Azure Cache for Redis
**Platform:** Azure

**Rationale:** Disabling access key authentication forces the use of Entra ID authentication, providing better security through centralized identity management, conditional access, and audit logging.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.9

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Authentication`.
4. Ensure access keys authentication is disabled.

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query disableAccessKeyAuthentication
```

Ensure the value is `true`.

**Verification**

Evidence confirms access key authentication is disabled for all Azure Cache for Redis instances.

---

### 6.16.3 Ensure Stable Update Channel Is Used for Azure Cache for Redis
**Platform:** Azure

**Rationale:** Using the stable update channel ensures that Redis instances receive well-tested updates and security patches without exposure to potential issues from preview or early-access features.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 2.10

**Evidence**

**From Azure Portal**

1. Go to `Azure Cache for Redis`.
2. Click the name of a Redis cache.
3. Under `Settings`, click `Advanced settings`.
4. Ensure the update channel is set to `Stable`.

**From Azure CLI**

```
az redis show --name <redis-name> --resource-group <resource-group> --query updateChannel
```

Ensure the value is `Stable`.

**Verification**

Evidence confirms the stable update channel is used for all Azure Cache for Redis instances.

---

### 6.16.4 Ensure Managed Identities Are Configured for Data Factory
**Platform:** Azure

**Rationale:** Data Factory uses managed identities to authenticate to other Azure services. Using managed identities eliminates the need for storing credentials in Data Factory pipelines and linked services, reducing the risk of credential exposure.

**External Reference:** CIS Microsoft Azure Database Services Benchmark v2.0.1, Section 4.2

**Evidence**

**From Azure Portal**

1. Go to `Data factories`.
2. Click the name of a Data Factory.
3. Under `Settings`, click `Managed identities`.
4. Ensure a system-assigned or user-assigned managed identity is configured.

**From Azure CLI**

```
az datafactory show --name <factory-name> --resource-group <resource-group> --query identity
```

Ensure a managed identity is configured.

**Verification**

Evidence confirms managed identities are configured for all Data Factory instances.
