# Cloud App and Config Profile — OCI Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[# 1 Compute](#1-compute)

[## 1.3 Encrypt Confidential Data in Transit](#13-encrypt-confidential-data-in-transit)

[1.3.18 Ensure In-transit Encryption is enabled on Compute Instance](#1318-ensure-in-transit-encryption-is-enabled-on-compute-instance)

[## 1.7 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software](#17-uninstall-or-disable-unnecessary-services-on-enterprise-assets-and-software)

[1.7.2 Ensure Compute Instance Legacy Metadata service endpoint is disabled](#172-ensure-compute-instance-legacy-metadata-service-endpoint-is-disabled)

[# 2 Identity and Access Management](#2-identity-and-access-management)

[## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

[2.3.6 Ensure all OCI IAM local user accounts have a valid and current email address](#236-ensure-all-oci-iam-local-user-accounts-have-a-valid-and-current-email-address)

[## 2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.10 Ensure Instance Principal authentication is used for OCI instances, OCI Cloud Databases and OCI Functions to access OCI resources](#2710-ensure-instance-principal-authentication-is-used-for-oci-instances-oci-cloud-databases-and-oci-functions-to-access-oci-resources)

[2.7.11 Create at least one compartment in your tenancy to store cloud resources](#2711-create-at-least-one-compartment-in-your-tenancy-to-store-cloud-resources)

[2.7.12 Ensure no resources are created in the root compartment](#2712-ensure-no-resources-are-created-in-the-root-compartment)

[2.7.13 Ensure customer created Customer Managed Key (CMK) is rotated at least annually](#2713-ensure-customer-created-customer-managed-key-cmk-is-rotated-at-least-annually)

[## 2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.13 Ensure IAM password policy requires minimum length of 14 or greater](#2813-ensure-iam-password-policy-requires-minimum-length-of-14-or-greater)

[2.8.14 Ensure IAM password policy expires passwords within 365 days](#2814-ensure-iam-password-policy-expires-passwords-within-365-days)

[2.8.15 Ensure user API keys rotate within 90 days](#2815-ensure-user-api-keys-rotate-within-90-days)

[2.8.16 Ensure user customer secret keys rotate every 90 days](#2816-ensure-user-customer-secret-keys-rotate-every-90-days)

[2.8.17 Ensure user auth tokens rotate within 90 days or less](#2817-ensure-user-auth-tokens-rotate-within-90-days-or-less)

[2.8.18 Ensure user IAM Database Passwords rotate within 90 days](#2818-ensure-user-iam-database-passwords-rotate-within-90-days)

[2.8.19 Ensure there is only one active API Key for any single OCI IAM user](#2819-ensure-there-is-only-one-active-api-key-for-any-single-oci-iam-user)

[## 2.9 Use Unique Passwords](#29-use-unique-passwords)

[2.9.3 Ensure IAM password policy prevents password reuse](#293-ensure-iam-password-policy-prevents-password-reuse)

[## 2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.6 Ensure OCI IAM credentials unused for 45 days or more are disabled](#2106-ensure-oci-iam-credentials-unused-for-45-days-or-more-are-disabled)

[## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.11 Ensure API keys are not created for tenancy administrator users](#21111-ensure-api-keys-are-not-created-for-tenancy-administrator-users)

[## 2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.11 Ensure MFA is enabled for all users with a console password](#21411-ensure-mfa-is-enabled-for-all-users-with-a-console-password)

[## 2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.3 Ensure service level admins are created to manage resources of particular service](#2183-ensure-service-level-admins-are-created-to-manage-resources-of-particular-service)

[2.18.4 Ensure permissions on all resources are given only to the tenancy administrator group](#2184-ensure-permissions-on-all-resources-are-given-only-to-the-tenancy-administrator-group)

[2.18.5 Ensure IAM administrators cannot update tenancy Administrators group](#2185-ensure-iam-administrators-cannot-update-tenancy-administrators-group)

[# 3 Logging and Monitoring](#3-logging-and-monitoring)

[## 3.1 Establish and Maintain Detailed Enterprise Asset Inventory](#31-establish-and-maintain-detailed-enterprise-asset-inventory)

[3.1.2 Ensure default tags are used on resources](#312-ensure-default-tags-are-used-on-resources)

[## 3.2 Tune Security Event Alerting Thresholds](#32-tune-security-event-alerting-thresholds)

[3.2.3 Ensure Cloud Guard is enabled in the root compartment of the tenancy](#323-ensure-cloud-guard-is-enabled-in-the-root-compartment-of-the-tenancy)

[## 3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.14 Create at least one notification topic and subscription to receive monitoring alerts](#3914-create-at-least-one-notification-topic-and-subscription-to-receive-monitoring-alerts)

[3.9.15 Ensure a notification is configured for Identity Provider changes](#3915-ensure-a-notification-is-configured-for-identity-provider-changes)

[3.9.16 Ensure a notification is configured for IdP group mapping changes](#3916-ensure-a-notification-is-configured-for-idp-group-mapping-changes)

[3.9.17 Ensure a notification is configured for IAM group changes](#3917-ensure-a-notification-is-configured-for-iam-group-changes)

[3.9.18 Ensure a notification is configured for IAM policy changes](#3918-ensure-a-notification-is-configured-for-iam-policy-changes)

[3.9.19 Ensure a notification is configured for user changes](#3919-ensure-a-notification-is-configured-for-user-changes)

[3.9.20 Ensure a notification is configured for VCN changes](#3920-ensure-a-notification-is-configured-for-vcn-changes)

[3.9.21 Ensure a notification is configured for changes to route tables](#3921-ensure-a-notification-is-configured-for-changes-to-route-tables)

[3.9.22 Ensure a notification is configured for security list changes](#3922-ensure-a-notification-is-configured-for-security-list-changes)

[3.9.23 Ensure a notification is configured for network security group changes](#3923-ensure-a-notification-is-configured-for-network-security-group-changes)

[3.9.24 Ensure a notification is configured for changes to network gateways](#3924-ensure-a-notification-is-configured-for-changes-to-network-gateways)

[3.9.25 Ensure a notification is configured for Oracle Cloud Guard problems detected](#3925-ensure-a-notification-is-configured-for-oracle-cloud-guard-problems-detected)

[3.9.26 Ensure a notification is configured for Local OCI User Authentication](#3926-ensure-a-notification-is-configured-for-local-oci-user-authentication)

[# 4 Networking](#4-networking)

[## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.7 Ensure Oracle Integration Cloud (OIC) access is restricted to allowed sources](#427-ensure-oracle-integration-cloud-oic-access-is-restricted-to-allowed-sources)

[4.2.8 Ensure Oracle Analytics Cloud (OAC) access is restricted to allowed sources or deployed within a Virtual Cloud Network](#428-ensure-oracle-analytics-cloud-oac-access-is-restricted-to-allowed-sources-or-deployed-within-a-virtual-cloud-network)

[## 4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.14 Ensure no security lists allow ingress from 0.0.0.0/0 to port 22](#4314-ensure-no-security-lists-allow-ingress-from-00000-to-port-22)

[4.3.15 Ensure no security lists allow ingress from 0.0.0.0/0 to port 3389](#4315-ensure-no-security-lists-allow-ingress-from-00000-to-port-3389)

[4.3.16 Ensure no network security groups allow ingress from 0.0.0.0/0 to port 22](#4316-ensure-no-network-security-groups-allow-ingress-from-00000-to-port-22)

[4.3.17 Ensure no network security groups allow ingress from 0.0.0.0/0 to port 3389](#4317-ensure-no-network-security-groups-allow-ingress-from-00000-to-port-3389)

[4.3.18 Ensure the default security list of every VCN restricts all traffic except ICMP within VCN](#4318-ensure-the-default-security-list-of-every-vcn-restricts-all-traffic-except-icmp-within-vcn)

[# 5 Storage](#5-storage)

[## 5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.7 Ensure no Object Storage buckets are publicly visible](#557-ensure-no-object-storage-buckets-are-publicly-visible)

[# 6 Database Services](#6-database-services)

[## 6.7 Implement and Manage a Firewall on Servers](#67-implement-and-manage-a-firewall-on-servers)

[6.7.3 Ensure Oracle Autonomous Shared Databases (ADB) access is restricted to allowed sources or deployed within a Virtual Cloud Network](#673-ensure-oracle-autonomous-shared-databases-adb-access-is-restricted-to-allowed-sources-or-deployed-within-a-virtual-cloud-network)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Oracle Cloud Infrastructure (OCI). It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2](https://workbench.cisecurity.org/benchmarks)

# 1 Compute
## 1.3 Encrypt Confidential Data in Transit

### Description
Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale
Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 1.3.18 Ensure In-transit Encryption is enabled on Compute Instance
**Platform:** OCI

**Rationale:** All the data moving between the instance and the block volume is transferred over an internal and highly secure network. If you have specific compliance requirements related to the encryption of the data while it is moving between the instance and the block volume, you should enable the in-transit encryption option.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 3.3

**Evidence**

**From OCI Console:**

1. Go to https://cloud.oracle.com/compute/instances
2. Select compute instance in your compartment.
3. Click on each instance name.
4. Click on Boot volume on the bottom left.
5. Under the In-transit encryption column make sure it is Enabled

**From OCI CLI:**

1. Execute the following:

```bash
for region in `oci iam region-subscription list | jq -r '.data[] | ."region-name"'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE
2>/dev/null | jq -r '.data[] | .id'`
```

do output=`oci compute instance list --compartment-id $compid --region

```bash
$region --all 2>/dev/null | jq -r '.data[] | select(."launch-options"."is-pv-encryption-in-transit-enabled" == false )'`
if [ ! -z "$output" ]; then echo $output; fi
done
done
```

2. Ensure no results are returned

**Verification**

Evidence or CLI output confirms that in-transit encryption (`isPvEncryptionInTransitEnabled`) is enabled on all in-scope compute instances.

## 1.7 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software

### Description

Uninstall or disable unnecessary services on enterprise assets and software, such as an unused file sharing service, web application module, or service function.


### Rationale

Uninstalling and disabling unnecessary services reduces the target area of your systems.

### Audit

---

### 1.7.2 Ensure Compute Instance Legacy Metadata service endpoint is disabled
**Platform:** OCI

**Rationale:** Enabling Instance Metadata Service v2 enhances security and grants precise control over metadata access. Transitioning from IMDSv1 reduces the risk of SSRF attacks, bolstering system protection. IMDv1 poses security risks due to its inferior security measures and limited auditing capabilities. Transitioning to IMDv2 ensures a more secure environment with robust security features and improved monitoring capabilities.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 3.1

**Evidence**

**From OCI Console:**

1. Login to the OCI Console
2. Select compute instance in your compartment.
3. Click on each instance name.
4. In the Instance Details section, next to Instance metadata service make sure Version 2 only is selected.

**From OCI CLI:**

1. Run command:

```bash
for region in `oci iam region-subscription list | jq -r '.data[] | ."region-name"'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE
2>/dev/null | jq -r '.data[] | .id'`
```

do output=`oci compute instance list --compartment-id $compid --region

```bash
$region --all 2>/dev/null | jq -r '.data[] | select(."instance-options"."are-legacy-imds-endpoints-disabled" == false )'`
if [ ! -z "$output" ]; then echo $output; fi
done
done
```

2. No results should be returned

**Verification**

Evidence or CLI output confirms that the legacy Instance Metadata Service v1 endpoint (`areLegacyImdsEndpointsDisabled: true`) is disabled on all compute instances.

# 2 Identity and Access Management
## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.

### Audit

---

### 2.3.6 Ensure all OCI IAM local user accounts have a valid and current email address
**Platform:** OCI

**Rationale:** Having a valid and current email address associated with an OCI IAM local user account allows you to tie the account to identity in your organization. It also allows that user to reset their password if it is forgotten or lost.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.13

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. For each domain listed, click on the name and select Users.
5. Click on an individual user under the Username heading.
6. Ensure a valid and current email address is next to Email and Recovery email.

**Verification**

Evidence or CLI output confirms that all active OCI IAM local user accounts have a configured email address, and the developer affirms that the email addresses are valid and current.

## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 2.7.10 Ensure Instance Principal authentication is used for OCI instances, OCI Cloud Databases and OCI Functions to access OCI resources
**Platform:** OCI

**Rationale:** Instance Principal reduces the risks related to hard-coded credentials. Hard-coded API keys can be shared and require rotation, which can open them up to being compromised. Compromised credentials could allow access to OCI services outside of the expected radius.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.14

**Evidence**

**From OCI Console:**

From Console (Dynamic Groups):
1. Go to https://cloud.oracle.com/identity/domains/
2. Select a Compartment
3. Click on a Domain
4. Click on Dynamic groups
5. Click on the Dynamic Group
6. Check if the Matching Rules includes the instances accessing your OCI resources. From Console (request.principal):
1. Go to https://cloud.oracle.com/identity/policies
2. Select a Compartment
3. Click on an individual policy under the Name heading.
4. Ensure Policy statements look like this : allow any-user to <verb> <resource> in compartment <compartment-name> where ALL

```bash
{request.principal.type='<resource_type>', request.principal.id='<resource_ocid>'}
```

or allow any-user to <verb> <resource> in compartment <compartment-name> where ALL

```bash
{request.principal.type='<resource_type>',
```

request.principal.compartment.id='<compartment_OCID>'} From CLI (request.principal):
1. Execute the following for each compartment_OCID:

```bash
oci iam policy list --compartment-id <compartment_OCID> | grep request.principal
```

1. Ensure that the condition includes the instances accessing your OCI resources

**Verification**

Evidence confirms that OCI compute instances, Cloud Databases, and Functions accessing OCI resources use Instance Principal / Resource Principal authentication rather than static user API keys.

---

### 2.7.11 Create at least one compartment in your tenancy to store cloud resources
**Platform:** OCI

**Rationale:** Compartments are a logical group that adds an extra layer of isolation, organization and authorization making it harder for unauthorized users to gain access to OCI resources.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 6.1

**Evidence**

**From OCI Console:**

1. Login into the OCI Console.
2. Click in the search bar, top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right of the screen.
5. Enter the following query in the query box: query compartment resources where (compartmentId='<tenancy-id>' && lifecycleState='ACTIVE')
6. Ensure query returns at least one compartment in addition to the ManagedCompartmentForPaaS compartment

**From OCI CLI:**

1. Execute the following command

```bash
oci search resource structured-search --query-text "query
```

compartment resources where (compartmentId='<tenancy-id>' && lifecycleState='ACTIVE')"
2. Ensure items are returned.

**Verification**

Evidence or CLI output confirms that at least one non-root compartment exists in the tenancy to organize and isolate cloud resources.

---

### 2.7.12 Ensure no resources are created in the root compartment
**Platform:** OCI

**Rationale:** Placing resources into a compartment will allow you to organize and have more granular access controls to your cloud resources.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 6.2

**Evidence**

**From OCI Console:**

1. Login into the OCI Console.
2. Click in the search bar, top of the screen.
3. Type Advance Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right of the screen.
5. Enter the following query into the query box: query VCN, instance, bootvolume, volume, filesystem, bucket, autonomousdatabase, database, dbsystem resources where compartmentId = '<tenancy-id>'
6. Ensure query returns no results.

**From OCI CLI:**

1. Execute the following command:

```bash
oci search resource structured-search --query-text "query
```

VCN, instance, volume, bootvolume, filesystem, bucket, autonomousdatabase, database, dbsystem resources where compartmentId = '<tenancy-id>'"
2. Ensure query return no results.

**Verification**

Evidence or CLI output confirms that no application workload resources are deployed directly in the root compartment.

---

### 2.7.13 Ensure customer created Customer Managed Key (CMK) is rotated at least annually
**Platform:** OCI

**Rationale:** Rotating keys annually limits the data encrypted under one key version. Key rotation thereby reduces the risk in case a key is ever compromised.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.16

**Evidence**

**From OCI Console:**

1. Go to: https://cloud.oracle.com/security/kms
2. Click on the individual Vault (under the Name heading).
3. From the Master encryption keys list, click the Name of a key to open its Key information page.
4. Click on Versions tab to view a list of Versions related to the specific Master Encryption Key.
5. Locate the most recent entry (sorted by Created descending).
6. Verify that the Created date is no more than 365 days old and that the status is in the ENABLED state.
7. Repeat for all Keys, Vaults, and Compartments. Important: Do NOT check the Created date found in the Vault's main key list. That timestamp refers to the creation of the logical key container, which does not update when the underlying cryptographic material is rotated.

**From OCI CLI:**

1. Execute the following for each Vault in each compartment

```bash
oci kms management key list --compartment-id '<compartment-id>' --endpoint
'<management-endpoint-url>' --all --query "data[*].[id,\"display-name\",\"lifecycle-state\"]"
```

2. For each Key ID returned, query the versions and identify the creation date of the newest ensure ENABLED key version.

```bash
oci kms management key-version list --key-id '<key-ocid>' --endpoint '<management-endpoint-url>' --all --query "data[?\"lifecycle-state\"=='ENABLED'].[\"time-created\",\"lifecycle-state\"]"
```

3. Ensure the time-created date is no more than 365 days old.

**Verification**

Evidence or CLI output confirms that every customer-created Master Encryption Key (CMK) in OCI Vault has an active `ENABLED` key version created within the past 365 days.

## 2.8 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 2.8.13 Ensure IAM password policy requires minimum length of 14 or greater
**Platform:** OCI

**Rationale:** In keeping with the overall goal of having users create a password that is not overly weak, an eight-character minimum password length is recommended for an MFA account, and 14 characters for a password only account. In addition, maximum password length should be made as long as possible based on system/software capabilities and not restricted by policy. In general, it is true that longer passwords are better (harder to crack), but it is also true that forced password length requirements can cause user behavior that is predictable and undesirable. For example, requiring users to have a minimum 16-character password may cause them to choose repeating patterns like fourfourfourfour or passwordpassword that meet the requirement but aren’t hard to guess. Additionally, length requirements increase the chances that users will adopt other insecure practices, like writing them down, re-using them or storing them unencrypted in their documents. Password composition requirements are a poor defense against guessing attacks. Forcing users to choose some combination of upper-case, lower-case, numbers, and special characters has a negative impact. It places an extra burden on users and many will use predictable patterns (for example, a capital letter in the first position, followed by lowercase letters, then one or two numbers, and a “special character” at the end). Attackers know this, so dictionary attacks will often contain these common patterns and use the most common substitutions like, $ for s, @ for a, 1 for l, 0 for o. Passwords that are too complex in nature make it harder for users to remember, leading to bad practices. In addition, composition requirements provide no defense against common attack types such as social engineering or insecure storage of passwords.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.4

**Evidence**

**From OCI Console:**

1. Go to Identity Domains: https://cloud.oracle.com/identity/domains/
2. Select the Compartment your Domain to review is in
3. Click on the Domain to review
4. Click on Settings
5. Click on Password policy
6. Click each Password policy in the domain
7. Ensure Password length (minimum) is greater than or equal to 14
8. Under the following criteria apply to passwords section, ensure that the number given in Numeric (minimum) setting is 1, or the Special (minimum) setting is 1. The following criteria apply to passwords: 6. Ensure that 1 or more is selected for Numeric (minimum) OR Special (minimum)

**From Cloud Guard:**

To Enable Cloud Guard Auditing: Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in "Ensure Cloud Guard is enabled in the root compartment of the tenancy" Recommendation in the "Logging and Monitoring" section.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console.
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find Password policy does not meet complexity requirements in the Detector Rules column.
6. Select the vertical ellipsis icon and chose Edit on the Password policy does not meet complexity requirements row.
7. In the Edit Detector Rule window, find the Input Setting box and verify/change the Required password length setting to 14.
8. Click the Save button.

**Cloud Guard (CLI):**

1. Update the Password policy does not meet complexity requirements Detector Rule in Cloud Guard to generate Problems if IAM password policy isn’t configured to enforce a password length of at least 14 characters with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule update --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id PASSWORD_POLICY_NOT_COMPLEX --details '{"configurations":[{ "configKey" : "passwordPolicyMinLength", "name" : "Required password length", "value" : "14", "dataType" : null, "values" : null }]}'

**Verification**

Evidence or CLI output confirms that all OCI IAM Identity Domain password policies enforce a minimum password length of 14 characters or greater and require at least one numeric or special character.

---

### 2.8.14 Ensure IAM password policy expires passwords within 365 days
**Platform:** OCI

**Rationale:** Excessive password expiration requirements do more harm than good, because these requirements make users select predictable passwords, composed of sequential words and numbers that are closely related to each other. In these cases, the next password can be predicted based on the previous one (incrementing a number used in the password for example). Also, password expiration requirements offer no containment benefits because attackers will often use credentials as soon as they compromise them. Instead, immediate password changes should be based on key events including, but not limited to: 1. Indication of compromise 2. Change of user roles 3. When a user leaves the organization. Not only does changing passwords every few weeks or months frustrate the user, it’s been suggested that it does more harm than good, because it could lead to bad practices by the user such as adding a character to the end of their existing password. In addition, we also recommend a yearly password change. This is primarily because for all their good intentions users will share credentials across accounts. Therefore, even if a breach is publicly identified, the user may not see this notification, or forget they have an account on that site. This could leave a shared credential vulnerable indefinitely. Having an organizational policy of a 1-year (annual) password expiration is a reasonable compromise to mitigate this with minimal user burden.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.5

**Evidence**

**From OCI Console:**

1. Go to Identity Domains: https://cloud.oracle.com/identity/domains/
2. Select the Compartment your Domain to review is in
3. Click on the Domain to review
4. Click on Settings
5. Click on Password policy
6. Click each Password policy in the domain
7. Ensure Expires after (days) is less than or equal to 365 days

**Verification**

Evidence confirms that all OCI IAM Identity Domain password policies enforce password expiration within 365 days or less.

---

### 2.8.15 Ensure user API keys rotate within 90 days
**Platform:** OCI

**Rationale:** It is important to secure and rotate an API key every 90 days or less as it provides the same level of access that a user it is associated with has. In addition to a security engineering best practice, this is also a compliance requirement. For example, PCI-DSS Section 3.6.4 states, "Verify that key-management procedures include a defined cryptoperiod for each key type in use and define a process for key changes at the end of the defined crypto period(s)."

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.8

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. For each domain listed, click on the name and select Users.
5. Click on an individual user under the Name heading.
6. Click on API Keys in the lower left-hand corner of the page.
7. Ensure the date of the API key under the Created column of the API Key is no more than 90 days old.

**Verification**

Evidence or CLI output confirms that all active OCI IAM user API keys are 90 days old or newer.

---

### 2.8.16 Ensure user customer secret keys rotate every 90 days
**Platform:** OCI

**Rationale:** It is important to rotate customer secret keys at least every 90 days, as they provide the same level of object storage access that the user they are associated with has.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.9

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. For each domain listed, click on the name and select Users.
5. Click on an individual user under the Username heading.
6. Click on Customer Secret Keys in the lower left-hand corner of the page.
7. Ensure the date of the Customer Secret Key under the Created column of the Customer Secret Key is no more than 90 days old.

**Verification**

Evidence or CLI output confirms that all active OCI IAM user Customer Secret Keys are 90 days old or newer.

---

### 2.8.17 Ensure user auth tokens rotate within 90 days or less
**Platform:** OCI

**Rationale:** It is important to secure and rotate an auth token every 90 days or less as it provides the same level of access to APIs that do not support the OCI signature-based authentication as the user associated to it.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.10

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. For each domain listed, click on the name and select Users.
5. Click on an individual user under the Username heading.
6. Click on Auth Tokens in the lower left-hand corner of the page.
7. Ensure the date of the Auth Token under the Created column of the Customer Secret Key is no more than 90 days old.

**Verification**

Evidence or CLI output confirms that all active OCI IAM user Auth Tokens are 90 days old or newer.

---

### 2.8.18 Ensure user IAM Database Passwords rotate within 90 days
**Platform:** OCI

**Rationale:** It is important to secure and rotate an IAM Database password 90 days or less as it provides the same access the user would have a using a local database user.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.11

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Users from the Identity menu.
4. Click on an individual user under the Name heading.
5. Click on Database Passwords in the lower left-hand corner of the page.
6. Ensure the date of the Database Passwords under the Created column of the Database Passwords is no more than 90 days --
7. Login to OCI Console.
8. Select Identity & Security from the Services menu.
9. Select Domains from the Identity menu.
10. For each domain listed, click on the name and select Users.
11. Click on an individual user under the Username heading.
12. Click on Database Passwords in the lower left-hand corner of the page.
13. Ensure the date of the Database Passwords under the Created column of the Database Password is no more than 90 days old.

**Verification**

Evidence or CLI output confirms that all active OCI IAM Database Passwords are 90 days old or newer.

---

### 2.8.19 Ensure there is only one active API Key for any single OCI IAM user
**Platform:** OCI

**Rationale:** Having a single API Key for an OCI IAM reduces attack surface area and makes it easier to manage.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.17

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Users from the Identity menu.
4. Click on an individual user under the Name heading.
5. Click on API Keys in the lower left-hand corner of the page.
6. Ensure the has only has a one API Key

**From OCI CLI:**

1. Each user and in each Identity Domain

```bash
oci raw-request --http-method GET --target-uri "https://<domain-
```

endpoint>/admin/v1/ApiKeys?filter=user.ocid+eq+%<user-ocid>%22"  | jq '.data.Resources[] | "\(.fingerprint) \(.id)"'
2. Ensure only one key is returned

**Verification**

Evidence or CLI output confirms that no OCI IAM user has more than one active API key.

## 2.9 Use Unique Passwords

### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.

### Audit

---

### 2.9.3 Ensure IAM password policy prevents password reuse
**Platform:** OCI

**Rationale:** Enforcing password history ensures that passwords are not reused in for a certain period of time by the same user. If a user is not allowed to use last 24 passwords, that window of time is greater. This helps maintain the effectiveness of password security.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.6

**Evidence**

**From OCI Console:**

1. Go to Identity Domains: https://cloud.oracle.com/identity/domains/
2. Select the Compartment your Domain to review is in
3. Click on the Domain to review
4. Click on Settings
5. Click on Password policy
6. Click each Password policy in the domain
7. Ensure Previous passwords remembered is set 24 or greater

**Verification**

Evidence confirms that all OCI IAM Identity Domain password policies prevent reuse of prior passwords (minimum 24 previous passwords).

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.

### Audit

---

### 2.10.6 Ensure OCI IAM credentials unused for 45 days or more are disabled
**Platform:** OCI

**Rationale:** Disabling or removing unnecessary OCI IAM local users will reduce the window of opportunity for credentials associated with a compromised or abandoned account to be used.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.16

**Evidence**

**From OCI Console:**

Perform the following to determine if unused credentials exist:

**From OCI Console:**

For Passwords:
1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. For each domain listed, click on the name
5. Click Reports
6. Under Dormant users report click View report
7. Enter a date 45 days from today’s date in Last Successful Login Date
8. Check and ensure that Last Successful Login Date is greater than 45 days or empty For API Keys:
1. Login to OCI Console.
2. Select Observability & Management from the Services menu.
3. Select Search from Logging menu
4. Click Show Advanced Mode in the right corner
5. Select Custom from Filter by time
6. Under Select regions to search add regions
7. Under Query enter the following query in the text box: search "<tenancy-ocid>/_Audit_Include_Subcompartment" | data.identity.credentials='<tenancy-ocid>/<user-ocid>/<key-fingerprint>'  | summarize count() by data.identity.principalId
8. Enter a day range
- Note each query can only be 14 days multiple queries will be required to go 45 days
9. Click Search
10. Expand the results
11. If results the count is not zero the user has used their API key during that period
12. Repeat steps 8 – 11 for the 45-day period

**From OCI CLI:**

For Passwords:
1. Execute the below:

```bash
oci identity-domains users list --all --endpoint <identity-domain-endpoint> --
```

attributes urn:ietf:params:scim:schemas:oracle:idcs:extension:userState:User:lastSuccessfulLog inDate --profile Oracle --query '.data.resources[]|."user-name" + "  " + ."urn- ietf-params-scim-schemas-oracle-idcs-extension-user-state-user"."last-successful- login-date"'
2. Review the output the that the date is under 45 days, or no date means they have not logged in For API Keys:
1. Create the search query text:

```bash
export query="search \"<tenancy-ocid>/_Audit_Include_Subcompartment\" |
```

data.identity.credentials='*<key-finger-print>'  | summarize count() by data.identity.principalId"
2. Select a day range. Date format is 2024-12-01
- Note each query can only be 14 days multiple queries will be required to go 45 days
3. Execute the below:

```bash
oci logging-search search-logs --search-query $query --time-start <start-date> --
```

time-end <end-date> --query 'data.results[0].data.count'

```bash
export query="search \"<tenancy-ocid>/_Audit_Include_Subcompartment\" |
```

data.identity.credentials='*<key-finger-print>'  | summarize count() by data.identity.principalId"
4. If results the count is not zero, the user has used their API key during that period
5. Repeat steps 2 – 4 for the 45-day period

**Verification**

Evidence or CLI output confirms that OCI IAM user credentials unused for 45 days or more are disabled or removed.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.

### Audit

---

### 2.11.11 Ensure API keys are not created for tenancy administrator users
**Platform:** OCI

**Rationale:** For performing day-to-day operations tenancy administrator access is not needed. Service-level administrative users with API keys should be used to apply privileged security principle.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.12

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. Select Identity & Security from the Services menu.
3. Select Domains from the Identity menu.
4. Click on the 'Default' Domain in the (root).
5. Click on 'Groups'.
6. Select the 'Administrators' group by clicking on the Name
7. Click on each local or synchronized Administrators member profile
8. Click on API Keys to verify if a user has an API key associated.

**Verification**

Evidence or CLI output confirms that no tenancy `Administrators` group member has an active OCI API key.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.14.11 Ensure MFA is enabled for all users with a console password
**Platform:** OCI

**Rationale:** Multi factor authentication adds an extra layer of security during the login process and makes it harder for unauthorized users to gain access to OCI resources.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.7

**Evidence**

**From OCI Console:**

1. Go to Identity Domains: https://cloud.oracle.com/identity/domains/
2. Select the Compartment your Domain to review is in
3. Click on the Domain to review
4. Click on Security
5. Click Sign-on policies
6. Select the sign-on policy to review
7. Under the sign-on rules header, click the three dots on the rule with the highest priority.
8. Select Edit sign-on rule
9. Verify that allow access is selected and prompt for an additional factor is enabled
- This requires users to enable MFA when they next login next however, to determine users have enabled MFA use the below CLI. From the CLI:
- This CLI command checks which users have enabled MFA for their accounts
1. Execute the below: tenancy_ocid=`oci iam compartment list --raw-output --query "data[?contains(\"compartment-id\",'.tenancy.')].\"compartment-id\" | [0]"`

```bash
for id_domain_url in `oci iam domain list --compartment-id $tenancy_ocid --all | jq
-r '.data[] | .url'`
```

do

```bash
oci identity-domains users list --endpoint $id_domain_url 2>/dev/null | jq -r
'.data.resources[] | select(."urn-ietf-params-scim-schemas-oracle-idcs-extension-
```

mfa-user"."mfa-status"!="ENROLLED")' 2>/dev/null | jq -r '.ocid'

```bash
done
for region in `oci iam region-subscription list | jq -r '.data[] | ."region-name"'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE --
all 2>/dev/null | jq -r '.data[] | .id'`
```

do

```bash
for id_domain_url in `oci iam domain list --compartment-id $compid --
region $region --all 2>/dev/null | jq -r '.data[] | .url'`
```

do

```bash
oci identity-domains users list --endpoint $id_domain_url
```

2>/dev/null | jq -r '.data.resources[] | select(."urn-ietf-params-scim-schemas- oracle-idcs-extension-mfa-user"."mfa-status"!="ENROLLED")' 2>/dev/null | jq -r '.ocid'

```bash
done
done
done
```

2. Ensure no results are returned

**Verification**

Evidence or CLI output confirms that multi-factor authentication (MFA) is enabled for all OCI IAM users with console access.

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.

### Audit

---

### 2.18.3 Ensure service level admins are created to manage resources of particular service
**Platform:** OCI

**Rationale:** Creating service-level administrators helps in tightly controlling access to Oracle Cloud Infrastructure (OCI) services to implement the least-privileged security principle.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.1

**Evidence**

**From OCI CLI:**

1. Set up OCI CLI with an IAM administrator user who has read access to IAM resources such as groups and policies.
2. Run OCI CLI command providing the root_compartment_OCID Get the list of groups in a tenancy

```bash
oci iam group list --compartment-id <root_compartment_OCID> | grep name
```

A tenancy with identity domains : The above CLI commands work with the default identity domain only. For IaaS resource management, users and groups created in the default domain are sufficient.
3. Ensure distinct administrative groups are created as per your organization's definition of service-administrators.
4. Verify the appropriate policies are created for the service-administrators groups to have the right access to the corresponding services. Retrieve the policy statements scoped at the tenancy level and/or per compartment.

```bash
oci iam policy list --compartment-id <root_compartment_OCID> | grep "in tenancy"

oci iam policy list --compartment-id <root_compartment_OCID> | grep "in
```

compartment" The --compartment-id parameter can be changed to a child compartment to get policies associated with child compartments.

```bash
oci iam policy list --compartment-id <child_compartment_OCID> | grep "in
```

compartment" Verify the results to ensure the right policies are created for service-administrators to have the necessary access.

**Verification**

Evidence of IAM policies and groups confirms that separate service-level administrator groups exist per service/compartment rather than relying on tenancy-wide administrators, and the developer affirms the separation matches operational responsibilities.

---

### 2.18.4 Ensure permissions on all resources are given only to the tenancy administrator group
**Platform:** OCI

**Rationale:** Permission to manage all resources in a tenancy should be limited to a small number of users in the Administrators group for break-glass situations and to set up users/groups/policies when a tenancy is created. No group other than Administrators in a tenancy should need access to all resources in a tenancy, as this violates the enforcement of the least privilege principle.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.2

**Evidence**

**From OCI CLI:**

1. Run OCI CLI command providing the root compartment OCID to get the list of groups having access to manage all resources in your tenancy.

```bash
oci iam policy list --compartment-id <root_compartment_OCID> | grep -i "to manage
```

all-resources in tenancy"
2. Verify the results to ensure only the Administrators group has access to manage all resources in tenancy. "Allow group Administrators to manage all-resources in tenancy"

**Verification**

Evidence or CLI output confirms that `manage all-resources in tenancy` is granted exclusively to the tenancy `Administrators` group.

---

### 2.18.5 Ensure IAM administrators cannot update tenancy Administrators group
**Platform:** OCI

**Rationale:** These policy statements ensure that no other group can manage tenancy administrator users or the membership to the 'Administrators' group thereby gain or remove tenancy administrator access.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 1.3

**Evidence**

**From OCI CLI:**

1. Run the following OCI CLI commands providing the root_compartment_OCID

```bash
oci iam policy list --compartment-id <root_compartment_OCID> | grep -i " to use
```

users in tenancy"

```bash
oci iam policy list --compartment-id <root_compartment_OCID> | grep -i " to use
```

groups in tenancy"
2. Verify the results to ensure that the policy statements that grant access to use or manage users or groups in the tenancy have a condition that excludes access to Administrators group or to users in the Administrators group.

**Verification**

Evidence or CLI output confirms that IAM administrator policies explicitly prevent non-tenancy administrators from modifying the tenancy `Administrators` group membership or credentials.

# 3 Logging and Monitoring
## 3.1 Establish and Maintain Detailed Enterprise Asset Inventory

### Description

Establish and maintain an accurate, detailed, and up-to-date inventory of all enterprise assets with the potential to store or process data, to include: end-user devices (including portable and mobile), network devices, non-computing/IoT devices, and servers. Ensure the inventory records the network address (if static), hardware address, machine name, enterprise asset owner, department for each asset, and whether the asset has been approved to connect to the network. For mobile end-user devices, MDM type tools can support this process, where appropriate. This inventory includes assets connected to the infrastructure physically, virtually, remotely, and those within cloud environments. Additionally, it includes assets that are regularly connected to the enterprise’s network infrastructure, even if they are not under control of the enterprise. Review and update the inventory of all enterprise assets bi-annually, or more frequently.


### Rationale

It is necessary to first identify the systems and devices that need to be secured before taking additional steps towards achieving a suitable security baseline.

### Audit

---

### 3.1.2 Ensure default tags are used on resources
**Platform:** OCI

**Rationale:** In the case of an incident having default tags like “CreatedBy” applied will provide info on who created the resource without having to search the Audit logs.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.1

**Evidence**

**From OCI Console:**

1. Login to OCI Console.
2. From the navigation menu, select Identity & Security.
3. Under Identity, select Compartments.
4. Click the name of the root compartment.
5. Under Resources, select Tag Defaults.
6. In the Tag Defaults table, verify that there is a Tag with a value of

```bash
${iam.principal.name} and a Tag Key Status of Active.
```

Note: The name of the tag may be different then “CreatedBy” if the Tenancy Administrator has decided to use another tag.

**From OCI CLI:**

1. List the active tag defaults defined at the Root compartment level by using the Tenancy OCID as compartment id. Note: The Tenancy OCID can be found in the ~/.oci/config file used by the OCI Command Line Tool

```bash
oci iam tag-default list --compartment-id=<tenancy_ocid> --query="data
[?\"lifecycle-state\"=='ACTIVE']".{"name:\"tag-definition-name\","value:value""} --
```

output table
2. Verify in the table returned that there is at least one row that contains the value of

```bash
${iam.principal.name}.
```

**Verification**

Evidence or CLI output confirms that default tags (including resource creator tracking) are configured on the root compartment.

## 3.2 Tune Security Event Alerting Thresholds

### Description

Tune security event alerting thresholds monthly, or more frequently.


### Rationale

Tools must be tuned to reduce the prevalence of both false negatives and false positives.

### Audit

---

### 3.2.3 Ensure Cloud Guard is enabled in the root compartment of the tenancy
**Platform:** OCI

**Rationale:** Cloud Guard provides an automated means to monitor a tenancy for resources that are configured in an insecure manner as well as risky network activity from these resources.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.14

**Evidence**

**From OCI Console:**

1. Type Cloud Guard into the Search box at the top of the Console.
2. Click Cloud Guard from the "Services" submenu.
3. View if Cloud Guard is enabled

**From OCI CLI:**

1. Retrieve the Cloud Guard status from the console

```bash
oci cloud-guard configuration get --compartment-id <tenancy-ocid> --query
'data.status'
```

2. Ensure the returned value is "ENABLED"`

**Verification**

Evidence or CLI output confirms that Oracle Cloud Guard is enabled (`status: ENABLED`) in the root compartment of the tenancy with active detector and responder recipes.

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.

### Audit

---

### 3.9.14 Create at least one notification topic and subscription to receive monitoring alerts
**Platform:** OCI

**Rationale:** Creating one or more notification topics allow administrators to be notified of relevant changes made to OCI infrastructure.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.2

**Evidence**

**From OCI Console:**

1. Go to the Notifications Service page: https://console.us-ashburn- 1.oraclecloud.com/notification/topics
2. Select the Compartment that hosts the notifications
3. Find and click the Topic relevant to your monitoring alerts.
4. Ensure a valid active subscription is shown.

**From OCI CLI:**

1. List the topics in the Compartment that hosts the notifications

```bash
oci ons topic list --compartment-id <compartment OCID> --all
```

2. Note the OCID of the monitoring topic(s) using the topic-id field of the returned JSON and use it to list the subscriptions

```bash
oci ons subscription list --compartment-id <compartment OCID> --topic-id <topic
```

OCID> --all
3. Ensure at least one active subscription is returned

**Verification**

Evidence or CLI output confirms that at least one active OCI Notifications topic and confirmed subscription exist to receive security and monitoring alerts.

---

### 3.9.15 Ensure a notification is configured for Identity Provider changes
**Platform:** OCI

**Rationale:** OCI Identity Providers allow management of User ID / passwords in external systems and use of those credentials to access OCI resources. Identity Providers allow users to single sign-on to OCI console and have other OCI credentials like API Keys. Monitoring and alerting on changes to Identity Providers will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.3

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Identity Provider Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Identity and Event Types: Identity Provider – Create, Identity Provider - Delete and Identity Provider – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitycontrolplane.createidentityprovider com.oraclecloud.identitycontrolplane.deleteidentityprovider com.oraclecloud.identitycontrolplane.updateidentityprovider
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes Identity Provider create, update, and delete events to an active notification topic.

---

### 3.9.16 Ensure a notification is configured for IdP group mapping changes
**Platform:** OCI

**Rationale:** IAM Policies govern access to all resources within an OCI Tenancy. IAM Policies use OCI Groups for assigning the privileges. Identity Provider Groups could be mapped to OCI Groups to assign privileges to federated users in OCI. Monitoring and alerting on changes to Identity Provider Group mappings will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.4

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Idp Group Mapping Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Identity and Event Types: Idp Group Mapping – Create, Idp Group Mapping – Delete and Idp Group Mapping – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<displa-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitycontrolplane.addidpgroupmapping com.oraclecloud.identitycontrolplane.updateidpgroupmapping com.oraclecloud.identitycontrolplane.removeidpgroupmapping
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes Identity Provider group mapping create, update, and delete events to an active notification topic.

---

### 3.9.17 Ensure a notification is configured for IAM group changes
**Platform:** OCI

**Rationale:** IAM Groups control access to all resources within an OCI Tenancy. Monitoring and alerting on changes to IAM Groups will help in identifying changes to satisfy least privilege principle.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.5

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles IAM Group Changes
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the Rule Conditions section contains a condition for the Service Identity and Event Types: Group – Create, Group – Delete and Group – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitycontrolplane.creategroup com.oraclecloud.identitycontrolplane.deletegroup com.oraclecloud.identitycontrolplane.updategroup
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes IAM group create, update, and delete events to an active notification topic.

---

### 3.9.18 Ensure a notification is configured for IAM policy changes
**Platform:** OCI

**Rationale:** IAM Policies govern access to all resources within an OCI Tenancy. Monitoring and alerting on changes to IAM policies will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.6

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles IAM Policy Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Identity and Event Types: Policy – Create, Policy - Delete and Policy – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitycontrolplane.createpolicy com.oraclecloud.identitycontrolplane.deletepolicy com.oraclecloud.identitycontrolplane.updatepolicy
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes IAM policy create, update, and delete events to an active notification topic.

---

### 3.9.19 Ensure a notification is configured for user changes
**Platform:** OCI

**Rationale:** Users use or manage Oracle Cloud Infrastructure resources. Monitoring and alerting on changes to Users will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.7

**Evidence**

**From OCI Console:**

1. Using the search box to navigate to events
2. Navigate to the rules page
3. Select the Compartment that hosts the rules
4. Find and click the Rule that handles IAM User Changes
5. Ensure the Rule is ACTIVE
6. Click the Edit Rule button and verify that the Rule Conditions section contains a condition for the Service Identity and Event Types: User – Create, User – Delete, User – Update, User Capabilities – Update, User State – Update
7. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitycontrolplane.createuser com.oraclecloud.identitycontrolplane.deleteuser com.oraclecloud.identitycontrolplane.updateuser com.oraclecloud.identitycontrolplane.updateusercapabilities com.oraclecloud.identitycontrolplane.updateuserstate
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes IAM user create, update, delete, state-change, and capability-change events to an active notification topic.

---

### 3.9.20 Ensure a notification is configured for VCN changes
**Platform:** OCI

**Rationale:** Virtual Cloud Networks (VCNs) closely resembles a traditional network. Monitoring and alerting on changes to VCNs will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.8

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles VCN Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Networking and Event Types: VCN – Create, VCN - Delete and VCN – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.virtualnetwork.createvcn com.oraclecloud.virtualnetwork.deletevcn com.oraclecloud.virtualnetwork.updatevcn
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes Virtual Cloud Network (VCN) create, update, and delete events to an active notification topic.

---

### 3.9.21 Ensure a notification is configured for changes to route tables
**Platform:** OCI

**Rationale:** Route tables control traffic flowing to or from Virtual Cloud Networks and Subnets. Monitoring and alerting on changes to route tables will help in identifying changes these traffic flows.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.9

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Route Table Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Networking and Event Types: Route Table – Change Compartment, Route Table – Create, Route Table - Delete and Route Table - Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.virtualnetwork.changeroutetablecompartment com.oraclecloud.virtualnetwork.createroutetable com.oraclecloud.virtualnetwork.deleteroutetable com.oraclecloud.virtualnetwork.updateroutetable
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes route table create, update, and delete events to an active notification topic.

---

### 3.9.22 Ensure a notification is configured for security list changes
**Platform:** OCI

**Rationale:** Security Lists control traffic flowing into and out of Subnets within a Virtual Cloud Network. Monitoring and alerting on changes to Security Lists will help in identifying changes to these security controls.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.10

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Security List Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Networking and Event Types: Security List – Change Compartment, Security List – Create, Security List - Delete and Security List – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-ocid>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.virtualnetwork.changesecuritylistcompartment com.oraclecloud.virtualnetwork.createsecuritylist com.oraclecloud.virtualnetwork.deletesecuritylist com.oraclecloud.virtualnetwork.updatesecuritylist
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes security list create, update, and delete events to an active notification topic.

---

### 3.9.23 Ensure a notification is configured for network security group changes
**Platform:** OCI

**Rationale:** Network Security Groups control traffic flowing between Virtual Network Cards attached to Compute instances. Monitoring and alerting on changes to Network Security Groups will help in identifying changes these security controls.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.11

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Network Security Group Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Networking and Event Types: Network Security Group – Change Compartment, Network Security Group – Create, Network Security Group - Delete and Network Security Group – Update
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display name used>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following conditions are present: com.oraclecloud.virtualnetwork.changenetworksecuritygroupcompartment com.oraclecloud.virtualnetwork.createnetworksecuritygroup com.oraclecloud.virtualnetwork.deletenetworksecuritygroup com.oraclecloud.virtualnetwork.updatenetworksecuritygroup
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes network security group create, update, and delete events to an active notification topic.

---

### 3.9.24 Ensure a notification is configured for changes to network gateways
**Platform:** OCI

**Rationale:** Network Gateways act as routers between VCNs and the Internet, Oracle Services Networks, other VCNS, and on-premise networks. Monitoring and alerting on changes to Network Gateways will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.12

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Network Gateways Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Networking and Event Types: DRG – Create DRG – Delete DRG – Update DRG Attachment – Create DRG Attachment – Delete DRG Attachment – Update Internet Gateway – Create Internet Gateway – Delete Internet Gateway – Update Internet Gateway – Change Compartment Local Peering Gateway – Create Local Peering Gateway – Delete End Local Peering Gateway – Update Local Peering Gateway – Change Compartment NAT Gateway – Create NAT Gateway – Delete NAT Gateway – Update NAT Gateway – Change Compartment Service Gateway – Create Service Gateway – Delete End Service Gateway – Update Service Gateway – Attach Service Service Gateway – Detach Service Service Gateway – Change Compartment
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id <compartment-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.virtualnetwork.createdrg com.oraclecloud.virtualnetwork.deletedrg com.oraclecloud.virtualnetwork.updatedrg com.oraclecloud.virtualnetwork.createdrgattachment com.oraclecloud.virtualnetwork.deletedrgattachment com.oraclecloud.virtualnetwork.updatedrgattachment com.oraclecloud.virtualnetwork.changeinternetgatewaycompartment com.oraclecloud.virtualnetwork.createinternetgateway com.oraclecloud.virtualnetwork.deleteinternetgateway com.oraclecloud.virtualnetwork.updateinternetgateway com.oraclecloud.virtualnetwork.changelocalpeeringgatewaycompartment com.oraclecloud.virtualnetwork.createlocalpeeringgateway com.oraclecloud.virtualnetwork.deletelocalpeeringgateway.end com.oraclecloud.virtualnetwork.updatelocalpeeringgateway com.oraclecloud.natgateway.changenatgatewaycompartment com.oraclecloud.natgateway.createnatgateway com.oraclecloud.natgateway.deletenatgateway com.oraclecloud.natgateway.updatenatgateway com.oraclecloud.servicegateway.attachserviceid com.oraclecloud.servicegateway.changeservicegatewaycompartment com.oraclecloud.servicegateway.createservicegateway com.oraclecloud.servicegateway.deleteservicegateway.end com.oraclecloud.servicegateway.detachserviceid com.oraclecloud.servicegateway.updateservicegateway
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes network gateway (IGW, DRG, NAT, Service, Local Peering) create, update, and delete events to an active notification topic.

---

### 3.9.25 Ensure a notification is configured for Oracle Cloud Guard problems detected
**Platform:** OCI

**Rationale:** Cloud Guard provides an automated means to monitor a tenancy for resources that are configured in an insecure manner as well as risky network activity from these resources. Monitoring and alerting on Problems detected by Cloud Guard will help in identifying changes to the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.15

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Compartment that hosts the rules
3. Find and click the Rule that handles Cloud Guard Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition for the Service Cloud Guard and Event Types: Detected – Problem, Remediated – Problem, and Dismissed - Problem
6. Verify that in the Actions section the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Compartment OCID

```bash
oci events rule list --compartment-id=<compartment OCID> --query "data [?\"display-name\"=='<display name used>']".{"id:id"} --output table
```

1. List the details of a specific Event Rule based on the OCID of the rule.
2. In the JSON output locate the Conditions key-value pair and verify that the following Conditions are present: "com.oraclecloud.cloudguard.problemdetected","com.oraclecloud.cloudguard.problemdis missed","com.oraclecloud.cloudguard.problemremediated"
1. Verify the value of the is-enabled attribute is true
2. In the JSON output verify that actionType is ONS and locate the topic-id
3. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id=<topic id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule routes Oracle Cloud Guard problem detected, dismissed, and remediated events to an active notification topic.

---

### 3.9.26 Ensure a notification is configured for Local OCI User Authentication
**Platform:** OCI

**Rationale:** Users should rarely use OCI local authenticated and be authenticated via organizational standard Identity providers, not local credentials. Access in this matter would represent a break glass activity and should be monitored to see if changes made impact the security posture.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 4.18

**Evidence**

**From OCI Console:**

1. Go to the Events Service page: https://cloud.oracle.com/events/rules
2. Select the Root Compartment that hosts the rules
3. Click the Rule that handles Identity SignOn Changes (if any)
4. Ensure the Rule is ACTIVE
5. Click the Edit Rule button and verify that the RuleConditions section contains a condition Event Type for the Service Identity SignOn and Event Types: Interactive Login
6. On the Action Type contains: Notifications and that a valid Topic is referenced.

**From OCI CLI:**

1. Find the OCID of the specific Event Rule based on Display Name and Tenancy OCID

```bash
oci events rule list --compartment-id <tenancy-ocid> --query "data [?\"display-name\"=='<display-name>']".{"id:id"} --output table
```

2. List the details of a specific Event Rule based on the OCID of the rule.

```bash
oci events rule get --rule-id <rule-id>
```

3. In the JSON output locate the Conditions key value pair and verify that the following Conditions are present: com.oraclecloud.identitysignon.interactivelogin
4. Verify the value of the is-enabled attribute is true
5. In the JSON output verify that actionType is ONS and locate the topic-id
6. Verify the correct topic is used by checking the topic name

```bash
oci ons topic get --topic-id <topic-id> --query data.{"name:name"} --output table
```

**Verification**

Evidence or CLI output confirms that an enabled OCI Events rule (or Cloud Guard / monitoring alert) detects and notifies on local OCI user authentication events.

# 4 Networking
## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 4.2.7 Ensure Oracle Integration Cloud (OIC) access is restricted to allowed sources
**Platform:** OCI

**Rationale:** Restricting connectivity to OIC Instances reduces an OIC instance’s exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.6

**Evidence**

**From OCI Console:**

1. Login into the OCI Console
2. Click in the search bar, top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right of the screen.
5. Enter the following query in the query box:

```bash
query integrationinstance resources
```

6. For each OIC Instance returned click on the link under Display name
7. Click on Network Access 8 .Ensure Restrict Network Access is selected and the IP Address/CIDR Block as well as Virtual Cloud Networks are correct
8. Repeat for other subscribed regions

**From OCI CLI:**

1. Execute the following command:

```bash
for region in `oci iam region list | jq -r '.data[] | .name'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE
2>/dev/null | jq -r '.data[] | .id'`
```

do output=`oci integration integration-instance list --compartment-id

```bash
$compid --region $region --all 2>/dev/null | jq -r '.data[] | select(."network-endpoint-details"."network-endpoint-type" == null)'`
if [ ! -z "$output" ]; then echo $output; fi
done
done
```

2. Ensure allowlisted-http-ips and allowed-http-vcns are correct

**Verification**

Evidence confirms that every in-scope Oracle Integration Cloud (OIC) instance restricts network access to explicitly allowed IP/VCN sources (or no OIC instances are deployed), and the developer affirms the allowlist matches authorized sources.

---

### 4.2.8 Ensure Oracle Analytics Cloud (OAC) access is restricted to allowed sources or deployed within a Virtual Cloud Network
**Platform:** OCI

**Rationale:** Restricting connectivity to Oracle Analytics Cloud instances reduces an OAC instance’s exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.7

**Evidence**

**From OCI Console:**

From Console: 1 Login into the OCI Console 2. Click in the search bar, top of the screen. 3. Type Advanced Resource Query and hit enter. 4. Click the Advanced Resource Query button in the upper right of the screen. 5. Enter the following query in the query box:

```bash
query analyticsinstance resources
```

6. For each OAC Instance returned click on the link under Display name.
7. Ensure Access Control Rules IP Address/CIDR Block as well as Virtual Cloud Networks are correct.
8. Repeat for other subscribed regions.

**From OCI CLI:**

1. Execute the following command:

```bash
for region in `oci iam region list | jq -r '.data[] | .name'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE
2>/dev/null | jq -r '.data[] | .id'`
```

do output=`oci analytics analytics-instance list --compartment-id $compid --region $region --all 2>/dev/null | jq -r '.data[] | select(."network-endpoint- details"."network-endpoint-type"  == "PUBLIC")'`

```bash
if [ ! -z "$output" ]; then echo $output; fi
done
done
```

2. Ensure network-endpoint-type are correct.

**Verification**

Evidence confirms that every in-scope Oracle Analytics Cloud (OAC) instance is deployed with a private VCN endpoint or restricts access to explicitly allowed sources (or no OAC instances are deployed), and the developer affirms the allowlist.

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 4.3.14 Ensure no security lists allow ingress from 0.0.0.0/0 to port 22
**Platform:** OCI

**Rationale:** Removing unfettered connectivity to remote console services, such as Secure Shell (SSH), reduces a server's exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.1

**Evidence**

**From OCI Console:**

1. Login to the OCI Console.
2. Click the search bar at the top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right corner of the screen.
5. Enter the following query in the query box:

```bash
query SecurityList resources where
(IngressSecurityRules.source = '0.0.0.0/0' &&
IngressSecurityRules.protocol = 6 &&
IngressSecurityRules.tcpOptions.destinationPortRange.max >= 22 &&
IngressSecurityRules.tcpOptions.destinationPortRange.min <= 22)
```

6. Ensure the query returns no results.

**From OCI CLI:**

1. Execute the following command:

```bash
oci search resource structured-search --query-text "query SecurityList resources
where
(IngressSecurityRules.source = '0.0.0.0/0' &&
IngressSecurityRules.protocol = 6 &&
IngressSecurityRules.tcpOptions.destinationPortRange.max >= 22 &&
IngressSecurityRules.tcpOptions.destinationPortRange.min <= 22)
"
```

2. Ensure the query returns no results.

**From Cloud Guard:**

Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in Recommendation 3.15.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console.
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) in the Detector Rules column.
6. Select the vertical ellipsis icon and chose Edit on the VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) row.
7. In the Edit Detector Rule window find the Input Setting box and verify/add to the Restricted Protocol: Ports List setting to TCP:[22], UDP:[22].
8. Click the Save button.

**Cloud Guard (CLI):**

1. Update the VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) Detector Rule in Cloud Guard to generate Problems if a VCN security list allows public access via port 22 with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule update --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id SECURITY_LISTS_OPEN_SOURCE --details '{"configurations":[{ "configKey" : "securityListsOpenSourceConfig", "name" : "Restricted Protocol:Ports List", "value" : "TCP:[22], UDP:[22]", "dataType" : null, "values" : null }]}'

**Verification**

Evidence or CLI query output returns zero OCI Security Lists permitting ingress from `0.0.0.0/0` to TCP port 22.

---

### 4.3.15 Ensure no security lists allow ingress from 0.0.0.0/0 to port 3389
**Platform:** OCI

**Rationale:** Removing unfettered connectivity to remote console services, such as Remote Desktop Protocol (RDP), reduces a server's exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.2

**Evidence**

**From OCI Console:**

1. Login into the OCI Console
2. Click in the search bar at the top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right corner of the screen.
5. Enter the following query in the query box:

```bash
query SecurityList resources where
(IngressSecurityRules.source = '0.0.0.0/0' &&
IngressSecurityRules.protocol = 6 &&
IngressSecurityRules.tcpOptions.destinationPortRange.max >= 3389 &&
IngressSecurityRules.tcpOptions.destinationPortRange.min <= 3389)
```

6. Ensure query returns no results.

**From OCI CLI:**

1. Execute the following command:

```bash
oci search resource structured-search --query-text "query SecurityList resources
where
(IngressSecurityRules.source = '0.0.0.0/0' &&
IngressSecurityRules.protocol = 6 &&
IngressSecurityRules.tcpOptions.destinationPortRange.max >= 3389 &&
IngressSecurityRules.tcpOptions.destinationPortRange.min <= 3389)
"
```

2. Ensure query returns no results.

**From Cloud Guard:**

To Enable Cloud Guard Auditing: Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in Recommendation 3.15.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console .
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) in the Detector Rules column.
6. Select the vertical ellipsis icon and choose Edit on the VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) row.
7. In the Edit Detector Rule window find the Input Setting box and verify/add to the Restricted Protocol: Ports List setting to TCP:[3389], UDP:[3389].
8. Click the Save button.

**Cloud Guard (CLI):**

1. Update the VCN Security list allows traffic to non-public port from all sources (0.0.0.0/0) Detector Rule in Cloud Guard to generate Problems if a VCN security list allows public access via port 3389 with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule update --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id SECURITY_LISTS_OPEN_SOURCE --details '{"configurations":[{ "configKey" : "securityListsOpenSourceConfig", "name" : "Restricted Protocol:Ports List", "value" : "TCP:[3389], UDP:[3389]", "dataType" : null, "values" : null }]}'

**Verification**

Evidence or CLI query output returns zero OCI Security Lists permitting ingress from `0.0.0.0/0` to TCP port 3389.

---

### 4.3.16 Ensure no network security groups allow ingress from 0.0.0.0/0 to port 22
**Platform:** OCI

**Rationale:** Removing unfettered connectivity to remote console services, such as Secure Shell (SSH), reduces a server's exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.3

**Evidence**

**From OCI Console:**

1. Login into the OCI Console.
2. Click the search bar at the top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right corner of the screen.
5. Enter the following query in the query box:

```bash
query networksecuritygroup resources where lifeCycleState = 'AVAILABLE'
```

6. For each of the network security groups in the returned results, click the name and inspect each of the security rules.
7. Ensure that there are no security rules with direction: Ingress, Source: 0.0.0.0/0, and Destination Port Range: 22.

**From OCI CLI:**

Issue the following command, it should return no values.

```bash
for region in $(oci iam region-subscription list | jq -r '.data[] | ."region-
```

name"') do echo "Enumerating region $region"

```bash
for compid in $(oci iam compartment list --include-root --compartment-id-in-
```

subtree TRUE 2>/dev/null | jq -r '.data[] | .id') do echo "Enumerating compartment $compid"

```bash
for nsgid in $(oci network nsg list --compartment-id $compid --region
$region --all 2>/dev/null | jq -r '.data[] | .id')
```

do output=$(oci network nsg rules list --nsg-id=$nsgid --all 2>/dev/null |

```bash
jq -r '.data[] | select(.source == "0.0.0.0/0" and .direction == "INGRESS" and
((."tcp-options"."destination-port-range".max >=  22 and ."tcp-options"."destination-port-range".min <= 22) or ."tcp-options"."destination-port-range" == null))')
if [ ! -z "$output" ]; then echo "NSGID: ", $nsgid, "Security Rules: ",
$output; fi
done
done
done
```

**From Cloud Guard:**

To Enable Cloud Guard Auditing: Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in Recommendation 3.15.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console .
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find NSG ingress rule contains disallowed IP/port in the Detector Rules column.
6. Select the vertical ellipsis icon and chose Edit on the NSG ingress rule contains disallowed IP/port row.
7. In the Edit Detector Rule window find the Input Setting box and verify/add to the Restricted Protocol: Ports List setting to TCP:[22], UDP:[22].
8. Click the Save button.

**Cloud Guard (CLI):**

1. Update the NSG ingress rule contains disallowed IP/port Detector Rule in Cloud Guard to generate Problems if a network security group allows ingress network traffic to port 22 with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule update --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id VCN_NSG_INGRESS_RULE_PORTS_CHECK --details '{"configurations":[ {"configKey" : "nsgIngressRuleDisallowedPortsConfig", "name" : "Default disallowed ports", "value" : "TCP:[22], UDP:[22]", "dataType" : null, "values" : null }]}'

**Verification**

Evidence or CLI query output returns zero OCI Network Security Groups permitting ingress from `0.0.0.0/0` to TCP port 22.

---

### 4.3.17 Ensure no network security groups allow ingress from 0.0.0.0/0 to port 3389
**Platform:** OCI

**Rationale:** Removing unfettered connectivity to remote console services, such as Remote Desktop Protocol (RDP), reduces a server's exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.4

**Evidence**

**From OCI CLI:**

Issue the following command, it should not return anything.

```bash
for region in $(oci iam region-subscription list | jq -r '.data[] | ."region-
```

name"') do echo "Enumerating region $region"

```bash
for compid in $(oci iam compartment list --include-root --compartment-id-in-
```

subtree TRUE 2>/dev/null | jq -r '.data[] | .id') do echo "Enumerating compartment $compid"

```bash
for nsgid in $(oci network nsg list --compartment-id $compid --region
$region --all 2>/dev/null | jq -r '.data[] | .id')
```

do output=$(oci network nsg rules list --nsg-id=$nsgid --all 2>/dev/null |

```bash
jq -r '.data[] | select(.source == "0.0.0.0/0" and .direction == "INGRESS" and
((."tcp-options"."destination-port-range".max >=  3389 and ."tcp-options"."destination-port-range".min <= 3389) or ."tcp-options"."destination-port-range" == null))')
if [ ! -z "$output" ]; then echo "NSGID: ", $nsgid, "Security Rules: ",
$output; fi
done
done
done
```

**From Cloud Guard:**

To Enable Cloud Guard Auditing: Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in Recommendation 3.15.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console.
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find NSG ingress rule contains disallowed IP/port in the Detector Rules column.
6. Select the vertical ellipsis icon and chose Edit on the NSG ingress rule contains disallowed IP/port row.
7. In the Edit Detector Rule window find the Input Setting box and verify/add to the Restricted Protocol: Ports List setting to TCP:[3389], UDP:[3389].
8. Click the Save button.

**Cloud Guard (CLI):**

1. Update the NSG ingress rule contains disallowed IP/port Detector Rule in Cloud Guard to generate Problems if a network security group allows ingress network traffic to port 3389 with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule update --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id VCN_NSG_INGRESS_RULE_PORTS_CHECK --details '{"configurations":[ {"configKey" : "nsgIngressRuleDisallowedPortsConfig", "name" : "Default disallowed ports", "value" : "TCP:[3389], UDP:[3389]", "dataType" : null, "values" : null }]}'

**Verification**

Evidence or CLI query output returns zero OCI Network Security Groups permitting ingress from `0.0.0.0/0` to TCP port 3389.

---

### 4.3.18 Ensure the default security list of every VCN restricts all traffic except ICMP within VCN
**Platform:** OCI

**Rationale:** Removing unfettered connectivity to OCI resource, reduces a server's exposure to unauthorized access or data exfiltration.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.5

**Evidence**

**From OCI Console:**

1. Login into the OCI Console
2. Click on Networking -> Virtual Cloud Networks from the services menu
3. For each VCN listed Click on Security Lists
4. Click on Default Security List for <VCN Name>
5. Verify that there is no Ingress rule with 'Source 0.0.0.0/0'
6. Verify that there is no Egress rule with 'Destination 0.0.0.0/0, All Protocols'

**Verification**

Evidence or CLI output confirms that the default Security List for every VCN allows no ingress or egress traffic other than ICMP within the VCN.

# 5 Storage
## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 5.5.7 Ensure no Object Storage buckets are publicly visible
**Platform:** OCI

**Rationale:** Removing unfettered reading of objects in a bucket reduces an organization's exposure to data loss.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 5.1.1

**Evidence**

**From OCI Console:**

1. Login into the OCI Console
2. Click in the search bar at the top of the screen.
3. Type Advanced Resource Query and click enter.
4. Click the Advanced Resource Query button in the upper right of the screen.
5. Enter the following query in the query box: query bucket resources where (publicAccessType == 'ObjectRead') || (publicAccessType == 'ObjectReadWithoutList')
6. Ensure query returns no results

**From OCI CLI:**

1. Execute the following command:

```bash
oci search resource structured-search --query-text "query
bucket resources
where
(publicAccessType == 'ObjectRead') || (publicAccessType ==
'ObjectReadWithoutList')"
```

2. Ensure query returns no results

**From Cloud Guard:**

To Enable Cloud Guard Auditing: Ensure Cloud Guard is enabled in the root compartment of the tenancy. For more information about enabling Cloud Guard, please look at the instructions included in Recommendation 3.15.

**Cloud Guard (Console):**

1. Type Cloud Guard into the Search box at the top of the Console.
2. Click Cloud Guard from the “Services” submenu.
3. Click Detector Recipes in the Cloud Guard menu.
4. Click OCI Configuration Detector Recipe (Oracle Managed) under the Recipe Name column.
5. Find Bucket is public in the Detector Rules column.
6. Verify that the Bucket is public Detector Rule is Enabled.

**Cloud Guard (CLI):**

1. Verify the Bucket is public Detector Rule in Cloud Guard is enabled to generate Problems if Object Storage Buckets are configured to be accessible over the public Internet with the following command:

```bash
oci cloud-guard detector-recipe-detector-rule get --detector-recipe-id <insert
```

detector recipe ocid> --detector-rule-id BUCKET_IS_PUBLIC

**Verification**

Evidence or CLI query output returns zero OCI Object Storage buckets with `publicAccessType` set to `ObjectRead` or `ObjectReadWithoutList`.

# 6 Database Services
## 6.7 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 6.7.3 Ensure Oracle Autonomous Shared Databases (ADB) access is restricted to allowed sources or deployed within a Virtual Cloud Network
**Platform:** OCI

**Rationale:** Restricting connectivity to ADB-S Databases reduces an ADB-S database’s exposure to risk.

**External Reference:** CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2, Section 2.8

**Evidence**

**From OCI Console:**

1. Login into the OCI Console
2. Click in the search bar, top of the screen.
3. Type Advanced Resource Query and hit enter.
4. Click the Advanced Resource Query button in the upper right of the screen.
5. Enter the following query in the query box:

```bash
query autonomousdatabase resources
```

6. For each ABD-S database returned click on the link under Display name
7. Click Edit next to Access Control List
8. Ensure `Access Control Rules’ IP Address/CIDR Block as well as VCNs are correct
9. Repeat for other subscribed regions

**From OCI CLI:**

1. Execute the following command:

```bash
for region in `oci iam region list | jq -r '.data[] | .name'`;
```

do

```bash
for compid in `oci iam compartment list --compartment-id-in-subtree TRUE
2>/dev/null | jq -r '.data[] | .id'`
```

do

```bash
for adbid in `oci db autonomous-database list --compartment-id $compid
--region $region --all 2>/dev/null | jq -r '.data[] | select(."nsg-ids"  ==
null).id'`
```

do output=`oci db autonomous-database get --autonomous-database-id

```bash
$adbid --region $region --query=data.{"WhiteListIPs:\"whitelisted-ips\","id:id""} -
-output table 2>/dev/null`
if [ ! -z "$output" ]; then echo $output; fi
done
done
done
```

2. Ensure WhiteListIPs are correct.

**Verification**

Evidence confirms that every in-scope Oracle Autonomous Shared Database (ADB) is deployed on a private VCN endpoint or restricts access via an explicit IP/VCN Access Control List (or no ADB instances are deployed), and the developer affirms the allowlist.
