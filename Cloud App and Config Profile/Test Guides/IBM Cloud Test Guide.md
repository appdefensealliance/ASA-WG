# Cloud App and Config Profile — IBM Cloud Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[# 2 Identity and Access Management](#2-identity-and-access-management)

[## 2.2 Designate Personnel to Manage Incident Handling](#22-designate-personnel-to-manage-incident-handling)

[2.2.2 Ensure a support access group has been created to manage incidents with IBM Support](#222-ensure-a-support-access-group-has-been-created-to-manage-incidents-with-ibm-support)

[## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

[2.3.7 Ensure contact email is valid](#237-ensure-contact-email-is-valid)

[2.3.8 Ensure contact phone number is valid](#238-ensure-contact-phone-number-is-valid)

[## 2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.14 Ensure no owner account API key exists](#2714-ensure-no-owner-account-api-key-exists)

[2.7.15 Ensure Trusted Profiles are used in place of ServiceIDs wherever feasible](#2715-ensure-trusted-profiles-are-used-in-place-of-serviceids-wherever-feasible)

[2.7.16 Ensure Context-Based Restrictions are implemented to enforce secure, conditional access to critical resources based on network location, IP range, or identity attributes](#2716-ensure-context-based-restrictions-are-implemented-to-enforce-secure-conditional-access-to-critical-resources-based-on-network-location-ip-range-or-identity-attributes)

[2.7.17 Ensure limitations on External Identity Interactions are Enabled](#2717-ensure-limitations-on-external-identity-interactions-are-enabled)

[2.7.18 Ensure access settings to secrets follow least privilege rule and allow access for a limited time to applications and non-administrative users as needed](#2718-ensure-access-settings-to-secrets-follow-least-privilege-rule-and-allow-access-for-a-limited-time-to-applications-and-non-administrative-users-as-needed)

[## 2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.20 Ensure API keys are rotated every 90 days](#2820-ensure-api-keys-are-rotated-every-90-days)

[## 2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.7 Ensure API keys unused for 180 days are detected and optionally disabled](#2107-ensure-api-keys-unused-for-180-days-are-detected-and-optionally-disabled)

[2.10.8 Ensure Inactive User Accounts are Suspended](#2108-ensure-inactive-user-accounts-are-suspended)

[## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.12 Monitor account owner for frequent, unexpected, or unauthorized logins](#21112-monitor-account-owner-for-frequent-unexpected-or-unauthorized-logins)

[2.11.13 Restrict user API key creation and service ID creation in the account via IAM roles](#21113-restrict-user-api-key-creation-and-service-id-creation-in-the-account-via-iam-roles)

[2.11.14 Ensure Minimal Number of Users are Granted Administrative Privileges](#21114-ensure-minimal-number-of-users-are-granted-administrative-privileges)

[2.11.15 Ensure Minimal Number of Service IDs are Granted Administrative Privileges](#21115-ensure-minimal-number-of-service-ids-are-granted-administrative-privileges)

[2.11.16 Ensure the account owner can login only from a list of authorized countries/IP ranges](#21116-ensure-the-account-owner-can-login-only-from-a-list-of-authorized-countriesip-ranges)

[## 2.15 Require MFA for Remote Network Access](#215-require-mfa-for-remote-network-access)

[2.15.3 Ensure multi-factor authentication (MFA) is enabled for all users in account](#2153-ensure-multi-factor-authentication-mfa-is-enabled-for-all-users-in-account)

[## 2.16 Require MFA for Administrative Access](#216-require-mfa-for-administrative-access)

[2.16.2 Ensure multi-factor authentication (MFA) is enabled for the account owner and all administrative users](#2162-ensure-multi-factor-authentication-mfa-is-enabled-for-the-account-owner-and-all-administrative-users)

[2.16.3 Ensure multi-factor authentication (MFA) is enabled at the account level](#2163-ensure-multi-factor-authentication-mfa-is-enabled-at-the-account-level)

[## 2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.6 Ensure IAM users with the same level of access are members of access groups and IAM policies are assigned only to access groups or Trusted Profiles](#2186-ensure-iam-users-with-the-same-level-of-access-are-members-of-access-groups-and-iam-policies-are-assigned-only-to-access-groups-or-trusted-profiles)

[2.18.7 Ensure IAM Does Not Allow Public Access to Cloud Services](#2187-ensure-iam-does-not-allow-public-access-to-cloud-services)

[# 3 Logging and Monitoring](#3-logging-and-monitoring)

[## 3.6 Establish and Maintain a Secure Configuration Process](#36-establish-and-maintain-a-secure-configuration-process)

[3.6.2 Ensure Activity Tracker data is encrypted at rest](#362-ensure-activity-tracker-data-is-encrypted-at-rest)

[## 3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.27 Ensure that events are collected and processed to identify anomalies or abnormal events](#3927-ensure-that-events-are-collected-and-processed-to-identify-anomalies-or-abnormal-events)

[## 3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.9 Enable audit logging for IBM Cloud Identity and Access Management](#3109-enable-audit-logging-for-ibm-cloud-identity-and-access-management)

[3.10.10 Ensure auditing is configured in the IBM Cloud account](#31010-ensure-auditing-is-configured-in-the-ibm-cloud-account)

[# 4 Networking](#4-networking)

[## 4.1 Encrypt Confidential Data in Transit](#41-encrypt-confidential-data-in-transit)

[4.1.2 Enable TLS 1.2 at minimum for all inbound traffic on IBM Cloud Internet Services Proxy](#412-enable-tls-12-at-minimum-for-all-inbound-traffic-on-ibm-cloud-internet-services-proxy)

[4.1.3 Ensure certificates imported into or generated through IBM Cloud Secrets Manager are automatically renewed before expiration](#413-ensure-certificates-imported-into-or-generated-through-ibm-cloud-secrets-manager-are-automatically-renewed-before-expiration)

[## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.9 Ensure Web application firewall is ENABLED in IBM Cloud Internet Services (CIS)](#429-ensure-web-application-firewall-is-enabled-in-ibm-cloud-internet-services-cis)

[4.2.10 Ensure DDoS protection is Active on IBM Cloud Internet Services](#4210-ensure-ddos-protection-is-active-on-ibm-cloud-internet-services)

[## 4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.19 Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 22](#4319-ensure-no-vpc-access-control-lists-allow-ingress-from-00000-to-port-22)

[4.3.20 Ensure the default security group of every VPC restricts all traffic](#4320-ensure-the-default-security-group-of-every-vpc-restricts-all-traffic)

[4.3.21 Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 3389](#4321-ensure-no-vpc-security-groups-allow-ingress-from-00000-to-port-3389)

[4.3.22 Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 22](#4322-ensure-no-vpc-security-groups-allow-ingress-from-00000-to-port-22)

[4.3.23 Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 3389](#4323-ensure-no-vpc-access-control-lists-allow-ingress-from-00000-to-port-3389)

[4.3.24 Ensure the Default Network Security Group of Every Workspace Restricts All Traffic](#4324-ensure-the-default-network-security-group-of-every-workspace-restricts-all-traffic)

[4.3.25 Ensure no workspace security groups allow ingress from 0.0.0.0/0 to port 3389](#4325-ensure-no-workspace-security-groups-allow-ingress-from-00000-to-port-3389)

[4.3.26 Ensure no workspace network security groups allow ingress from 0.0.0.0/0 to port 22](#4326-ensure-no-workspace-network-security-groups-allow-ingress-from-00000-to-port-22)

[4.3.27 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any infrastructure ports](#4327-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-infrastructure-ports)

[4.3.28 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any administrative ports](#4328-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-administrative-ports)

[4.3.29 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any fileshare port](#4329-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-fileshare-port)

[4.3.30 Ensure no workspace network security groups allow inbound traffic from the Internet allowing access from 0.0.0.0/0 to telnet port (23) or RSH port (514)](#4330-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-allowing-access-from-00000-to-telnet-port-23-or-rsh-port-514)

[# 5 Storage](#5-storage)

[## 5.1 Establish and Maintain a Data Recovery Process](#51-establish-and-maintain-a-data-recovery-process)

[5.1.6 Ensure Keys in the IBM Cloud Key Protect Service are configured for high availability](#516-ensure-keys-in-the-ibm-cloud-key-protect-service-are-configured-for-high-availability)

[## 5.4 Encrypt Confidential Data at Rest](#54-encrypt-confidential-data-at-rest)

[5.4.3 Ensure IBM Cloud File Storage for Virtual Private Cloud is encrypted with provider managed keys](#543-ensure-ibm-cloud-file-storage-for-virtual-private-cloud-is-encrypted-with-provider-managed-keys)

[5.4.4 Ensure all data stores are encrypted in the IBM Cloud](#544-ensure-all-data-stores-are-encrypted-in-the-ibm-cloud)

[## 5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.8 Ensure network access for Cloud Object Storage is set to be exposed only on Private end-points](#558-ensure-network-access-for-cloud-object-storage-is-set-to-be-exposed-only-on-private-end-points)

[5.5.9 Ensure Cloud Object Storage bucket access is restricted by using IAM and S3 access control](#559-ensure-cloud-object-storage-bucket-access-is-restricted-by-using-iam-and-s3-access-control)

[5.5.10 Ensure Public (anonymous) Access to IBM Cloud Object Storage buckets is Disabled](#5510-ensure-public-anonymous-access-to-ibm-cloud-object-storage-buckets-is-disabled)

[# 6 Database Services](#6-database-services)

[## 6.4 Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

[6.4.3 Ensure IBM Cloud Databases disk encryption is enabled with customer managed keys](#643-ensure-ibm-cloud-databases-disk-encryption-is-enabled-with-customer-managed-keys)

[## 6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.8 Ensure network access to IBM Cloud Databases service is set to be exposed on "Private end points only"](#658-ensure-network-access-to-ibm-cloud-databases-service-is-set-to-be-exposed-on-private-end-points-only)

[## 6.7 Implement and Manage a Firewall on Servers](#67-implement-and-manage-a-firewall-on-servers)

[6.7.4 Ensure incoming connections are limited to allowed sources](#674-ensure-incoming-connections-are-limited-to-allowed-sources)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to IBM Cloud. It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information. Managed Kubernetes (IBM Cloud Kubernetes Service, CIS Section 7) is deferred alongside EKS, GKE, AKS, and OKE for future cross-provider Kubernetes coverage.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS IBM Cloud Foundations Benchmark v2.0.0](https://workbench.cisecurity.org/benchmarks)

# 2 Identity and Access Management
## 2.2 Designate Personnel to Manage Incident Handling

### Description

Designate one key person, and at least one backup, who will manage the enterprise’s incident handling process. Management personnel are responsible for the coordination and documentation of incident response and recovery efforts and can consist of employees internal to the enterprise, third-party vendors, or a hybrid approach. If using a third-party vendor, designate at least one person internal to the enterprise to oversee any third-party work. Review annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Without an incident response plan, an enterprise may not discover an attack in the first place, or, if the attack is detected, the enterprise may not follow good procedures to contain damage, eradicate the attacker’s presence, and recover in a secure fashion.

### Audit

---

### 2.2.2 Ensure a support access group has been created to manage incidents with IBM Support
**Platform:** IBM Cloud

**Rationale:** Support cases are used to raise issues to IBM Cloud. Access to IBM Cloud Support Center is managed via IAM roles. IAM roles can be used to efficiently control which users in an organization can view support cases, which can view, edit, and delete support cases, and which have no access at all. You can configure different levels of Support Center access using Access Groups.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.15

**Evidence**

**From IBM Cloud Console:**

1. In the IBM Cloud console, go to Manage, Access (IAM), and then select Access Groups.
2. Look for an access group relating to Support Center. Access Group names are customizable and vary from customer to customer.
3. To verify the access policies for an Access Group, click on an Access Group name and then click Access policies.
4. Check for access policies on the Support Center service.

**Verification**

Evidence confirms that a dedicated IBM Cloud IAM access group exists for managing support incidents with IBM Support.

## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.

### Audit

---

### 2.3.7 Ensure contact email is valid
**Platform:** IBM Cloud

**Rationale:** Maintaining a valid email address on record is important to make sure you receive important account related information.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.9

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Avatar icon, Profile.
3. Verify the Email field in the Contact information section contains your correct email address.

**Verification**

Evidence confirms that the IBM Cloud account contact email is configured, and the developer affirms that it is valid and actively monitored.

---

### 2.3.8 Ensure contact phone number is valid
**Platform:** IBM Cloud

**Rationale:** Maintaining a valid phone number on record is important to make sure you receive important account related information from IBM Cloud when necessary.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.10

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Avatar icon, Profile.
3. Verify the Primary phone number and Alternate phone number fields in the Contact information section contain your correct phone numbers.

**Verification**

Evidence confirms that the IBM Cloud account contact phone number is configured, and the developer affirms that it is valid and current.

## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 2.7.14 Ensure no owner account API key exists
**Platform:** IBM Cloud

**Rationale:** In accordance with the practice of granting least privilege, API keys should not be created by an account owner because of the level of privilege automatically granted to account-owner created API keys.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.5

**Evidence**

**From IBM Cloud Console:**

To check for the existence of an API key created by an administrative user, complete the following steps.
1. Login as any administrative user at cloud.ibm.com
2. Click Manage, Access (IAM)
3. Click API keys
4. Check for any API keys that appear under the My IBM Cloud API keys view

**Verification**

Evidence confirms that no API keys exist under the IBM Cloud account owner user.

---

### 2.7.15 Ensure Trusted Profiles are used in place of ServiceIDs wherever feasible
**Platform:** IBM Cloud

**Rationale:** One use of Trusted Profiles is to allow an application running on an IBM Cloud compute resource to assume the Trusted Profile and its access based on the identity of the compute resource where it is running, eliminating the need for the application to store and manage an API key. Trusted Profiles are preferred over ServiceIDs because they offer a more secure, scalable, and maintainable approach to identity and access management. Unlike ServiceIDs, which are static and tied to specific credentials, Trusted Profiles leverage the built-in identities of compute resources to assign least privilege access to applications running on those compute resources. They reduce the risk of credential sprawl and simplify auditing and compliance. By using Trusted Profiles for application identities, organizations can reduce the need to store and rotate API keys, improving their security posture and streamlining management.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.11

**Evidence**

**From IBM Cloud Console:**

To check if you have trusted profiles set up in your IBM Cloud account
1. Log in to the IBM Cloud Console
2. Navigate to IAM, Trusted Profiles. This section displays all existing profiles, including those assigned to users, federated identities, or compute resources like Kubernetes clusters.

**Verification**

Evidence confirms that IBM Cloud Trusted Profiles are used in place of static Service IDs wherever supported for compute/workload authentication, and the developer affirms any remaining Service IDs are justified.

---

### 2.7.16 Ensure Context-Based Restrictions are implemented to enforce secure, conditional access to critical resources based on network location, IP range, or identity attributes
**Platform:** IBM Cloud

**Rationale:** IBM Cloud's Context-Based Restrictions (CBRs) provide an essential layer of defense by enforcing access conditions based on network location or type of endpoint, not just IAM roles. This means even if a user has the correct permissions, their request can be blocked if it originates from an untrusted context. By implementing CBRs, organizations can reduce the risk of unauthorized access, enforce compliance policies, and protect critical services like Cloud Object Storage, Key Protect, and Secrets Manager. In short, CBRs help turn identity-based access into context-aware security, which is vital in today’s hybrid and distributed environments.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.12

**Evidence**

**From IBM Cloud Console:**

To check if you have a Context-Based Restriction (CBR) set in IBM Cloud, follow these steps:
1. Log in to the IBM Cloud Console:
2. Navigate to IAM, Context-based restrictions in the left-hand menu
3. Under the Rules tab, you'll see a list of all active CBR rules in your account. Each rule will show: o The network zone it applies to (e.g., IP ranges, VPCs) o The target service or resource (e.g., Cloud Object Storage, Key Protect) o The action (allow or deny) o Any conditions or exceptions
4. You can click on each rule to view its details, including which users or services it affects and when it was last modified.
5. If no rules are listed, then no CBRs are currently enforced in your account.

**Verification**

Evidence confirms that IBM Cloud Context-Based Restrictions (CBR) network zones and rules are configured and enforced for in-scope critical cloud resources.

---

### 2.7.17 Ensure limitations on External Identity Interactions are Enabled
**Platform:** IBM Cloud

**Rationale:** When a user authenticates using an API key in one account, that user can use their token to do actions in any account they are a member of providing they have access policy.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.13

**Evidence**

**From IBM Cloud Console:**

To check if you have the External identities interactions limitation set in IBM Cloud, follow these steps:
1. Log in to the IBM Cloud Console
2. Go to Manage, IAM
3. Select Settings in the left-hand menu
4. Select the Resources tab
5. In the External identity interactions box, select Edit
6. Ensure the Limited option is selected

**Verification**

Evidence confirms that IAM Account Settings restrict external identity interactions (such as external user invitations / visibility) in line with least-privilege access.

---

### 2.7.18 Ensure access settings to secrets follow least privilege rule and allow access for a limited time to applications and non-administrative users as needed
**Platform:** IBM Cloud

**Rationale:** Adopting least privilege rule improves organizations security posture and using secrets that are valid only for a limited time reduces blast radius. Also using secrets groups to assign needed access enables to follow least privilege strategy.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 8.2.2

**Evidence**

**From IBM Cloud Console:**

1. Log in to the IBM Cloud console.
2. Go to Manage, Access (IAM) and assign access to your Secrets Manager instance:
   - Create an access group for the users and service IDs that you want to give access to and add those users to the access group in IAM. For example, you might have a group of security admins that might need the same level of access.
   - After you create an access group and add users, go to Manage, Access (IAM), Access Groups.
   - Select a table row and click the Actions menu to open a list of options for that access group.
   - Click Assign Access.
   - From the list of services, select Secrets Manager and click Next.
   - In the Resources section, select Specific resources. Choose a region and Secrets Manager service instance. Then, click Next. If you choose not to provide a specific instance, access is assigned for all instances of the service within the region that you selected. If you choose not to select a region, access is granted for all instances of the service in your account. Choose a combination of platform and service access roles to assign access for access group.
   - Review your selections and click Add.
   - Click Assign.
   - Now you can add users and service IDs to the access group so that you can assign access to Secrets Manager with a single access policy. For more information, see Setting up access groups.
3. Go to Menu, Resource list to view a list of your resources.
4. Click on Security and click on the Secrets Manager instance that you want to use.
5. Assign access to a secret group.
   - In the navigation, click Secret groups.
   - Use the Secret groups table to browse the groups in your instance.
   - In the row of the group that you want to manage, click the Actions menu Manage access.
   - Select an access group to give its contained users and service IDs access to your secret group.
   - Choose a combination of access roles to assign.
   - Click Review.
   - Review your selections and click Assign.

**Verification**

Evidence confirms that IBM Cloud Secrets Manager IAM access policies restrict secret access to least-privilege groups/Trusted Profiles with scoped secret groups and time-limited access where applicable.

## 2.8 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 2.8.20 Ensure API keys are rotated every 90 days
**Platform:** IBM Cloud

**Rationale:** API key rotation can help reduce the impact to your organization if an API key becomes exposed or compromised. If you suspect that a key might have been leaked or compromised, the key must be rotated out of production and deleted.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.3

**Evidence**

**From IBM Cloud Console:**

To find out when an API key was created, complete the following steps:
1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access(IAM), API keys.
3. Identify an API key and from the Actions menu, select Details.
4. View the date the API key was created.

**Verification**

Evidence or CLI output confirms that all active IBM Cloud user and service API keys are 90 days old or newer.

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.

### Audit

---

### 2.10.7 Ensure API keys unused for 180 days are detected and optionally disabled
**Platform:** IBM Cloud

**Rationale:** If an API key is unused for long period in your account, it must be suspended or disabled as a security best practice. All API keys, even those that are used infrequently, must be rotated periodically. To reduce the likelihood of accidental exposure or leaking, monitoring for infrequently used API keys can indicate that an API key can be suspended and even deleted, if there is no anticipated future usage.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.2

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Manage, Access (IAM), and select Inactive Identities
3. Click Update report to view the most recent report of inactive identities in your account
4. Select the API keys tab to review a list of unused API keys

**Verification**

Evidence confirms that IBM Cloud API keys unused for 180 days or more are identified and disabled or deleted.

---

### 2.10.8 Ensure Inactive User Accounts are Suspended
**Platform:** IBM Cloud

**Rationale:** Users and other identities can become inactive for a number of reasons, for example, vacation, parental leave, new roles within the company, or sick leave for user identities. If an identity's access needs to be temporarily revoked, you can suspend the user in the account to prevent access.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.19

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM)`.
3. To view a list of inactive identities in the account, click Gain Insight, Inactive Identities
4. Click Update report to view the most recent report of inactive identities in your account
5. The list will also show the status for each user in the account.
6. To change a users' status, click on the Actions menu and select Remove name.
7. Under User details, select the desired status in the User status drop down.
8. Click Apply. To check the last time a user logged in, follow the steps to enable Activity Tracker with IBM Cloud Logs in recommendation Enable audit logging for IBM Cloud Identity and Access Management.

**Verification**

Evidence confirms that inactive IBM Cloud user accounts are suspended or removed from the account.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.

### Audit

---

### 2.11.12 Monitor account owner for frequent, unexpected, or unauthorized logins
**Platform:** IBM Cloud

**Rationale:** The owner of an IBM Cloud account by default has administrative privileges across the account. There may be other users also assigned administrative privileges to the account. To prevent unauthorized or unintended usage, login credentials should never be shared and users in an organization should be granted least privilege to complete their required tasks. To manage the account, administrators are granted permissions to manage services and Cloud resources. Therefore, access by the account owner to the account to run tasks should be minimum. By monitoring the number of times that the account owner and administrative users log in to the account, you can: • Monitor administrative access to the IBM Cloud account • Identify abnormal behavior • Enforce that administrators and operators of the services in your Cloud account are the ones managing the Cloud resources with their controlled and limited permissions. When a user logs in to the account, a security login event is generated. The event reports who has logged in successfully in the account. You can use these security events to monitor the number of times that administrative privilege users have logged in to the account and generate an alert if the number exceeds a threshold that you set in a period of time that you specify. Monitoring login activity of users with administrative privileges can help prevent unauthorized or unintended actions taken in the account. Account switching may result in multiple login events being logged and this should be taken into account.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.1

**Evidence**

**From IBM Cloud Console:**

Before you can monitor and manage IBM event data with IBM Cloud Logs, you must provision an instance of the IBM Cloud Logs service. Refer to the IBM Cloud Logs documentation to provision and start using an instance of IBM Cloud Logs https://cloud.ibm.com/docs/cloud-logs?topic=cloud-logs-getting-started.

**Verification**

Evidence confirms that Activity Tracker / alerting monitors the IBM Cloud account owner for frequent, unexpected, or unauthorized sign-in events.

---

### 2.11.13 Restrict user API key creation and service ID creation in the account via IAM roles
**Platform:** IBM Cloud

**Rationale:** API keys authenticate IBM Cloud identities. Once an API key has been created, an identity can use it to authenticate and perform any action the identity has access to in any account where that identity is valid and has access, even a different account from the one where the API key was created. Service IDs can be granted a subset of access that a user has, and then used to authenticate and perform actions in the account. Service IDs are intended to be used by applications and other programmatic entities, and so they persist in an account even after users who created them or had access to them have been deleted. Creating an unauthorized service ID or API key on an existing service ID could be a way for a user to gain unauthorized access to an account after they've been deleted, and so creation of service IDs and API keys should be limited to those users who have a legitimate need to do so.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.4

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Manage, Access (IAM).
3. Click Settings.
4. In the Account section of the Settings page, ensure that Restrict API key creation and Restrict service ID creation are enabled.

**Verification**

Evidence confirms that IAM Account Settings restrict user API key creation and Service ID creation to authorized administrative roles.

---

### 2.11.14 Ensure Minimal Number of Users are Granted Administrative Privileges
**Platform:** IBM Cloud

**Rationale:** The principle of granting least privilege mandates that a user must only be given access to the resources that are required to complete their task. This task can be hard to maintain when managing large numbers of users. Instead of assigning administrative privileges to individual users, create Access Groups with administrative privileges and add or remove users from these Access Groups as needed. Additionally, instead of using the Platform Administrator role for all Platform Services or all IAM-enabled services, IBM Cloud users can grant access to specific resources and account management services to better comply with the principle of granting least privilege.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.16

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access(IAM).
3. Click Users and select a User by clicking on the User name.
4. Click on the Access Policies tab. View the access policies assigned to the User to verify if that User has Administrator Role assigned.
5. Review Access Groups and Trusted Profiles to determine which grant Administrator privileges.
6. For Access Groups and Trusted Profiles that grant Administrator. privileges, review which users are members of the Access Groups or allowed to assume the Trusted Profiles.
7. Verify that all users who have Administrator privileges have a legitimate need for those privileges.

**Verification**

Evidence confirms that the number of users holding account-wide administrative IAM roles is minimized, and the developer affirms each administrator requires that access.

---

### 2.11.15 Ensure Minimal Number of Service IDs are Granted Administrative Privileges
**Platform:** IBM Cloud

**Rationale:** The principle of granting least privilege mandates that a Service ID must only be given access to the resources that are required to complete their task. This task can be hard to maintain when managing large numbers of users. Instead of assigning administrative privileges to an individual Service ID, create Access Groups with administrative privileges and add or remove Service IDs from these Access Groups as needed. Additionally, instead of using the Platform Administrator role for all Platform Services or IAM-enabled services, IBM Cloud users can grant access to specific resources and account management services to better comply with the principle of granting least privilege.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.17

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access(IAM).
3. Click Service IDs and select a Service ID by clicking on the Service ID name.
4. Click on the Access Policies tab.
5. View the access policies assigned to the Service ID to verify if that Service ID has Administrator Role assigned on all Platform Services or all IAM-enabled services
6. Verify that all service IDs that have Administrator privileges are in use and have a legitimate need for those privileges.

**Verification**

Evidence confirms that the number of Service IDs holding administrative IAM roles is minimized, and the developer affirms each privileged Service ID requires that access.

---

### 2.11.16 Ensure the account owner can login only from a list of authorized countries/IP ranges
**Platform:** IBM Cloud

**Rationale:** By default, a user can log in from any IP address. In IBM Cloud, you can restrict a user to log in only from specific IP addresses. Therefore, you can define for the account owner the list of IP addresses that are allowed. Other IP addresses will be restricted. This configuration feature per user allows you to restrict access from controlled locations and adds an additional level of security into your IBM Cloud account. When a user such as the account owner logs in, information about its IP address is included in the Activity Tracker security event. You can monitor and be notified when this event is generated in the account. You can obtain in the security event information about unauthorized location.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 3.5

**Evidence**

**From IBM Cloud Console:**

Complete the following steps to check if you monitor the locations from which the account owner logs in to the account: First, you need to identify the email of the account owner.
1. In the Cloud UI, go to Manage, Access (IAM), then select Users.
2. Identify the user that has the tag owner.
3. Select the account owner. Then, click Details.
4. Copy the email address of the account owner. Second, launch the IBM Cloud Logs instance in the region where Frankfurt and 'global' events are routed. This is the instance where login security events are collected in the account. In the All Views section, look for a view that monitors the account owner login attempts. The search query should be set to: (action login) AND initiator.name:<email address> AND -initiator.host.address:(<list of IP addresses>), where is the account owner email address, and <list of IP addresses> is the list of authorized IP addresses that are separated by OR, for example, (xxx.xxx.xxx.xxx OR xxx.xxx.xxx.xxx). Then, check that at least one alert has been configured for audit events that deviate from the expected source IPs. Additionally, context-based restrictions protect your resources by denying access to identities that don't satisfy context requirements, such as making access requests from the network zones and endpoint types that you define. You can enable context-based restrictions upon creation, or choose to set the rule to report-only mode. Use IBM Cloud Logs to monitor enabled rules and report-only rules to view how the rule affects your users, applications, and workflows without enforcing the rule. Complete the following steps to check if you monitor for context-based restrictions violations that occur in report-only mode:
1. In the IBM Cloud console, go to the Navigation Menu icon, Observability, Logging, Instances, Cloud Logs.
2. Click Open dashboard on the dashboard that you use to monitor context-based restrictions.
3. Use the search field to narrow the results to report-only context-based restrictions events.
- To view potentially blocked access requests, search for action:context- based-restrictions.policy.eval responseData.isEnforced:==false responseData.decision:Deny.
- isEnforced:==false indicates that the rule is in report-only mode.
- responseData.decision:Deny indicates that, if you enable the rule, this access request is blocked.
4. Check that at least one alert has been configured for audit events that detect high volumes of context-based restriction violations that are not being enforced.
5. Check that an alert is configured to trigger on any/all context-based restriction violations that are not being enforced which occur for the email address of the Account Owner.

**Verification**

Evidence confirms that IP/location-based login restrictions (such as Context-Based Restrictions or IAM IP allowlists) limit account owner logins to authorized IP ranges or countries.

## 2.15 Require MFA for Remote Network Access

### Description

Require MFA for remote network access.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.15.3 Ensure multi-factor authentication (MFA) is enabled for all users in account
**Platform:** IBM Cloud

**Rationale:** Multifactor authentication (MFA) adds an additional layer of security to an account by requiring users to provide an additional login credential. This requirement helps protect accounts from stolen, phished, or weak password exploits.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.6

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Settings, Account login.
4. Verify Multifactor authentication does not say None

**Verification**

Evidence confirms that multi-factor authentication (MFA) is enabled for all users in the IBM Cloud account.

## 2.16 Require MFA for Administrative Access

### Description

Require MFA for all administrative access accounts, where supported, on all enterprise assets, whether managed on-site or through a third-party provider.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.16.2 Ensure multi-factor authentication (MFA) is enabled for the account owner and all administrative users
**Platform:** IBM Cloud

**Rationale:** Multifactor authentication (MFA) adds an additional layer of security to an account by requiring users to provide an additional login credential. This requirement helps protect accounts from stolen, phished, or weak password exploits.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.7

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Settings, Account login.
4. Verify Multifactor authentication does not say None.

**Verification**

Evidence confirms that multi-factor authentication (MFA) is enabled for the IBM Cloud account owner and all administrative users.

---

### 2.16.3 Ensure multi-factor authentication (MFA) is enabled at the account level
**Platform:** IBM Cloud

**Rationale:** Multifactor authentication (MFA) adds an additional layer of security to an account by requiring users to provide an additional login credential. This requirement helps protect accounts from stolen, phished, or weak password exploits.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.8

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Settings, Account login.
4. Verify Multifactor authentication does not say None

**Verification**

Evidence confirms that account-level MFA enforcement is enabled in IBM Cloud IAM Account Settings.

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.

### Audit

---

### 2.18.6 Ensure IAM users with the same level of access are members of access groups and IAM policies are assigned only to access groups or Trusted Profiles
**Platform:** IBM Cloud

**Rationale:** You can create an access group or a Trusted Profile so that you can organize a set of users and service IDs into a single entity that makes it easy for you to assign access. You can assign a single policy to the group instead of assigning the same access multiple times for each individual user or service ID. Using access groups or Trusted Profiles reduces the number of policies that must be created and managed in the account and simplifies the process of adding new users or service IDs or modifying user and service IDs access.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.14

**Evidence**

**From IBM Cloud Console:**

Audit user access policies:
1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Users and select a user by clicking on the username.
4. Click Access Policies. ***If the user has individual access policies and you wish to remove them, complete the appropriate remediation steps.

**Verification**

Evidence confirms that IAM users receive permissions through IAM Access Groups or Trusted Profiles rather than directly attached individual user policies.

---

### 2.18.7 Ensure IAM Does Not Allow Public Access to Cloud Services
**Platform:** IBM Cloud

**Rationale:** Some customer use cases require that certain files or data are made available for all users to access, both authenticated and non-authenticated. Even if the public access setting is enabled, resources in your account are not publicly accessible unless an administrator level user has explicitly created a policy to create public access for a resource. As a best practice, if this capability is not required by your organization, it must be disabled to prevent unintentional misuse.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.18

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Settings.
4. In the public access section of IAM Settings, observe the Public access group setting.
5. If the Public access group setting is disabled, IAM is not providing public access.
6. If the Public access group setting is enabled, proceed to the Access groups page by clicking Access Groups.
7. From the list of Access Groups, select Public Access by clicking on the Access Group name.
8. Ensure that there are no access policies present for services in the list of access policies.

**Verification**

Evidence confirms that the IBM Cloud `Public Access` IAM access group contains no policies granting unauthenticated public access to in-scope cloud services.

# 3 Logging and Monitoring
## 3.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 3.6.2 Ensure Activity Tracker data is encrypted at rest
**Platform:** IBM Cloud

**Rationale:** IBM Cloud Logs uses encrypted storage for all its rest data. IBM Cloud Logs stores the Activity Tracker data in an IBM Cloud Object Storage (COS) bucket for long-term storage. By default, all objects that are stored in COS are encrypted by using randomly generated keys and an all-or-nothing-transform (AONT). Cloud Object Storage further supports additional key management scenarios to encrypt your data. This encryption model is called customer-managed encryption: 1. You can manage your keys manually by providing your own encryption keys - referred to as Server-Side Encryption with Customer-Provided Keys (SSE-C). 2. You can choose to use the integration capabilities with IBM Cloud Key Management Services like IBM Key Protect and Hyper Protect Crypto Services.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 3.6

**Evidence**

**From IBM Cloud Console:**

1. Ensure IBM Cloud Activity Tracker Event Routing is configured to route audit events to one or more IBM Cloud Logs instances as documented.
2. For each IBM Cloud Logs instance, identify the IBM Cloud Object Storage buckets that are used for both the data bucket and the metrics bucket. In some cases, these will both use the same bucket, but for some clients separate COS buckets will be used.
3. Verify the data encryption configuration of the COS buckets being used by IBM Cloud Logs to store your data. Check the bucket configuration to verify that it meets your corporate and external market regulations.
4. Ensure that the CIS control 3.2 Ensure data retention for audit events is met, which outlines the encryptions settings in detail.

**Verification**

Evidence confirms that IBM Cloud Activity Tracker / Cloud Logs storage data is encrypted at rest.

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.

### Audit

---

### 3.9.27 Ensure that events are collected and processed to identify anomalies or abnormal events
**Platform:** IBM Cloud

**Rationale:** IBM Cloud Logs and IBM Cloud Activity Tracker Event Routing add audit capabilities to your IBM Cloud architecture. Each event reports information about who requested an action on your account (initiator details), what action was requested, the resource on which the action was requested (target details), and outcome of the request. Each event is based on the Cloud Auditing Data Federation (CADF) standard. For more information about the IBM event definition, see Event types and Event fields. In IBM Cloud Activity Tracker Event Routing, events from core IBM Cloud platform services are collected automatically and can be routed to a destination for analysis such as the IBM Cloud Logs service instances in your account. Events are also collected automatically for enabled-AT services. However, some services might require an upgrade of the service plan, a configuration setting, or both, for you to be able to collect and analyze them. Core platform Activity Tracker events are available for all IBM Cloud services. These events include provisioning and deletion of service instances, tagging, and IAM management. Through an audit instance, you can troubleshoot events in real time to diagnose issues and identify problems. By using the live tail feature, you can diagnose issues, analyze stack traces and exceptions, identify the source of errors, and monitor different event sources through a single view. See Using Livetail for more information. IBM Cloud Logs custom views feature helps organize specific, relevant log information, as well as create views that help other users work and retrieve important data more efficiently. You can define private and shared views.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 3.3

**Evidence**

**From IBM Cloud Console:**

Use the following checklist to ensure that events are collected and processed to identify anomalies or abnormal events: This checklist assumes that you have a different IBM Cloud account for development, staging, Q&A, and production. When you separate accounts by domain (for example, production versus development), you isolate events for each domain and location. You use IAM to define permissions to view and manage events in an instance. Note: When a user gets read permissions to see events in an IBM Cloud Logs instance, the user gets visibility of all events in the region. Therefore, separate domains by account to avoid exposing production logs to non-authorized users. Checklist The checklist must be applied to each environment independently.
1. Ensure that events from core IBM Cloud core platform services, such as IAM are collected and available in the Cloud Logs instance where 'global' events have been routed to. Check that each core service has one or more custom views to analyze the data. o Check that you see provisioning events o Check that you see IAM identity login events o Check that you see IAM access group and policy events.
2. Ensure that events from enabled IBM Cloud services are collected in each region where you operate. Check that events are available in the audit instance that is available in the same region as your service instances. o Check for additional configuration steps that a service might require. o Check that you have a custom view for each service. o Check that events for a specific service are available for analysis through the custom view.
3. Views can be classified in categories. For example, a category might be aligned with a line of business. o Ensure that views are grouped in categories. o Check that each view belongs to the correct category.
4. Check that custom views are defined for each service to monitor events that have an outcome of failure.
5. Check that custom views are defined for each service to monitor events that report high level threat actions in your account. These events report deletion actions in the account.
6. Check that custom views are defined for each service to monitor events that report changes to resources in the account. For example, these events report actions that modify the state of a resource in your account.
7. Check that custom views are defined for each service to monitor events that report unauthorized or forbidden access to run actions in the account.
8. Check that custom views are defined for each service to monitor events that report user management actions in the account.
9. Check that custom views are defined for each service to monitor events that report actions on user management and related IAM actions. UI Instructions UI instructions that you can use to check that you have custom views to monitor activity in your account:
1. Log in to your IBM Cloud account at https://cloud.ibm.com.
2. Go to the Menu icon. Then, select Observability to access the Observability dashboard.
3. Click Logging. By default Instances are displayed.
4. Click the Cloud Logs tab.
5. The list of instances that are available on IBM Cloud is displayed. If the instances are not displayed, click Instances, Cloud Logs to display the list of logging instances.
6. Click Open dashboard for your selected instance.
7. Look for views that report events from core IBM Cloud core platform services, such as IAM. Check that the search criteria of the views match the query indicated in the search criteria provided. o Check that each view displays events with actions listed in the Events that are generated section. o Check the description of each view and ensure that it is clear and reflects the type of events that are available through the view. o Name your view according to your organization’s naming convention. Service to check: IAM Identity Query: *_platform:iam-identity* Events that are generated: [Events that are generated when a user or app logs in to the IBM Cloud](https://cloud.ibm.com/docs/account?topic=account- at_events_iam#at_events_iam_login) Service to check: IAM Access Management (IAM AM) Query: *_platform:iam-am* Events that are generated: [Events that are generated when you manage IAM policies](https://cloud.ibm.com/docs/account?topic=account- at_events_iam#at_events_iam_policies) Service to check: IAM Groups Query: *_platform:iam-groups* Events that are generated: [Events that are generated when you manage access groups](https://cloud.ibm.com/docs/account?topic=account- at_events_iam#at_events_iam_access)
8. Look for views that report events from enabled IBM Cloud services. o Check that the search query to filter data in the custom view is in the following format: _platform:<Service Name> o Check the description for each view. o Check that the name of each view follows your organization’s naming convention. To see the list of available services, see Cloud services.
9. Check that views are organized and grouped by category.
   - In the Cloud Logs web UI, select All Views
   - Check the views that are within each folder.
10. Look for views that report events that fail from enabled IBM Cloud services. o Check that the search query to filter data in the custom view is in the following format: _platform:<Service Name> AND outcome:failure o Check the description for each view. o Check that the name of each view follows your organization’s naming convention. To see the list of available services, see Cloud services.
11. Look for views that report high level of threat actions in your account. o Check that the search query to filter data in the custom view is in the following format: _platform:<Service Name> AND severity:critical o Check the description for each view. o Check that the name of each view follows your organization’s naming convention. To see the list of available services, see Cloud services.
12. Look for views that report actions that modify the state of resources in your account. o Check that the search query to filter data in the custom view is in the following format: _platform:<Service Name> AND severity:warning o Check the description for each view. o Check the name of each view follows your organizations naming convention. To see the list of available services, see Cloud services.
13. Look for views that report unauthorized or forbidden permissions on in your account. o Use the following search query to check that the custom view reports unauthorized access to run the action due to lack of permissions (RC 401): reason.reasonCode:401 o Use the following search query to check that the custom view reports forbidden access to run the action due to missing credentials (RC 403): reason.reasonCode:403 o Check the description for each view. o Check that the name of each view follows your organization’s naming convention.
14. Look for views that report user management actions in your account. o Use the following search query to check that the custom view reports user management actions in the account: (_platform:BSS AND action:user-management) o Use the following search query to check user management and related IAM actions in your account: -(_platform:iam-identity AND (action login)) AND  (_platform:iam OR (_platform:BSS AND action:user-management)) o Check the description for each view. o Check that the name of each view follows your organization’s naming convention.
15. Look for views that report successful logins in your account. o Use the following search query to check the custom view: _platform:iam-identity AND (action login) o Check the description for each view. o Check that the name of each view follows your organization’s naming convention.
16. Look for views that report Security Advisor findings, that is, security incidents that are monitored by IBM Cloud Security Advisor in your account. o Check the description for each view. o Check that the name of each view follows your organization’s naming convention.

**Verification**

Evidence confirms that IBM Cloud Activity Tracker / Cloud Logs events are collected, routed, and monitored with alerts or review workflows to detect anomalies and abnormal events.

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.

### Audit

---

### 3.10.9 Enable audit logging for IBM Cloud Identity and Access Management
**Platform:** IBM Cloud

**Rationale:** As a security officer, auditor, or manager, you can use the IBM Cloud Activity Tracker with IBM Cloud Logs service to track how users and applications interact with IBM Cloud Identity and Access Management (IAM). You can use this service to investigate abnormal activity and critical actions and comply with regulatory audit requirements.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 1.20

**Evidence**

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Go to the Menu icon. Then, select Observability to access the Observability dashboard.
3. Select Activity Tracker from the page navigation menu
4. Check that you can see an IBM Cloud Activity Tracker with IBM Cloud Logs instance in Frankfurt and one instance for each location where you operate in the IBM Cloud.

**Verification**

Evidence confirms that IAM audit event logging is enabled and routed to an active Activity Tracker / IBM Cloud Logs target.

---

### 3.10.10 Ensure auditing is configured in the IBM Cloud account
**Platform:** IBM Cloud

**Rationale:** Use IBM Cloud Activity Tracker Event Routing to configure how to route auditing events, both global and location-based event data, in your IBM Cloud. Auditing events are critical data for security operations and a key element for meeting compliance requirements. Control of the storage location is critical to building enterprise-grade solutions on the IBM Cloud. You can use Activity Tracker Event Routing, a platform service, to manage auditing events at the account-level by configuring targets and routes that define where auditing data is routed. Activity Tracker Event Routing can route events that are generated in supported regions. For example, you can use these audit events to investigate abnormal activity and critical actions, and comply with regulatory audit requirements. The audit events that are collected comply with the Cloud Auditing Data Federation (CADF) standard. Each audit event includes information about the initiator of the action, the action that is run, the target resource on which the action is requested, the observer, and the outcome of the action. For more information about the format, see Event fields. Activity Tracker events are collected as two types of events for audit-enabled services in the IBM Cloud: • Management events • Data events Data events access or modify customer data. Management events report on operational actions on IBM Cloud resources. Both types of events generate events for create, read, update, and delete (CRUD) actions. For the highest set of log analysis and monitoring capabilities, use IBM Cloud Activity Tracker Event Routing to route all audit events to IBM Cloud Logs.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 3.1

**Evidence**

**From IBM Cloud Console:**

To check that you are collecting audit events from IBM Cloud resources so that you can monitor activity in your IBM Cloud account, you can use the following check list to ensure that auditing is configured in an IBM Cloud account:
1. Ensure that routes and/or targets are defined for audit events in IBM Cloud Activity Tracker Event Routing. Be sure to include Global events, as well as for each region that you operate within.
2. Use the validate function within IBM Cloud Activity Tracker Event Routing, which ensures the configured route or target are working and are able to authenticate to the specified destination. To check if routes and/or targets are defined for audit events in IBM Cloud Activity Tracker Event Routing, complete the following steps: Note: To complete these steps, your IBM Cloud user ID (IBMid) must have the following roles:
- A platform role with viewer role for the IBM Cloud Activity Tracker Event Routing service for the account
- A service role with reader role for the IBM Cloud Activity Tracker Event Routing service for the account
- Identity and Access Management (IAM) permissions to read and list targets and routes in the account, including the following IAM actions: atracker.target.read, atracker.target.list, atracker.route.read, atracker.route.list.

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Go to the Menu icon. Then, select Observability to access the Observability dashboard.
3. Select Activity Tracker from the page navigation menu
4. Select Routing from the page navigation menu
5. Select Routes from the page navigation menu
6. All configured Routes will be listed. Review to ensure the routes cover all locations, including global.
7. Select Targets from the page navigation menu
8. All configured Targets will be listed. Ensure the Target Status is Active for all targets. If the target status is Error, the target is misconfigured and events will not be routed to the destination.

**From IBM Cloud CLI:**

1. Log in to IBM Cloud. Run the following command:

```bash
ibmcloud login -a cloud.ibm.com
```

For a federated account, run the following command:

```bash
ibmcloud login -a cloud.ibm.com --sso
```

2. List all routes that are configured in your account. Run the following command:

```bash
ibmcloud atracker route ls
```

3. Get the details of each configured route found in the list from the previous command:

```bash
ibmcloud atracker route get --route ROUTE
```

where ROUTE is the name or ID of the route.
4. List all targets that are configured in your account. Run the following command:

```bash
ibmcloud atracker target ls
```

5. Get the details of each configured target found in the list from the previous command:

```bash
ibmcloud atracker target get --target TARGET
```

where TARGET is the name or ID of the route.
6. Validate each target to ensure it is operating successfully Ensure the write status is "Success". Run the following command:

```bash
ibmcloud atracker target validate --target TARGET
```

where TARGET is the name or ID of the route.

**From IBM Cloud API:**

To make API calls to manage routes and targets, complete the following steps:
- Get an IAM access token. For more information, see Retrieving IAM access tokens.
- Identify the API endpoint in the region where you plan to configure or manage a route. For more information, see Endpoints. In this set of instructions, cURL will be used to execute the API calls.
1. List all routes that are configured in your account. Run the following command:

```bash
curl -X GET   <ENDPOINT>/api/v2/routes   -H "Authorization:  $ACCESS_TOKEN"
-H "content-type: application/json"
```

where <ENDPOINT> is the API endpoint in the region where you plan to configure or manage a route.
2. Get the details of each configured route found in the list from the previous command:

```bash
curl -X GET   <ENDPOINT>/api/v2/routes/<ROUTE_ID>   -H "Authorization:
```

$ACCESS_TOKEN"   -H "content-type: application/json" where <ENDPOINT> is the API endpoint in the region where you plan to configure or manage a route and <ROUTE_ID> is the ID of the route.
3. List all targets that are configured in your account. Run the following command:

```bash
curl -X GET <ENDPOINT>/api/v2/targets -H "Authorization: $ACCESS_TOKEN" -H
"content-type: application/json"
```

where <ENDPOINT> is the API endpoint in the region where you plan to configure or manage a route.
4. Get the details of each configured target found in the list from the previous command:

```bash
curl -X GET <ENDPOINT>/api/v2/targets/<TARGET_ID> -H "Authorization:
```

$ACCESS_TOKEN" -H "content-type: application/json" where <ENDPOINT> is the API endpoint in the region where you plan to configure or manage a route and <TARGET_ID> is the ID of the target.
5. Validate each target to ensure it is operating successfully Ensure the write_status has a status of "success". Run the following command:

```bash
curl -X POST <ENDPOINT>/api/v2/targets/<TARGET_ID>/validate -H
"Authorization: $ACCESS_TOKEN" -H "content-type: application/json"
```

where <ENDPOINT> is the API endpoint in the region where you plan to configure or manage a route and <TARGET_ID> is the ID of the target.

**Verification**

Evidence confirms that account-wide auditing (IBM Cloud Activity Tracker Event Routing) is configured to capture and route global and regional events.

# 4 Networking
## 4.1 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 4.1.2 Enable TLS 1.2 at minimum for all inbound traffic on IBM Cloud Internet Services Proxy
**Platform:** IBM Cloud

**Rationale:** Use the latest version of the TLS protocol for improved security and performance. TLS1.1 is now considered obsolete and has some vulnerabilities.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.1.1

**Evidence**

**From IBM Cloud Console:**

The Minimum TLS setting can be audited using the following mechanisms IBM Cloud Console
1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Menu icon --> Resource list
3. Select the Cloud Internet Service Instance
4. Select the domain that needs to be audited from the domains drop down
5. Choose the Security section from the left panel.
6. Click on the TLS tab in the Security panel.
7. Verify the Traffic Encryption - Minimum TLS Version is set to a value of TLS 1.2(default) or higher IBM Cloud CLI
1. Verify min_tls_version must be set to 1.2 or higher

```bash
ibmcloud cis tls-settings e476aba943b5d7d29b96135c78aa55c9 --output json
{
"min_tls_version": "1.2",
"ssl": "strict",
"tls_1_2_only": "off",
"tls_1_3": "off",
"universal": true
}
```

**Verification**

Evidence confirms that IBM Cloud Internet Services (CIS) proxy enforces a minimum TLS version of TLS 1.2 or higher for all inbound traffic (or CIS is not used).

---

### 4.1.3 Ensure certificates imported into or generated through IBM Cloud Secrets Manager are automatically renewed before expiration
**Platform:** IBM Cloud

**Rationale:** Cloud applications and services running on the platform might use certificate for different purposes - TLS or mTLS, client/server authentication and more. Ensuring your certificates are stored securely, and renewed before they expired is crucial to maintaining high security posture.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 8.2.1

**Evidence**

**From IBM Cloud Console:**

1. You can view the certificate renewal settings such as expiration date, rotation interval or state
2. Log in to the IBM Cloud console.
3. Go to Menu, Resource List to view a list of your resources.
4. Click on Security and click on the Secrets Manager instance that you want to use
5. In the Secrets table, click the Actions menu to open a list of options for your secret
6. To view the secret value, click Details To download a certificate by using Secrets Manager UI, complete the following steps
1. In the Secrets table, open the overflow menu for the certificate that you want to download
2. Click Download, the certificate file is downloaded to your local system

**Verification**

Evidence confirms that TLS certificates imported into or managed by IBM Cloud Secrets Manager have automatic renewal configured before expiration (or Secrets Manager certificates are not used).

## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 4.2.9 Ensure Web application firewall is ENABLED in IBM Cloud Internet Services (CIS)
**Platform:** IBM Cloud

**Rationale:** A WAF or Web Application Firewall helps protect web applications by filtering and monitoring HTTP traffic between a web application and the client on the Internet. Types of attacks WAF can prevent A WAF typically protects web applications from attacks such as cross-site forgery, cross-site-scripting (XSS), file inclusion, and SQL injection, among others. A WAF usually is part of a suite of tools, which together can create a holistic defense against a range of attack vectors. How a WAF works WAF is a type of reverse-proxy that protects the server from exposure by having the client requests pass through the WAF before reaching the server. It acts as shield placed between the web application and the internet. A WAF operates through a set of rules often called policies. These policies aim to protect against vulnerabilities in the application by filtering out malicious traffic. The value of a WAF comes from the speed and ease with which its policy modifications can be implemented, thereby allowing a faster response to varying attack vectors. For example, for a zero-day vulnerability the WAF vendor can deploy a patch on that will prevent the expolitation of the vulnerability.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.1.2

**Evidence**

**From IBM Cloud Console:**

The Web Application Firewall setting can be audited using the following mechanisms

**From IBM Cloud Console:**

1. Login to the IBM Cloud at https://cloud.ibm.com
2. Click Menu icon, Resource list
3. Select the Cloud Internet Service Instance
4. Select the domain that needs to be audited from the domains drop down
5. Choose the Security section from the left panel.
6. Click on the WAF tab in the Security panel.
7. Make sure the CIS Managed Ruleset and CIS OWASP Core Ruleset are both deployed and enabled

**From IBM Cloud API:**

1. Run the curl command below. The value for $iam_token will be the IBM Cloud iam token retrieved by running the command

```bash
ibmcloud iam oauth-tokens
```

Request:

```bash
curl -s
```

https://api.cis.cloud.ibm.com/v1/{crn}/zones/{zoneid}/rulesets/phases/http_re quest_firewall_managed/entrypoint \ -H 'content-type: application/json' \ -H 'accept: application/json' \ -H "x-auth-user-token: Bearer $iam_token" | jq '.result.rules[] |

```bash
{ruleid: .action_parameters.id, enabled: .enabled}'
```

Response:

```bash
{
"ruleid": "efb7b8c949ac4650a09736fc376e9aee",
"enabled": true
}
{
"ruleid": "4814384a9e5d4991b9815dcfc25d2f1f",
"enabled": true
}
```

In the above response rules map to the deployed ruleset ids as shown below CIS Managed Ruleset: efb7b8c949ac4650a09736fc376e9aee CIS OWASP Core Ruleset: 4814384a9e5d4991b9815dcfc25d2f1f

**Verification**

Evidence confirms that the Web Application Firewall (WAF) is enabled on all in-scope IBM Cloud Internet Services (CIS) domains (or CIS is not used).

---

### 4.2.10 Ensure DDoS protection is Active on IBM Cloud Internet Services
**Platform:** IBM Cloud

**Rationale:** A distributed denial of service (DDoS) attack is a malicious attempt to disrupt normal traffic of a server, service, or network by overwhelming the target or its surrounding infrastructure with a flood of internet traffic. DDoS attacks achieve effectiveness by utilizing many compromised computer systems as sources of attack traffic. Exploited machines can include computers and other networked resources such as IoT devices. From a high level, a DDoS attack is like a traffic jam clogging up a highway, preventing regular traffic from arriving at its destination. DDoS attack vectors target varying components of a network connection. While nearly all DDoS attacks involve overwhelming a target device or network with traffic, attacks can be divided into three categories. An attacker can use one or multiple attack vectors, and might even cycle through these attack vectors based on countermeasures taken by the target. Common types are: • Application layer attacks (Layer 7) • Protocol attacks (Layer 3 and Layer 4) • Volumetric attacks (amplification attacks) Application layer attacks An application layer attack is sometimes referred to as a Layer-7 DDoS attack (in reference to the 7th layer of the OSI model). The goal of these attacks is to exhaust the resources of the victim, by targeting the layer where web pages are generated on the server and delivered to the visitors in response to HTTP requests (that is, the application layer). Layer-7 attacks are challenging, because the traffic can be difficult to identify as malicious. Protocol attacks Protocol attacks utilize weaknesses in Layer 3 and Layer 4 of the ISO protocol stack to render the target inaccessible. These attacks, also known as a state- exhaustion attacks, cause a service disruption by consuming all the available state table capacity of web application servers, or of intermediate resources such as firewalls and load balancers. Volumetric attacks This category of attacks attempts to create congestion by consuming all available bandwidth between the target and the wider internet. Large amounts of data are sent to a target using a form of amplification, or by other means of creating massive traffic, such as requests from a botnet.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.1.3

**Evidence**

**From IBM Cloud Console:**

The different types of mechanisms to audit if DDoS is enabled are as follows:

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. Click Menu icon, Resource list
3. Select the Cloud Internet Service Instance
4. Click on Reliability on the Left Navigation panel.
5. Click on the Global Load Balancers tab.
6. Verify each GLB indicates that proxy is enabled by the green toggle.
7. Click on the DNS tab.
8. Verify each DNS record indicates that proxy is enabled by the green toggle.

**From IBM Cloud CLI:**

Run the following ibmcloud cli command and review the value of the proxied property to verify it is set to true for any global load balancers. This ensures that the traffic is inspected by the proxy and detect and layer 7 DDoS attacks. ic cis glbs <DOMAIN_ID> --output JSON | jq '.[] | {Name: .name, Proxied: .proxied}'

```bash
{
"Name": "tt.advanced-cert-test.batflare.com",
"Proxied": true
}
```

Run the following ibmcloud cli command and review the value of the proxied property to verify it is set to true for any DNS records that are proxiable (that can be proxied). This ensures that the traffic is inspected by the proxy and detect and layer 7 DDoS attacks. ic cis dns-records <DOMAIN_ID> --output JSON | jq '.[] | {Name: .name, Type: .type, Content: .content, Proxiable: .proxiable, Proxied: .proxied}'

```bash
{
"Name": "advanced-cert-test.batflare.com",
"Type": "A",
"Content": "1.2.3.4",
"Proxiable": true,
"Proxied": true
}
{
"Name": "tanya.advanced-cert-test.batflare.com",
"Type": "A",
"Content": "20.43.161.105",
"Proxiable": true,
"Proxied": true
}
{
"Name": "test.advanced-cert-test.batflare.com",
"Type": "AAAA",
"Content": "2001:db8::2:1",
"Proxiable": true,
"Proxied": true
}
{
"Name": "www.advanced-cert-test.batflare.com",
"Type": "CNAME",
"Content": "www.google.com",
"Proxiable": true,
"Proxied": true
}
```

**Verification**

Evidence confirms that DDoS protection is active on all in-scope IBM Cloud Internet Services (CIS) domains (or CIS is not used).

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 4.3.19 Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 22
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity to remote console services, such as SSH, reduces a server's exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.2.1

**Evidence**

**From IBM Cloud Console:**

1. Log in to the IBM Cloud Portal at https://cloud.ibm.com
2. Navigate to the Infrastructure section by clicking on the Menu icon and selecting Infrastructure, Network, Access Control Lists
3. For each access control list, follow these steps:
   - Click on the access control list name to view its details.
   - In the Inbound Rules tab, examine each rule to ensure it does not contain a port range that includes port 22 and has a Source of ANY IP OR 0.0.0.0/0. A port range value of ALL or a range that includes port 22, such as 0-1024 are inclusive of port 22.

**Verification**

Evidence confirms that no IBM Cloud VPC Access Control List permits inbound traffic from `0.0.0.0/0` or `ANY` to port 22.

---

### 4.3.20 Ensure the default security group of every VPC restricts all traffic
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity to a Virtual Server, reduces a server's exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.2.2

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com.
2. At the Menu icon, select VPC Infrastructure, VPC Layout, Security Groups`.
3. For the default security group, perform the following:
   - Ensure no Inbound Rule exists that allows unrequited traffic to the Virtual Servers.

**Verification**

Evidence confirms that the default security group of every IBM Cloud VPC restricts all unnecessary inbound and outbound traffic.

---

### 4.3.21 Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 3389
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity to remote console services, such as RDP, reduces a server's exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.2.3

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com.
2. At the Menu icon, select Infrastructure, Network, Security Groups.
3. For each security group, perform the following:
   - Select the security group name.
   - Ensure no Inbound Rule exists that has a port range that includes port 3389 and has a Source of 0.0.0.0/0. Note that a port range value of ANY or a port range that includes port 3389, e.g. 3300-3400, are inclusive of port 3389.

**Verification**

Evidence confirms that no IBM Cloud VPC security group permits inbound traffic from `0.0.0.0/0` or `ANY` to port 3389.

---

### 4.3.22 Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 22
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity to remote console services, such as SSH, reduces a server's exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.2.4

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com.
2. At the Menu icon, select Infrastructure, Network, Security Groups.
3. For each security group, perform the following:
   - Select the security group name.
   - Ensure no Inbound Rule exists that has a value that includes port 22 and has a Source of 0.0.0.0/0. Note that a port range value of ANY or a port range that includes port 22, e.g. 0-1024, are inclusive of port 22.

**Verification**

Evidence confirms that no IBM Cloud VPC security group permits inbound traffic from `0.0.0.0/0` or `ANY` to port 22.

---

### 4.3.23 Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 3389
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity to remote console services, such as RDP, reduces a server's exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 6.2.5

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com.
2. At the Menu icon, select Infrastructure, Network, Access Control Lists.
3. For each access control list, perform the following:
   - Select the access control list name.
   - Ensure no Inbound Rule exists that has a port range that includes port 3389 and has a Source of 0.0.0.0/0. Note that a port range value of ANY or a port range that includes port 3389, e.g. 3300-3400, are inclusive of port 3389.

**Verification**

Evidence confirms that no IBM Cloud VPC Access Control List permits inbound traffic from `0.0.0.0/0` or `ANY` to port 3389.

---

### 4.3.24 Ensure the Default Network Security Group of Every Workspace Restricts All Traffic
**Platform:** IBM Cloud

**Rationale:** Starting with a default security group configuration that restricts all inbound (ingress) traffic reduces the chance of exposing PowerVS resources to unintended risks.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.1

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then for each workspace that contains Network Security Groups, open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network Security Groups.
5. For the default security group, perform the following:
   - Ensure no rule exists that allows inbound (ingress) traffic flow to the Virtual Servers in the group.

**Verification**

Evidence confirms that the default Network Security Group of every in-scope IBM PowerVS workspace restricts all unnecessary traffic (or PowerVS is not used).

---

### 4.3.25 Ensure no workspace security groups allow ingress from 0.0.0.0/0 to port 3389
**Platform:** IBM Cloud

**Rationale:** Restricting access to the RDP port reduces the attack surface and lowers risk to PowerVS resources by preventing access to a critical administrative port.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.2

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:
1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes port 22 and has a Source of 0.0.0.0/0. Note that a port range value of ALL or a port range that includes port 3389, e.g. 3300-3400, are inclusive of port 3389.

**Verification**

Evidence confirms that no IBM PowerVS workspace security group allows inbound traffic from `0.0.0.0/0` to port 3389 (or PowerVS is not used).

---

### 4.3.26 Ensure no workspace network security groups allow ingress from 0.0.0.0/0 to port 22
**Platform:** IBM Cloud

**Rationale:** This control is intended to reduce the PowerVS resource attack surface and risk of compromise by preventing access to administrative ports, like SSH.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.3

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:
1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes port 22 and has a Source of 0.0.0.0/0. A port range value of ALL or a port range that includes port 22, e.g. 0-1024, are inclusive of port 22.

**Verification**

Evidence confirms that no IBM PowerVS workspace network security group allows inbound traffic from `0.0.0.0/0` to port 22 (or PowerVS is not used).

---

### 4.3.27 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any infrastructure ports
**Platform:** IBM Cloud

**Rationale:** Removing unrestricted inbound connectivity from the Internet to infrastructure ports and services, such as DNS and DHCP, reduces PowerVS resources’ exposure to risk.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.4

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:
1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes ports 53,110, 25, 67, 68, 161 or 162 and has a Source of 0.0.0.0/0.

**Verification**

Evidence confirms that no IBM PowerVS workspace network security group allows inbound internet traffic from `0.0.0.0/0` to infrastructure ports (or PowerVS is not used).

---

### 4.3.28 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any administrative ports
**Platform:** IBM Cloud

**Rationale:** Removing unrestricted connectivity from the Internet to administrative services, such as SSH, reduces a PowerVS resources risk exposure.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.5

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:
1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes ports 3389, 22, 5500, 5900, 135 or 111 and has a Source of 0.0.0.0/0.

**Verification**

Evidence confirms that no IBM PowerVS workspace network security group allows inbound internet traffic from `0.0.0.0/0` to administrative ports (or PowerVS is not used).

---

### 4.3.29 Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any fileshare port
**Platform:** IBM Cloud

**Rationale:** Removing uncontrolled connectivity from the Internet to file sharing services, such as SMB, reduces a PowerVS resources’ risk exposure.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.6

**Evidence**

**From IBM Cloud Console:**

1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes ports 139, 445 or 21 and has a Source of 0.0.0.0/0.

**Verification**

Evidence confirms that no IBM PowerVS workspace network security group allows inbound internet traffic from `0.0.0.0/0` to fileshare ports (or PowerVS is not used).

---

### 4.3.30 Ensure no workspace network security groups allow inbound traffic from the Internet allowing access from 0.0.0.0/0 to telnet port (23) or RSH port (514)
**Platform:** IBM Cloud

**Rationale:** These protocols are insecure/deprecated and should not be used in general.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 9.7

**Evidence**

**From IBM Cloud Console:**

Perform the following tasks to determine if the account is configured as prescribed:
1. Login to the IBM Cloud Portal at https://cloud.ibm.com and select Power Virtual Server user interface.
2. In the navigation panel, click Workspaces, then select the workspace that contains the Network Security Groups to review and open the Workspace details page.
3. From the workspace details page, click view virtual servers.
4. In the left navigation panel, expand Networking and then select Network security groups. For each NSG perform the following:
   - Select the access control list name
   - Ensure no Inbound Rule exists that has a port range that includes ports 23 or 514 and has a Source of 0.0.0.0/0.

**Verification**

Evidence confirms that no IBM PowerVS workspace network security group allows inbound internet traffic from `0.0.0.0/0` to telnet (port 23) or RSH (port 514) (or PowerVS is not used).

# 5 Storage
## 5.1 Establish and Maintain a Data Recovery Process

### Description

Establish and maintain a data recovery process. In the process, address the scope of data recovery activities, recovery prioritization, and the security of backup data. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Organizations need to establish and maintain data recovery practices sufficient to restore in-scope enterprise assets to a pre-incident and trusted state.

### Audit

---

### 5.1.6 Ensure Keys in the IBM Cloud Key Protect Service are configured for high availability
**Platform:** IBM Cloud

**Rationale:** Accessing your data requires decryption of the Data Encryption Key using Root Key, it is critical to have high availability feature for the root key. High availability of the key management service is necessary for both load balancing and fault tolerance. Disaster recovery is about surviving a catastrophic failure or loss of availability in a single location. Key Protect takes care of disaster recovery for your keys automatically in cross-regions supported Key Protect service.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 8.1.1.2

**Evidence**

**From IBM Cloud Console:**

To check if a of Key Protect instance is provisioned in one of the cross-regions supported Key Protect Service, complete the following steps.

**From IBM Cloud Console:**

1. Log in to the IBM Cloud console.
2. Go to Menu, Resource List to view a list of your resources.
3. From your IBM Cloud resource list, click on Security select to view all your provisioned Key Protect instances.
4. Click on instance you want to check cross-region high availability
5. Click on the endpoints on the left-hand panel and verify if the region in the endpoint is one of the regions that has cross-region high availability.

**Verification**

Evidence confirms that keys in IBM Cloud Key Protect are configured for high availability across regions/zones per recovery requirements (or Key Protect is not used).

## 5.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 5.4.3 Ensure IBM Cloud File Storage for Virtual Private Cloud is encrypted with provider managed keys
**Platform:** IBM Cloud

**Rationale:** With provider-managed keys, the file service manages encryption at rest by default with no additional configuration needed by the customer. With provider managed encryption, the service manages the root encryption keys on behalf of the customer.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 2.2.2.1

**Evidence**

**From IBM Cloud Console:**

You can use the IBM Cloud File Storage for Virtual Private Cloud configuration properties to verify whether a file share is enabled with provider managed encryption. From the IBM Cloud Console, Navigate to your file share resource:
1. In the IBM Cloud console, go to Menu icon, VPC Infrastructure, Storage, File Storage Shares. A list of all file shares is displays.
2. For each of the shares listed, ensure the encryption field specifies Provider Managed.

**Verification**

Evidence confirms that all in-scope IBM Cloud File Storage for VPC shares are encrypted at rest with provider-managed or customer-managed keys (or VPC File Storage is not used).

---

### 5.4.4 Ensure all data stores are encrypted in the IBM Cloud
**Platform:** IBM Cloud

**Rationale:** By encrypting your data with your own root key or service provided root key, you are protecting your data from unwanted access to your data. Even if the data is accessed, attacker cannot view the data as the encryption key is not stored with the data

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 8.1.1.3

**Evidence**

**From IBM Cloud Console:**

1. Log in to the IBM Cloud console.
2. Go to Menu, Resource List to view a list of your resources.
3. From your IBM Cloud resource list, click on Storage
4. From the list of Cloud Object Storage instances, click on one of the Instances
5. Cloud Object Storage dashboard shows a list of created buckets in that instance
6. Click on a bucket name to look at the details
7. Click on Key Management to see if the bucket is encrypted with an encryption key

**Verification**

Evidence confirms that all in-scope IBM Cloud data stores have encryption at rest enabled.

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 5.5.8 Ensure network access for Cloud Object Storage is set to be exposed only on Private end-points
**Platform:** IBM Cloud

**Rationale:** Restrict access to data stored in Cloud Object Storage buckets and enhance security controls by creating a context-based restriction rule that will only allow data access to the list of IP addresses that are part of your private subnet.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 2.1.3

**Evidence**

**From IBM Cloud Console:**

To check or confirm that an IBM Cloud Object Storage bucket is accessible only from a list of authorized IP addresses from private subnets, you can navigate to Access policies section available under your bucket information and check Authorized IPs list.

**From IBM Cloud Console:**

1. Go to IBM Cloud Console: https://cloud.ibm.com/resources
2. Under Storage click on the Cloud Object Storage instance you want to check. (you will be directed to a default bucket listing page)
3. Click on the Cloud Object Storage bucket for which you want to review the bucket policy/context-based restriction information
4. At the bucket information screen, click on the Permissions section on the right navigation in the bucket description.
5. Within Bucket access policies one can view the tab Context-based restrictions
6. Review the list of rules to ensure one includes the IPs/subnets you want authorized, for example, 10.0.0.0/8 would authorize all the private IP addresses that are part of the IBM Cloud Infrastructure to access the bucket.

**Verification**

Evidence confirms that network access for in-scope IBM Cloud Object Storage (COS) buckets is restricted to private endpoints only.

---

### 5.5.9 Ensure Cloud Object Storage bucket access is restricted by using IAM and S3 access control
**Platform:** IBM Cloud

**Rationale:** Assign IAM access roles for users and Service IDs against buckets, by using either the UI or the CLI to create policies. The S3 Access Control is performed using ACLs granted against buckets and objects.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 2.1.4

**Evidence**

**From IBM Cloud Console:**

Complete the following steps to review your assigned access in an account that you have been added to:
1. In the console, click Manage, Access (IAM), and select Users or Manage, Access (IAM), and select Service IDs, depending on which identity you want to review.
2. Select your name or the service ID.
3. Review the assigned access in the Access policies section.

**From IBM Cloud CLI:**

Reviewing S3 ACLs to buckets View the S3 ACLs via API or CLI. A typical API call is shown:

```bash
curl -X "GET" "https://{endpoint}/{bucket-name}?acl" \
-H "Authorization: Bearer {token}" \
```

**Verification**

Evidence confirms that IBM Cloud Object Storage bucket access is controlled through least-privilege IAM policies and S3-compatible ACLs.

---

### 5.5.10 Ensure Public (anonymous) Access to IBM Cloud Object Storage buckets is Disabled
**Platform:** IBM Cloud

**Rationale:** Buckets might have to hold open data sets for academic, research, or image repositories that are used by web applications and content delivery networks. You can make these buckets publicly accessible by using the Public Access group. But when buckets contain non-public data (e.g., restricted, internal, confidential or sensitive data), it is important to have public access disabled. To disable the public access, a previously defined access policy must be removed. By default, public access to Cloud Object Storage buckets is disabled. If an access policy is defined that allows public access, you can disable the policy by using the console.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 2.1.5

**Evidence**

**From IBM Cloud Console:**

To check if an access policy exists for a Cloud Object Storage bucket, you can list the access policies for the Public Access group.

**From IBM Cloud Console:**

1. Log in to IBM Cloud at https://cloud.ibm.com.
2. From the Menu bar, click Manage, Access (IAM).
3. Click Access groups.
4. Select Public Access
5. Check the list of access polices to see if one exists for the relevant Cloud Object Storage bucket.

**Verification**

Evidence confirms that public (anonymous) access is disabled for all in-scope IBM Cloud Object Storage buckets (no `Public Access` group policies attached).

# 6 Database Services
## 6.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 6.4.3 Ensure IBM Cloud Databases disk encryption is enabled with customer managed keys
**Platform:** IBM Cloud

**Rationale:** When it comes to encryption of data at rest in IBM Cloud, we recommend for customers to manage customer root keys that are used to protect customer data stored in data and storage services in IBM Cloud. With the support of Bring Your Own Key (BYOK), customers can manage lifecycle of their customer root keys where they can create, rotate, delete those keys. This provides a significant level of control where those CRKs are managed by the customer, which in turn increases both security control as well as meet relevant compliance requirements. These CRKs are usd in turn to protect the data encryption keys used to encrypt the data.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 4.1

**Evidence**

**From IBM Cloud Console:**

1. Log on to your IBM Cloud account
2. Go to the Menu icon, Resource List to access your list of account resources
3. Click the Database service you are interested in to open the service dashboard.
4. Ensure you are on the Manage page in the left pane.
5. You should be on the Overview tab. Scroll down to the security section.
6. The security section will show an Encryption Key section under Disks. If the value shown is Automatic Key this means the deployment does not have a customer-managed encryption key through IBM Key Protect

**From IBM Cloud CLI:**

1. At a minimum, have the Viewer role for the IBM Cloud Databases deployment.
2. Run

```bash
ibmcloud cdb deployment-about <CRN> [--all] [--json]
```

This will return the Encryption Key Status, if the deployment is created with a customer- managed encryption key, the key CRN will display here.

**Verification**

Evidence confirms that disk encryption using Customer Managed Keys (Key Protect / Hyper Protect Crypto Services) is enabled for all in-scope IBM Cloud Databases instances (or IBM Cloud Databases is not used).

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 6.5.8 Ensure network access to IBM Cloud Databases service is set to be exposed on "Private end points only"
**Platform:** IBM Cloud

**Rationale:** The use of public endpoints exposes data that is contained in the database to unnecessary risk from the outside internet.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 4.2

**Evidence**

**From IBM Cloud Console:**

1. Log on to your IBM Cloud account
2. Go to the Menu icon, Resource List to access your list of account resources
3. Click the Database service you are interested in to open the service dashboard.
4. Ensure you are on the Manage page in the left pane.
5. Click the Settings tab in the middle of the page and scroll down to Service endpoints
6. Review the toggle that displays the status of Private endpoint and Public endpoint enablement. Ensure, Public is toggled off and Private is toggled on. (Private is the default setting)

**From IBM Cloud API:**

1. Access to the API uses token authentication, by using the header Authorization: Bearer . The token must be IAM-issued. You can send in an IAM API key directly as the token or use the API key to generate an IAM Bearer Token.
2. Insert the region your deployment is in and the CRN of your deployment as indicated by {}

```bash
curl -X GET
```

https://api.{region}.databases.cloud.ibm.com/v4/ibm/deployments/{id} -H 'Authorization: Bearer <>' \ This will return something like:

```bash
{
"deployment": {
"id": "crn",
"name": "crn",
"type": "database",
"platform_options": {
"key_protect_key_id": ""
},
"version": "x.y",
"admin_username": "admin",
"enable_private_endpoints": true,
"enable_public_endpoints": false
}
}
```

Ensure that enable_private_endpoints is true and that enable_public_endpoints is false.

**Verification**

Evidence confirms that network access for all in-scope IBM Cloud Databases instances is set to `Private endpoints only` (or IBM Cloud Databases is not used).

## 6.7 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 6.7.4 Ensure incoming connections are limited to allowed sources
**Platform:** IBM Cloud

**Rationale:** IBM Cloud Databases supports Context-Based Restrictions (CBR) for both public and private endpoints. Context-based restrictions give account owners and administrators the ability to define and enforce access restrictions for resources based on a rule's criteria. The criteria include the network location of access requests, the endpoint type from where the request is sent, the multifactor authentication level of an identity, and sometimes the API that the request tries to access.

**External Reference:** CIS IBM Cloud Foundations Benchmark v2.0.0, Section 4.3

**Evidence**

**From IBM Cloud Console:**

1. Log on to your IBM Cloud account
2. On the top bar, click on Manage and then on Context-Based Restrictions
3. On the left, click on Network zones and then on the Create button.
4. Give the rule a name and fill out the other details as appropriate. Complete creation.
5. On the left, click on Network rules and then on the Create button
6. Select the appropriate database resource, such as Databases for PostgreSQL. Click on next.
7. When asked for APIs to protect, deselect All and select Data Plane instead. Click on next.
8. Under Resources, select Specific resources, and then in the dropdown, select instance
9. Click on Select a value, and you can choose a database to match. Click on review and then on continue.

**From IBM Cloud CLI:**

1. Create a zone for IP 192.0.2.2

```bash
ibmcloud cbr zone-create --addresses=192.0.2.2 --name=my_zone
```

2. Note the ID of the zone from the response, or from the zones list

```bash
ibmcloud cbr zones
```

3. Create the rule that only allows the defined zone to connect to our PostgreSQL database

```bash
ibmcloud cbr rule-create --enforcement-mode enabled --context-attributes
```

networkZoneId=ac31d7c9911cd0b98bb77490b2254258  --service-name databases-for- postgresql --service-instance 8e4ce809-5edd-47c0-b4cd-8737f030f29d --api- types crn:v1:bluemix:public:context-based-restrictions::::api-type:data-plane --description my_cbr_rule
4. Examine the list of rules.

```bash
ibmcloud cbr rules
```

Note that the direct “Using IP Allowlists on your Deployment” mechanism, as described in https://cloud.ibm.com/docs/cloud-databases?topic=cloud-databases- allowlisting&interface=ui, has been deprecated in favor of CBR.

**Verification**

Evidence confirms that all in-scope IBM Cloud Databases instances restrict incoming connections via explicit IP allowlists or Context-Based Restrictions (or IBM Cloud Databases is not used), and the developer affirms the allowlist.
