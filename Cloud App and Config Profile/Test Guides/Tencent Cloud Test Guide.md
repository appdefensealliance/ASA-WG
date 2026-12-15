# Cloud App and Config Profile — Tencent Cloud Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[# 1 Compute](#1-compute)

[## 1.4 Encrypt Confidential Data at Rest](#14-encrypt-confidential-data-at-rest)

[1.4.8 Ensure that 'Unattached disks' are encrypted](#148-ensure-that-unattached-disks-are-encrypted)

[1.4.9 Ensure that 'Virtual Machine's disk' are encrypted](#149-ensure-that-virtual-machines-disk-are-encrypted)

[# 2 Identity and Access Management](#2-identity-and-access-management)

[## 2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.21 Ensure no root account access key exists](#2721-ensure-no-root-account-access-key-exists)

[2.7.22 Ensure CAM policies that allow full "*:*" administrative privileges are not created](#2722-ensure-cam-policies-that-allow-full--administrative-privileges-are-not-created)

[## 2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.29 Ensure access keys are rotated every 90 days or less](#2829-ensure-access-keys-are-rotated-every-90-days-or-less)

[2.8.30 Ensure CAM password policy requires at least one uppercase letter](#2830-ensure-cam-password-policy-requires-at-least-one-uppercase-letter)

[2.8.31 Ensure CAM password policy requires at least one lowercase letter](#2831-ensure-cam-password-policy-requires-at-least-one-lowercase-letter)

[2.8.32 Ensure CAM password policy require at least one special character](#2832-ensure-cam-password-policy-require-at-least-one-special-character)

[2.8.33 Ensure CAM password policy require at least one digit](#2833-ensure-cam-password-policy-require-at-least-one-digit)

[2.8.34 Ensure CAM password policy requires minimum length of 14 or greater](#2834-ensure-cam-password-policy-requires-minimum-length-of-14-or-greater)

[2.8.35 Ensure CAM password policy expires passwords in 365 days](#2835-ensure-cam-password-policy-expires-passwords-in-365-days)

[2.8.36 Ensure CAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour](#2836-ensure-cam-password-policy-temporarily-blocks-logon-after-5-incorrect-logon-attempts-within-an-hour)

[## 2.9 Use Unique Passwords](#29-use-unique-passwords)

[2.9.5 Ensure CAM password policy prevents password reuse](#295-ensure-cam-password-policy-prevents-password-reuse)

[## 2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.10 Ensure users not logged on for 90 days or longer are disabled for console logon](#21010-ensure-users-not-logged-on-for-90-days-or-longer-are-disabled-for-console-logon)

[## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.18 Avoid the use of the "root" account](#21118-avoid-the-use-of-the-root-account)

[## 2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.13 Ensure that multi-factor authentication is enabled for all CAM users that have a console password](#21413-ensure-that-multi-factor-authentication-is-enabled-for-all-cam-users-that-have-a-console-password)

[## 2.16 Require MFA for Administrative Access](#216-require-mfa-for-administrative-access)

[2.16.5 Ensure Multi-factor Authentication is enabled for the "root" account](#2165-ensure-multi-factor-authentication-is-enabled-for-the-root-account)

[## 2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.9 Ensure CAM policies are attached only to groups or roles](#2189-ensure-cam-policies-are-attached-only-to-groups-or-roles)

[# 3 Logging and Monitoring](#3-logging-and-monitoring)

[## 3.4 Log Confidential Data Access](#34-log-confidential-data-access)

[3.4.3 Ensure that logging is enabled for COS buckets](#343-ensure-that-logging-is-enabled-for-cos-buckets)

[## 3.5 Configure Data Access Control Lists](#35-configure-data-access-control-lists)

[3.5.4 Ensure the COS used to store CloudAudit logs is not publicly accessible](#354-ensure-the-cos-used-to-store-cloudaudit-logs-is-not-publicly-accessible)

[## 3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.37 Ensure log monitoring and alerts are set up for CAM Role changes](#3937-ensure-log-monitoring-and-alerts-are-set-up-for-cam-role-changes)

[3.9.38 Ensure log monitoring and alerts are set up for VPC network route changes](#3938-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-network-route-changes)

[3.9.39 Ensure log monitoring and alerts are set up for VPC changes](#3939-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-changes)

[3.9.40 Ensure log monitoring and alerts are set up for COS permission changes](#3940-ensure-log-monitoring-and-alerts-are-set-up-for-cos-permission-changes)

[3.9.41 Ensure log monitoring and alerts are set up for CDB instance configuration changes](#3941-ensure-log-monitoring-and-alerts-are-set-up-for-cdb-instance-configuration-changes)

[3.9.42 Ensure a log monitoring and alerts are set up to monitor Management Console sign-in without MFA](#3942-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-management-console-sign-in-without-mfa)

[3.9.43 Ensure a log monitoring and alerts are set up to monitor the usage of "root" account](#3943-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-the-usage-of-root-account)

[3.9.44 Ensure a log monitoring and alerts are set up to monitor COS bucket policy changes](#3944-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-cos-bucket-policy-changes)

[## 3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.12 Ensure audit logs for multiple cloud resources are integrated with Cloud Log Service](#31012-ensure-audit-logs-for-multiple-cloud-resources-are-integrated-with-cloud-log-service)

[## 3.11 Collect Detailed Audit Logs](#311-collect-detailed-audit-logs)

[3.11.22 Ensure that CloudAudit is configured to export all operational log records](#31122-ensure-that-cloudaudit-is-configured-to-export-all-operational-log-records)

[3.11.23 Ensure virtual network flow log service is enabled](#31123-ensure-virtual-network-flow-log-service-is-enabled)

[# 4 Networking](#4-networking)

[## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.13 Ensure routing tables for VPC peering are "least access"](#4213-ensure-routing-tables-for-vpc-peering-are-least-access)

[## 4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.34 Ensure the security groups are configured with fine grained rules](#4334-ensure-the-security-groups-are-configured-with-fine-grained-rules)

[# 5 Storage](#5-storage)

[## 5.3 Encrypt Confidential Data in Transit](#53-encrypt-confidential-data-in-transit)

[5.3.5 Ensure that 'Secure transfer required' is set to 'Enabled'](#535-ensure-that-secure-transfer-required-is-set-to-enabled)

[## 5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.13 Ensure that COS bucket is not anonymously or publicly accessible](#5513-ensure-that-cos-bucket-is-not-anonymously-or-publicly-accessible)

[5.5.14 Ensure that there are no publicly accessible objects in storage buckets](#5514-ensure-that-there-are-no-publicly-accessible-objects-in-storage-buckets)

[# 6 Database Services](#6-database-services)

[## 6.3 Encrypt Confidential Data in Transit](#63-encrypt-confidential-data-in-transit)

[6.3.13 Ensure TencentDB for MySQL instance requires all incoming connections to use SSL](#6313-ensure-tencentdb-for-mysql-instance-requires-all-incoming-connections-to-use-ssl)

[## 6.4 Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

[6.4.5 Ensure TencentDB for MySQL instance has TDE (Transparent Data Encryption) set to 'Enabled'](#645-ensure-tencentdb-for-mysql-instance-has-tde-transparent-data-encryption-set-to-enabled)

[## 6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.10 Ensure TencentDB for MySQL instance does not allow public access](#6510-ensure-tencentdb-for-mysql-instance-does-not-allow-public-access)

[## 6.14 Ensure Adequate Audit Log Storage](#614-ensure-adequate-audit-log-storage)

[6.14.3 Ensure 'Auditing Retention' for TencentDB for MySQL instance is greater than 6 months](#6143-ensure-auditing-retention-for-tencentdb-for-mysql-instance-is-greater-than-6-months)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Tencent Cloud. It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information. Managed Kubernetes checks (CIS Section 6) and vendor Cloud Security Center / CWPP / Container Security suite checks (CIS Sections 7–9) are deferred for cross-provider consistency alongside EKS/GKE/AKS/OKE and Microsoft Defender for Cloud. CIS Sections 2.4 and 3.2 (identical VPC Flow Log checks) are consolidated into a single requirement.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Tencent Cloud Foundation Benchmark v1.0.1](https://workbench.cisecurity.org/benchmarks)

# 1 Compute
## 1.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 1.4.8 Ensure that 'Unattached disks' are encrypted
**Platform:** Tencent Cloud

**Rationale:** Enabling encryption for unattached disks safeguards stored data against unauthorized access, even when the disks are not attached to a CVM instance. The encryption process is transparent, providing security without impacting normal operations.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.8

**Evidence**

**From Tencent Cloud Console:**

1. Logon to CVM Console.
2. In the left pane, click Cloud Block Storage.
3. Select region -> each Disk ID/Name.
4. Ensure that each disk has enpowered Encryption

**Verification**

Evidence confirms that all unattached CBS cloud disks have encryption at rest enabled.

---

### 1.4.9 Ensure that 'Virtual Machine's disk' are encrypted
**Platform:** Tencent Cloud

**Rationale:** Enabling disk encryption protects data at rest, mitigating the risk of unauthorized access in the event of storage compromise. The encryption process is transparent to applications, providing security without affecting normal operations.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.9

**Evidence**

**From Tencent Cloud Console:**

1. Logon to CVM Console.
2. In the left pane, click Cloud Block Storage.
3. Select region -> each Disk ID/Name.
4. Ensure that each disk has enabled Encryption

**Verification**

Evidence confirms that all attached CVM virtual machine disks have encryption at rest enabled.

# 2 Identity and Access Management
## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 2.7.21 Ensure no root account access key exists
**Platform:** Tencent Cloud

**Rationale:** Access keys for the root account provide full programmatic access to all Tencent Cloud resources. If these keys are leaked, the entire cloud environment may be exposed to unauthorized access and exploitation. It is highly recommended that all access keys associated with the root account should not be generated.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.2

**Evidence**

**From Tencent Cloud Console:**

Perform the following to determine if the 'root' user account has access keys:

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. In the left-side navigation pane, click Access Key.
3. Review the list of access keys for the root account. Ensure list is empty.

**Verification**

Evidence confirms that no active API SecretId/SecretKey pairs exist for the Tencent Cloud root account.

---

### 2.7.22 Ensure CAM policies that allow full "*:*" administrative privileges are not created
**Platform:** Tencent Cloud

**Rationale:** Permissive ":" policies violate the principle of least privilege and dramatically increase organizational risk in the event of account compromise or administrative error. It is highly recommended to start with a minimum set of permissions and grant additional permissions as necessary. Least privilege principle: granting only the permissions required to perform tasks. Determine what users need to do and then create policies with permissions only fits those tasks, instead of allowing full administrative privileges.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.15

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Policies.
3. In the Policy page, click Custom Policy .
4. Review custom policies and make sure that no policy has a statement that includes "Effect": Allow, "Action": *, and "Resource": *, or any policy with such statement is not attached to any CAM identities (including CAM users, user groups, or roles).

**Verification**

Evidence confirms that no custom CAM policies granting full `*:*` administrative privileges are created or attached.

## 2.8 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 2.8.29 Ensure access keys are rotated every 90 days or less
**Platform:** Tencent Cloud

**Rationale:** Regular rotation limits the exposure window of a potentially compromised key, and supports compliance with industry frameworks (such as ISO 27001).

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.6

**Evidence**

**From Tencent Cloud Console:**

Perform the following to determine if access keys are rotated within 90 days:

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User List.
3. Click each Username > API Key, check the Create time that a key was created.
4. Make sure that no user has a key created earlier than 90 days ago.

**Verification**

Evidence confirms that all active CAM user API access keys are 90 days old or newer.

---

### 2.8.30 Ensure CAM password policy requires at least one uppercase letter
**Platform:** Tencent Cloud

**Rationale:** Password complexity, including uppercase characters, increases resistance against brute force and dictionary attacks.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.7

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure Uppercase letters is selected in the At least contain setting.

**Verification**

Evidence confirms that the CAM password policy requires at least one uppercase letter.

---

### 2.8.31 Ensure CAM password policy requires at least one lowercase letter
**Platform:** Tencent Cloud

**Rationale:** The use of mixed character cases increases overall password complexity, reducing predictability.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.8

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure Lowercase letters is selected in the At least contain setting.

**Verification**

Evidence confirms that the CAM password policy requires at least one lowercase letter.

---

### 2.8.32 Ensure CAM password policy require at least one special character
**Platform:** Tencent Cloud

**Rationale:** Special symbols increase password entropy and heighten defense against targeted guessing attacks.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.9

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure Special characters (excluding space) is selected in the At least contain setting.

**Verification**

Evidence confirms that the CAM password policy requires at least one special character.

---

### 2.8.33 Ensure CAM password policy require at least one digit
**Platform:** Tencent Cloud

**Rationale:** Including numbers adds an additional layer of complexity to passwords

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.10

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure Digit is selected in the At least contain setting.

**Verification**

Evidence confirms that the CAM password policy requires at least one digit.

---

### 2.8.34 Ensure CAM password policy requires minimum length of 14 or greater
**Platform:** Tencent Cloud

**Rationale:** Longer passwords are exponentially harder to compromise via brute force methods and align with leading security frameworks.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.11

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure that the value of Minimum password length is set between 14 and 32.

**Verification**

Evidence confirms that the CAM password policy requires a minimum password length of 14 characters or greater.

---

### 2.8.35 Ensure CAM password policy expires passwords in 365 days
**Platform:** Tencent Cloud

**Rationale:** CAM password policies can require passwords to be expired after a given number of days. Mandating password changes at regular intervals decreases the probability of long-term credential compromise.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.13

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure that the value of Periodically invalid is set to 365 days or less.

**Verification**

Evidence confirms that the CAM password policy enforces password expiration within 365 days.

---

### 2.8.36 Ensure CAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour
**Platform:** Tencent Cloud

**Rationale:** Immediate lockout after repeated failures is an effective deterrent against brute-force and credential stuffing attacks.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.14

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure that the value of Retry constraints is set to 5.

**Verification**

Evidence confirms that the CAM password policy enforces temporary logon lockout after 5 incorrect logon attempts within an hour.

## 2.9 Use Unique Passwords

### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.

### Audit

---

### 2.9.5 Ensure CAM password policy prevents password reuse
**Platform:** Tencent Cloud

**Rationale:** Prevents cyclical or repeated password use, mitigating risks associated with credentials previously leaked or reused across systems.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.12

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console.
2. Click Users > User Settings.
3. Under the Password rule, ensure that the value of Limitation on duplications is set between 1 and 24.

**Verification**

Evidence confirms that the CAM password policy prevents password reuse (`Limitation on duplications` configured between 1 and 24).

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.

### Audit

---

### 2.10.10 Ensure users not logged on for 90 days or longer are disabled for console logon
**Platform:** Tencent Cloud

**Rationale:** Inactive accounts are prime targets for attackers seeking to exploit forgotten or abandoned access points. Disabling them reduces the potential attack surface.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.5

**Evidence**

**From Tencent Cloud Console:**

Use the CAM console to generate a report from User Management. See each user’s last login time. Or, query CloudAudit logs for user activity. Using the CAM console:
1. Login in to CAM console
2. Click Dashboard > Download user credential report.
3. Check the LastConsoleLoginTime column to see if there are any time records older than 90 days.

**Verification**

Evidence confirms that CAM users who have not logged on for 90 days or longer have console logon disabled.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.

### Audit

---

### 2.11.18 Avoid the use of the "root" account
**Platform:** Tencent Cloud

**Rationale:** The root account is the initial account created during registration in Tencent Cloud which requires the owners' identity. This account holds unrestricted privileges across the Tencent Cloud platform, encompassing billing, service management, and user management. Any compromise or misuse of the root account poses significan risks to the entire cloud environment, potentially leading to accidental or intentional destructive actions.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.1

**Evidence**

**From Tencent Cloud Console:**

You can review CloudAudit logs for actions performed by the root account (i.e., the main account uin). In the Tencent Cloud Console, navigate to CloudAudit and identify operations performed by the root user.

**Verification**

Evidence confirms that the Tencent Cloud root account is not used for routine daily or administrative operations.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.14.13 Ensure that multi-factor authentication is enabled for all CAM users that have a console password
**Platform:** Tencent Cloud

**Rationale:** Implementing MFA for all console users safeguards against risks posed by compromised login credentials and adds another layer of defense against unauthorized access.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.4

**Evidence**

**From Tencent Cloud Console:**

1. Login in to CAM console
2. Click Users > User List.
3. Inspect the “MFA Status” column for each user.

**Verification**

Evidence confirms that multi-factor authentication (MFA) is enabled for all CAM users with a console password.

## 2.16 Require MFA for Administrative Access

### Description

Require MFA for all administrative access accounts, where supported, on all enterprise assets, whether managed on-site or through a third-party provider.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.16.5 Ensure Multi-factor Authentication is enabled for the "root" account
**Platform:** Tencent Cloud

**Rationale:** MFA introduces an additional authentication factor (such as OTP generation via a hardware or software device), significantly lowering the risk of unauthorized access in the event of password compromise.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.3

**Evidence**

**From Tencent Cloud Console:**

1. Login in to Account Center.
2. Click Security Settings in the left-side navigation bar.
3. Verify that the MFA device is bound to the root account by checking under Basic Settings > MFA Device.

**Verification**

Evidence confirms that multi-factor authentication (MFA) is enabled for the Tencent Cloud root account.

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.

### Audit

---

### 2.18.9 Ensure CAM policies are attached only to groups or roles
**Platform:** Tencent Cloud

**Rationale:** Group-based and role-based assignments streamline permission management, make audits more efficient, and reduce the risk of excessive or outdated permissions.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 1.16

**Evidence**

**From Tencent Cloud Console:**

In the CAM Console, review policy assignment details and identify any policies linked directly to user accounts. Alternatively, Using the management console:
1. Login in to CAM console.
2. Click Users > User List.
3. Click on each username under User List, Username > Permissions > Permission Policy , ensure no policy is selected.

**Verification**

Evidence confirms that CAM policies are attached only to CAM user groups or roles, not directly to individual CAM users.

# 3 Logging and Monitoring
## 3.4 Log Confidential Data Access

### Description

Log confidential data access, including modification and disposal.


### Rationale

Organizations need reliable forensic information about access, modification, and deletion of confidential data.

### Audit

---

### 3.4.3 Ensure that logging is enabled for COS buckets
**Platform:** Tencent Cloud

**Rationale:** Enabling COS bucket logging on target COS bucket allows capturing of all events that affect objects within the bucket. Storing logs in a separate bucket ensure secure, auditable access to log data, which is critical for security monitoring and incident response.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.3

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure access logging is enabled in COS bucket: Through the management console:
1. Logon to COS console.
2. In the Bucket List pane, click on a target COS bucket.
3. Click Logging.
4. Under Logging, ensure Status is set to Enabled.

**Verification**

Evidence confirms that access logging is enabled for all in-scope COS buckets.

## 3.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 3.5.4 Ensure the COS used to store CloudAudit logs is not publicly accessible
**Platform:** Tencent Cloud

**Rationale:** Allowing public access to COS containing CloudAudit log content may aid an adversary in identifying weaknesses in the affected account's use or configuration.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.2

**Evidence**

**From Tencent Cloud Console:**

Perform the following to determine if any public access is granted to the COS bucket via an ACL:

**From Tencent Cloud Console:**

1. Login to CloudAudit Console.
2. In the API activity history pane on the left, click Trails.
3. In the Trails pane, click the bucket names in the COS bucket column.
4. Log on to COS Console.
5. Click Bucket List in the left navigation bar.
6. Click on the designated COS bucket that is used to store CloudAudit logs the bucket and click Configure.
7. Click Permission Management > Bucket Access Permissions > Ensure Private Read and Write is configured for COS bucket.

**Verification**

Evidence confirms that the COS bucket storing CloudAudit logs has `Private Read/Write` ACL and no public/anonymous access policy.

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.

### Audit

---

### 3.9.37 Ensure log monitoring and alerts are set up for CAM Role changes
**Platform:** Tencent Cloud

**Rationale:** CAM offers predefined and custom roles to enforce least-privilege access to resources. By leveraging Log Service to monitor CAM role lifecycle activities in real time, users can promptly identify any potential malicious actions, enhancing overall identity and access governance.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.9

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure the log monitoring and alerts are set up for CAM Role Changes:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has CAM in the Resource type,and include the following events: CreateRole, UpdateAssumeRolePolicy, DeleteRole, AttachRolePolicy, DetachRolePolicy.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
8. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the log topic ID of the log.
9. Check whether the alarm policy includes the following query statements. eventName:(CreateRole OR UpdateAssumeRolePolicy OR DeleteRole OR AttachRolePolicy OR DetachRolePolicy) AND resourceType:cam | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured in CLS / Cloud Monitor for CAM role creation, modification, and deletion events.

---

### 3.9.38 Ensure log monitoring and alerts are set up for VPC network route changes
**Platform:** Tencent Cloud

**Rationale:** VPC routes define the network paths between Tencent Cloud VPCs and external destinations. Monitoring changes to these routes enables timely detection of unauthorized or unexpected modifications, ensuring that all traffic flows through intended and secure paths, thereby enhancing network security and operational reliability.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.11

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure log monitoring and alerts are set up for VPC network route changes:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has VPC in the Resource type,and include the following events: CreateRoutes,ReplaceRoutes,DeleteRoutes,ModifyRouteTableAttribute,Disable Routes,EnableRoutes.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:(CreateRoutes OR ReplaceRoutes OR DeleteRoutes OR ModifyRouteTableAttribute OR DisableRoutes OR EnableRoutes) AND resourceType:vpc | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for VPC route table and route entry change events.

---

### 3.9.39 Ensure log monitoring and alerts are set up for VPC changes
**Platform:** Tencent Cloud

**Rationale:** Monitoring VPC changes helps ensure that network traffic flows as intended and that any unauthorized or unexpected modifications are detected promptly, minimizing potential impact on connectivity and operational stability.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.12

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure the log monitoring and alerts are set up for VPC changes:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has VPC in the Resource type,and include the following events: CreateVpc,DeleteVpc,ModifyVpcAttribute,AttachClassicLinkVpc,DetachClassicLi nkVpc.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:(CreateVpc OR DeleteVpc OR ModifyVpcAttribute OR AttachClassicLinkVpc OR DetachClassicLinkVpc) AND resourceType:vpc | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for VPC creation, modification, and deletion events.

---

### 3.9.40 Ensure log monitoring and alerts are set up for COS permission changes
**Platform:** Tencent Cloud

**Rationale:** Monitoring changes to COS bucket permissions help ensure that access to sensitive data is controlled and any unauthorized or unintended modifications are detected promptly. This enables timely remediation, reducing the risk of data exposure and strengthening overall cloud storage security.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.13

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure log monitoring and alerts are set up for COS permission changes:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has COS in the Resource type,and include the following events: PutBucketACL, GetBucketACL.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:(PutBucketACL OR GetBucketACL) AND resourceType:cos | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for COS bucket ACL and permission change events.

---

### 3.9.41 Ensure log monitoring and alerts are set up for CDB instance configuration changes
**Platform:** Tencent Cloud

**Rationale:** Monitoring changes to CDB Instance configuration enable timely detection of unauthorized or unintended modifications, helping to prevent misconfigurations that could impact database security, availability, or performance. This allows for prompt remediation and strengthens overall database governance.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.14

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure the log monitoring and alerts are set up for CDB instance configuration changes:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has CDB in the Resource type,and include the following events:UpgradeDBInstanceEngineVersion, UpgradeDBInstance, ModifyDBInstanceReadOnlyStatus, ModifyDBInstanceVipVport, ModifyAccountPrivileges, ModifyBackupConfig, CreateBackup, DeleteBackup.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:(UpgradeDBInstanceEngineVersion OR UpgradeDBInstance OR ModifyDBInstanceReadOnlyStatus OR ModifyDBInstanceVipVport OR ModifyAccountPrivileges OR ModifyBackupConfig OR CreateBackup OR DeleteBackup) AND resourceType:cdb | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for TencentDB (CDB) instance configuration change events.

---

### 3.9.42 Ensure a log monitoring and alerts are set up to monitor Management Console sign-in without MFA
**Platform:** Tencent Cloud

**Rationale:** Monitoring single-factor console logins improves visibility into accounts without MFA protection, enabling timely detection of potentially vulnerable access. This helps strengthen account security and reduces the risk of unauthorized access to Tencent Cloud resources.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.15

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure log monitoring and alerts are set up to monitor Management Console sign-ins without MFA:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has ACCOUNT in the Resource type,and include the following events: ConsoleLogin.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:ConsoleLogin AND resourceType:account AND mfa:0 | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for Management Console sign-in events without MFA.

---

### 3.9.43 Ensure a log monitoring and alerts are set up to monitor the usage of "root" account
**Platform:** Tencent Cloud

**Rationale:** Monitoring root account usage provides visibility into actions performed by the fully privileged account and helps detect unauthorized or unnecessary use. This enables timely response, encourages the principle of least privilege, and reduces the risk associated with root-level access to Tencent Cloud resources.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.16

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure log monitoring and alerts are set up to monitor usage of “root” account:
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has ACCOUNT in the Resource type,and include the following events: ConsoleLogin.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:ConsoleLogin AND resourceType:account AND userName:root | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for root account usage events.

---

### 3.9.44 Ensure a log monitoring and alerts are set up to monitor COS bucket policy changes
**Platform:** Tencent Cloud

**Rationale:** Monitoring COS bucket policy changes provides visibility into modifications that could impact access controls. This enables timely detection and remediation of overly permissive or unauthorized policies, helping to protect sensitive data stored in COS buckets.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.18

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure log monitoring and alerts are set up for COS bucket policy changes：
1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation bar, you will be presented with a list of trails.
3. Ensure at least one Tracking Set has COS in the Resource type,and include the following events: PutBucketCORS,PutBucketEncryption,PutBucketLifecycle, PutBucketPolicy, PutBucketReplication, DeleteBucketCORS, DeleteBucketReplication, DeleteBucketPolicy, DeleteBucketLifecycle, DeleteBucketEncryption.
4. Click on a tracking set name in the Name column.
5. Make sure Enable Logging is turned on and Shipping Location is ship the event to CLS for storage.
6. Login to CLS Console.
7. Click "Log Topic" in the left navigation pane to ensure that the log has been delivered to the log topic.
8. Click Monitoring Alarm > Alarm Policy on the left navigation bar to enter the alarm policy list page.
9. Search for the Alarm Policy using the Monitoring Object ID in the search box at the top right. The Monitoring Object ID is the Log topic ID of the log.
10. Check whether the alarm policy includes the following query statements. eventName:(PutBucketCORS OR PutBucketEncryption OR PutBucketLifecycle OR PutBucketPolicy OR PutBucketReplication OR DeleteBucketCORS OR DeleteBucketReplication OR DeleteBucketLifecycle OR DeleteBucketEncryption) AND resourceType:cos | select count(*) as log_count limit 100

**Verification**

Evidence confirms that log monitoring and alerting are configured for COS bucket policy change events.

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.

### Audit

---

### 3.10.12 Ensure audit logs for multiple cloud resources are integrated with Cloud Log Service
**Platform:** Tencent Cloud

**Rationale:** After sending the audit logs to CLS, real-time and historical activity records based on users, APIs, resources, and IP addresses can be generated. This allows logs from multiple cloud products to be centrally collected in CLS, supporting the creation of alert and notification mechanisms to quickly detect anomalies or sensitive records.Additionally, the log retention period can be extended to 180 days.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.3

**Evidence**

**From Tencent Cloud Console:**

Perform the following to ensure the logs are integrated with CLoud Log Services:
1. In the CLS cloud product access list, find the operation guidelines for the cloud products that need to deliver logs.
2. Log in to the respective cloud product console and follow the guidelines to enable log delivery to CLS.
3. After enabling log delivery to CLS, go to the CLS console to view the detailed logs.

**Verification**

Evidence confirms that audit logs for in-scope Tencent Cloud resources are centrally integrated with Cloud Log Service (CLS).

## 3.11 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.

### Audit

---

### 3.11.22 Ensure that CloudAudit is configured to export all operational log records
**Platform:** Tencent Cloud

**Rationale:** CloudAudit will be enabled when you create a Tencent Cloud account. An activity under your Tencent Cloud account will be recorded as an event by CloudAudit. You can view event records on the Operation Record page of the CloudAudit console. On this page, you can view and search for your Tencent Cloud account activities in the last 30 days. You can also create a CloudAudit tracking set to archive, analyze, and respond to changes in your Tencent Cloud resources. A tracking set is used to specify a COS bucket to store recorded events. You can create a tracking set via CloudAudit console or APIs.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 2.1

**Evidence**

**From Tencent Cloud Console:**

Perform the following to determine if CloudAudit is enabled for all regions:

**From Tencent Cloud Console:**

1. Login to CloudAudit Console.
2. Click on Tracking Set on the left navigation pane, you will be presented with a list of Tracking Set.
3. Ensure at least one Tracking Set has All in the Resource type and All in the Event Type.
4. Ensure Shipping Location is configured to export events to COS for storage.

**Verification**

Evidence confirms that CloudAudit tracking sets are enabled and configured to export all operational log records to COS or CLS.

---

### 3.11.23 Ensure virtual network flow log service is enabled
**Platform:** Tencent Cloud

**Rationale:** Flow logs provide continuous, non-intrusive traffic collection services. They can store and analyze collected network traffic in real time, making them suitable for scenarios such as troubleshooting, compliance auditing, architecture optimization, and security testing.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Sections 2.4 and 3.2

**Evidence**

**From Tencent Cloud Console:**

Perform the following ensure the virtual network flow log is enabled:
1. Log in to the VPC Console.
2. Select Flow Log > Flow Log in the left navigation pane.
3. Select the region where the target flow log is located.
4. On the Flow Log page, ensure the target flow log and log collection are configured.

**Verification**

Evidence confirms that VPC Flow Logs are enabled and configured for log collection across in-scope Virtual Private Clouds.

# 4 Networking
## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 4.2.13 Ensure routing tables for VPC peering are "least access"
**Platform:** Tencent Cloud

**Rationale:** Overly broad routing rules may expose sensitive traffic or enable lateral movements across VPCs. Restricting routes to the minimal subnets or hosts adheres to the principle of "least access", reducing the risk of data leakage, misrouting or unauthorized access.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 3.3

**Evidence**

**From Tencent Cloud Console:**

1. Log in to the VPC console.
2. Click Peering Connections on the right navigation bar.
3. Select the region of peering connections and cilick Instance ID.
4. In the revlevant routing policy module, check the existing routing policy configuration.

**Verification**

Evidence confirms that VPC peering / CCN routing tables restrict traffic to only required CIDR ranges (least access), and the developer affirms the routing scope.

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 4.3.34 Ensure the security groups are configured with fine grained rules
**Platform:** Tencent Cloud

**Rationale:** Configuring fine-grained rules can effectively reduce security risks by ensuring IP addresses outside the rules cannot access the cloud resources.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 3.4

**Evidence**

**From Tencent Cloud Console:**

1. Log in to the VPC console.
2. Select Security > Security Group in the left navigation bar.
3. Select the security group associated with the instance and view the security group rules on the details page.
4. Ensure that the rules in each security group are required for your operation.

**Verification**

Evidence confirms that CVM security groups use fine-grained rules scoped to required ports and source CIDRs rather than broad wildcard rules.

# 5 Storage
## 5.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 5.3.5 Ensure that 'Secure transfer required' is set to 'Enabled'
**Platform:** Tencent Cloud

**Rationale:** Enforcing secure transfer enhances the security of COS bucket by ensuring all requests to the storage account use encrypted channels (e.g. HTTPS). Any requests made over insecure protocol such as HTTP will be rejected, preventing potential interception or data leakage during transmission.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.4

**Evidence**

**From Tencent Cloud Console:**

1. Logon to COS console.
2. In the Bucket List pane, click on a target COS bucket.
3. Click on Permission Management.
4. Under Permission Policy Settings section, ensure a policy is set to Deny (Effect), All Actions (Operation), and secure-transport equals to false(Condition).

**Verification**

Evidence confirms that in-scope COS buckets enforce HTTPS-only transport (`Secure transfer required` / deny non-HTTPS requests).

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 5.5.13 Ensure that COS bucket is not anonymously or publicly accessible
**Platform:** Tencent Cloud

**Rationale:** Allowing anonymous and/or public access permits anyone to read and/or modify bucket content, which may expose sensitive or business-critical data. Restricting access ensures that only authorized accounts and identities can interact with COS buckets, thereby reducing the risk of data leakage or misuse.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.1

**Evidence**

**From Tencent Cloud Console:**

The anonymous or public access to COS bucket can be restricted through both Bucket Access Control List (ACL) and Bucket Policy.

**Using the Bucket ACL:**

1. Logon to COS console.
2. In the Bucket List pane, click on a target COS bucket.
3. Click Permission Management.
4. Under Bucket ACL(Access Control List) section, ensure the Bucket ACL is set to Private Read/Write.

**Using the Bucket Policy:**

1. Logon to COS console.
2. In the Bucket List pane, click on a target COS bucket.
3. Click Permission Management.
4. Under Permission Policy Settings section, ensure that when Everyone (*) is selected under User and Allow is not selected under Effect.

**Verification**

Evidence confirms that all in-scope COS buckets have Bucket ACL set to `Private Read/Write` and no bucket policy granting anonymous (`*`) access.

---

### 5.5.14 Ensure that there are no publicly accessible objects in storage buckets
**Platform:** Tencent Cloud

**Rationale:** Allowing public access to objects allows anyone on the internet to access sensitive business data. Even if a bucket ACL does not allow public access, individual objects may still be publicly accessible if their ACLs allow public access. Hence it is important to check ACLs at both the bucket and object levels.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 4.2

**Evidence**

**From Tencent Cloud Console:**

1. Logon to COS console.
2. In the Bucket List pane, click on a target COS bucket.
3. Click on File List.
4. Click on Details under Operation on a target object.
5. Ensure Object ACL is set to Private Read/Write.

**Verification**

Evidence confirms that no objects inside in-scope COS buckets have public-read or public-read-write object ACLs.

# 6 Database Services
## 6.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 6.3.13 Ensure TencentDB for MySQL instance requires all incoming connections to use SSL
**Platform:** Tencent Cloud

**Rationale:** When SSL, all information transferred over the network will be in plaintext, making it vulnerable to eavesdropping, tampering, and impersonation by malicious users. Enabling SSL addresses these risks and provides the following protections: • Data in transit is encrypted preventing eavesdropping. • Communication integrity is verified, allowing immediate detection of tampering detection. • Identity certificates authenticate the server and client, ensuring secure and trusted connections.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 5.1

**Evidence**

**From Tencent Cloud Console:**

1. Log in to the TencentDB for MySQL console.
2. In the Instance List, click an Instance ID or Manage in the Operation column to enter the instance management page.
3. On the Instance Management page, select the Data Security > SSL tab.
4. Check whether the button after Status is enabled, and if so, SSL is enabled for the instance.

**Verification**

Evidence confirms that SSL/TLS encryption is enabled and required for all incoming connections to in-scope TencentDB for MySQL instances.

## 6.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 6.4.5 Ensure TencentDB for MySQL instance has TDE (Transparent Data Encryption) set to 'Enabled'
**Platform:** Tencent Cloud

**Rationale:** Enabling TDE ensures that sensitive data stored in TencentDB for MySQL is encrypted, reducing the risk of unauthorized access in case of storage compromise. Users may also use their own certificates to manage encryption keys, providing additional control over data security.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 5.5

**Evidence**

**From Tencent Cloud Console:**

Perform the following to determine if TDE is enabled: Using the TencentDB for MySQL Console:
1. Log in to the TencentDB for MySQL console.
2. In the instance list, click the Instance ID or the Manage option in the operation column to access the instance management page.
3. Select Data Security > Data Encryption, then verify whether the encryption status toggle button is Enabled .

**Verification**

Evidence confirms that Transparent Data Encryption (TDE) is enabled on all in-scope TencentDB for MySQL instances.

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 6.5.10 Ensure TencentDB for MySQL instance does not allow public access
**Platform:** Tencent Cloud

**Rationale:** Allowing public access exposes database instances to the internet, increasing the risk of unauthorized access, data leakage, or malicious activity. Restricting access ensures that only trusted networks or clients can connect to the database, reducing the attack surface and protecting sensitive data.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 5.2

**Evidence**

**From Tencent Cloud Console:**

Perform the following to check: Using the TencentDB for MySQL Console:
1. Log in to the TencentDB for MySQL console.
2. In the Instance List, click an Instance ID or Manage in the Operation column to enter the instance management page.
3. On the Instance Management page, choose the Security Group page.
4. On the Security Group page, check whether a security group is configured for the current instance, and that the inbound rules of the security group DO NOT open all ports.

**Verification**

Evidence confirms that public network access (Extranet address) is disabled for all in-scope TencentDB for MySQL instances.

## 6.14 Ensure Adequate Audit Log Storage

### Description

Ensure that logging destinations maintain adequate storage to comply with the enterprise’s audit log management process.


### Rationale

Once configured, logs may generate large volumes of data. Organizations must ensure that logs are preserved according to the organization's retention policy and that there is sufficient storage for this requirement.

### Audit

---

### 6.14.3 Ensure 'Auditing Retention' for TencentDB for MySQL instance is greater than 6 months
**Platform:** Tencent Cloud

**Rationale:** Configuring audit logs to be retained for more than 6 months ensures sufficient historical data for security monitoring, incident investigation, and compliance requirements.

**External Reference:** CIS Tencent Cloud Foundation Benchmark v1.0.1, Section 5.4

**Evidence**

**From Tencent Cloud Console:**

Perform the following to check whether the Log Retention Period of is greater than 180 days: Using the TencentDB for MySQL Console:
1. Log in to the TencentDB for MySQL console.
2. On the left sidebar, click Database Audit.
3. Under the list of audit instance, find the target instance and check whether its total storage period is greater than 180 days.

**Verification**

Evidence confirms that TencentDB for MySQL Database Audit log retention is configured to greater than 6 months (180+ days).
