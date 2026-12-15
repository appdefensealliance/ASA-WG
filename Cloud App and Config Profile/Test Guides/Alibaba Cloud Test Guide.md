# Cloud App and Config Profile — Alibaba Cloud Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[# 1 Compute](#1-compute)

[## 1.4 Encrypt Confidential Data at Rest](#14-encrypt-confidential-data-at-rest)

[1.4.6 Ensure that 'Unattached disks' are encrypted](#146-ensure-that-unattached-disks-are-encrypted)

[1.4.7 Ensure that 'Virtual Machine's disk' are encrypted](#147-ensure-that-virtual-machines-disk-are-encrypted)

[# 2 Identity and Access Management](#2-identity-and-access-management)

[## 2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.19 Ensure no root account access key exists](#2719-ensure-no-root-account-access-key-exists)

[2.7.20 Ensure RAM policies that allow full "*:*" administrative privileges are not created](#2720-ensure-ram-policies-that-allow-full--administrative-privileges-are-not-created)

[## 2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.21 Ensure access keys are rotated every 90 days or less](#2821-ensure-access-keys-are-rotated-every-90-days-or-less)

[2.8.22 Ensure RAM password policy requires at least one uppercase letter](#2822-ensure-ram-password-policy-requires-at-least-one-uppercase-letter)

[2.8.23 Ensure RAM password policy requires at least one lowercase letter](#2823-ensure-ram-password-policy-requires-at-least-one-lowercase-letter)

[2.8.24 Ensure RAM password policy require at least one symbol](#2824-ensure-ram-password-policy-require-at-least-one-symbol)

[2.8.25 Ensure RAM password policy require at least one number](#2825-ensure-ram-password-policy-require-at-least-one-number)

[2.8.26 Ensure RAM password policy requires minimum length of 14 or greater](#2826-ensure-ram-password-policy-requires-minimum-length-of-14-or-greater)

[2.8.27 Ensure RAM password policy expires passwords in 365 days or greater](#2827-ensure-ram-password-policy-expires-passwords-in-365-days-or-greater)

[2.8.28 Ensure RAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour](#2828-ensure-ram-password-policy-temporarily-blocks-logon-after-5-incorrect-logon-attempts-within-an-hour)

[## 2.9 Use Unique Passwords](#29-use-unique-passwords)

[2.9.4 Ensure RAM password policy prevents password reuse](#294-ensure-ram-password-policy-prevents-password-reuse)

[## 2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.9 Ensure users not logged on for 90 days or longer are disabled for console logon](#2109-ensure-users-not-logged-on-for-90-days-or-longer-are-disabled-for-console-logon)

[## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.17 Avoid the use of the "root" account](#21117-avoid-the-use-of-the-root-account)

[## 2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.12 Ensure that multi-factor authentication is enabled for all RAM users that have a console password](#21412-ensure-that-multi-factor-authentication-is-enabled-for-all-ram-users-that-have-a-console-password)

[## 2.16 Require MFA for Administrative Access](#216-require-mfa-for-administrative-access)

[2.16.4 Ensure MFA is enabled for the "root" account](#2164-ensure-mfa-is-enabled-for-the-root-account)

[## 2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.8 Ensure RAM policies are attached only to groups or roles](#2188-ensure-ram-policies-are-attached-only-to-groups-or-roles)

[# 3 Logging and Monitoring](#3-logging-and-monitoring)

[## 3.4 Log Confidential Data Access](#34-log-confidential-data-access)

[3.4.2 Ensure that logging is enabled for OSS buckets](#342-ensure-that-logging-is-enabled-for-oss-buckets)

[## 3.5 Configure Data Access Control Lists](#35-configure-data-access-control-lists)

[3.5.3 Ensure the OSS used to store ActionTrail logs is not publicly accessible](#353-ensure-the-oss-used-to-store-actiontrail-logs-is-not-publicly-accessible)

[## 3.7 Perform Automated Operating System Patch Management](#37-perform-automated-operating-system-patch-management)

[3.7.3 Ensure that the latest OS Patches for all Virtual Machines are applied](#373-ensure-that-the-latest-os-patches-for-all-virtual-machines-are-applied)

[## 3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.28 Ensure log monitoring and alerts are set up for RAM Role changes](#3928-ensure-log-monitoring-and-alerts-are-set-up-for-ram-role-changes)

[3.9.29 Ensure log monitoring and alerts are set up for VPC network route changes](#3929-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-network-route-changes)

[3.9.30 Ensure log monitoring and alerts are set up for VPC changes](#3930-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-changes)

[3.9.31 Ensure log monitoring and alerts are set up for OSS permission changes](#3931-ensure-log-monitoring-and-alerts-are-set-up-for-oss-permission-changes)

[3.9.32 Ensure log monitoring and alerts are set up for RDS instance configuration changes](#3932-ensure-log-monitoring-and-alerts-are-set-up-for-rds-instance-configuration-changes)

[3.9.33 Ensure a log monitoring and alerts are set up for unauthorized API calls](#3933-ensure-a-log-monitoring-and-alerts-are-set-up-for-unauthorized-api-calls)

[3.9.34 Ensure a log monitoring and alerts are set up for Management Console sign-in without MFA](#3934-ensure-a-log-monitoring-and-alerts-are-set-up-for-management-console-sign-in-without-mfa)

[3.9.35 Ensure a log monitoring and alerts are set up for usage of "root" account](#3935-ensure-a-log-monitoring-and-alerts-are-set-up-for-usage-of-root-account)

[3.9.36 Ensure a log monitoring and alerts are set up for OSS bucket policy changes](#3936-ensure-a-log-monitoring-and-alerts-are-set-up-for-oss-bucket-policy-changes)

[## 3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.11 Ensure audit logs for multiple cloud resources are integrated with Log Service](#31011-ensure-audit-logs-for-multiple-cloud-resources-are-integrated-with-log-service)

[## 3.11 Collect Detailed Audit Logs](#311-collect-detailed-audit-logs)

[3.11.20 Ensure that ActionTrail are configured to export copies of all Log entries](#31120-ensure-that-actiontrail-are-configured-to-export-copies-of-all-log-entries)

[3.11.21 Ensure virtual network flow log service is enabled](#31121-ensure-virtual-network-flow-log-service-is-enabled)

[# 4 Networking](#4-networking)

[## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.11 Ensure legacy networks does not exist](#4211-ensure-legacy-networks-does-not-exist)

[4.2.12 Ensure routing tables for VPC peering are "least access"](#4212-ensure-routing-tables-for-vpc-peering-are-least-access)

[## 4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.31 Ensure the security group are configured with fine grained rules](#4331-ensure-the-security-group-are-configured-with-fine-grained-rules)

[4.3.32 Ensure no security groups allow ingress from 0.0.0.0/0 to port 22](#4332-ensure-no-security-groups-allow-ingress-from-00000-to-port-22)

[4.3.33 Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389](#4333-ensure-no-security-groups-allow-ingress-from-00000-to-port-3389)

[# 5 Storage](#5-storage)

[## 5.3 Encrypt Confidential Data in Transit](#53-encrypt-confidential-data-in-transit)

[5.3.3 Ensure that 'Secure transfer required' is set to 'Enabled'](#533-ensure-that-secure-transfer-required-is-set-to-enabled)

[5.3.4 Ensure that URL signature is allowed only over https](#534-ensure-that-url-signature-is-allowed-only-over-https)

[## 5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.11 Ensure that OSS bucket is not anonymously or publicly accessible](#5511-ensure-that-oss-bucket-is-not-anonymously-or-publicly-accessible)

[5.5.12 Ensure that there are no publicly accessible objects in storage buckets](#5512-ensure-that-there-are-no-publicly-accessible-objects-in-storage-buckets)

[## 5.6 Establish and Maintain a Secure Configuration Process](#56-establish-and-maintain-a-secure-configuration-process)

[5.6.2 Ensure that the shared URL signature expires within an hour](#562-ensure-that-the-shared-url-signature-expires-within-an-hour)

[# 6 Database Services](#6-database-services)

[## 6.3 Encrypt Confidential Data in Transit](#63-encrypt-confidential-data-in-transit)

[6.3.12 Ensure that RDS instance requires all incoming connections to use SSL](#6312-ensure-that-rds-instance-requires-all-incoming-connections-to-use-ssl)

[## 6.4 Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

[6.4.4 Ensure that 'TDE' is set to 'Enabled' for applicable database instance](#644-ensure-that-tde-is-set-to-enabled-for-applicable-database-instance)

[## 6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.9 Ensure that RDS Instances are not open to the world](#659-ensure-that-rds-instances-are-not-open-to-the-world)

[## 6.14 Ensure Adequate Audit Log Storage](#614-ensure-adequate-audit-log-storage)

[6.14.2 Ensure that 'Auditing' Retention is 'greater than 6 months'](#6142-ensure-that-auditing-retention-is-greater-than-6-months)

[## 6.15 Collect Detailed Audit Logs](#615-collect-detailed-audit-logs)

[6.15.13 Ensure parameter 'log_connections' is set to 'ON' for PostgreSQL Database](#61513-ensure-parameter-log_connections-is-set-to-on-for-postgresql-database)

[6.15.14 Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server](#61514-ensure-server-parameter-log_disconnections-is-set-to-on-for-postgresql-database-server)

[6.15.15 Ensure server parameter 'log_duration' is set to 'ON' for PostgreSQL Database Server](#61515-ensure-server-parameter-log_duration-is-set-to-on-for-postgresql-database-server)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Alibaba Cloud. It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information. Managed Kubernetes checks (CIS Section 7 and Section 2.4) and Alibaba Cloud Security Center / CWPP agent checks (CIS Section 8 and Section 4.6) are deferred for cross-provider consistency alongside EKS/GKE/AKS/OKE and Microsoft Defender for Cloud.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Alibaba Cloud Foundation Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)

# 1 Compute
## 1.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 1.4.6 Ensure that 'Unattached disks' are encrypted
**Platform:** Alibaba Cloud

**Rationale:** Cloud disk encryption protects your data at rest. The cloud disk data encryption feature automatically encrypts data when data is transferred from ECS instances to disks, and decrypts data when the data is read from disks.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 4.1

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console
2. In the left pane, click to expand Storage and Snapshots, click Disks
3. Select each Disk
4. Ensure that each disk has Disks Encryption has Encryption checked with the value of key tag is true

**Verification**

Evidence confirms that all unattached ECS cloud disks have encryption at rest enabled.

---

### 1.4.7 Ensure that 'Virtual Machine's disk' are encrypted
**Platform:** Alibaba Cloud

**Rationale:** ECS cloud disk encryption protects your data at rest. The cloud disk data encryption feature automatically encrypts data when data is transferred from ECS instances to disks, and decrypts data when the data is read from disks.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 4.2

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console
2. In the left pane, click to expand Storage and Snapshots, click Disks
3. Select each Data disk
4. Ensure that each disk under Data disks has encryption

**Verification**

Evidence confirms that all attached ECS virtual machine data disks (and system disks where supported) have encryption at rest enabled.

# 2 Identity and Access Management
## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 2.7.19 Ensure no root account access key exists
**Platform:** Alibaba Cloud

**Rationale:** An Alibaba Cloud account can be viewed as a “root” account. The root account has the highest privilege of an Alibaba Cloud account. Removing access keys associated with the root account limits the opportunity that the account can be compromised.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.2

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if the root account has access keys:

**From Alibaba Cloud Console:**

1. Logon to Resource Access Management (RAM) console https://ram.console.aliyun.com/overview by using your Alibaba Cloud account (root account).
2. In the left-side navigation pane, click Overview.
3. In the Security Check section, make sure that No AK for Root Account is marked as Finished.

**Verification**

Evidence confirms that no active AccessKey pairs exist for the Alibaba Cloud root account.

---

### 2.7.20 Ensure RAM policies that allow full "*:*" administrative privileges are not created
**Platform:** Alibaba Cloud

**Rationale:** It is more secure to start with a minimum set of permissions and grant additional permissions as necessary, rather than starting with permissions that exceed the necessity and then trying to tighten them later. Providing full administrative privileges exposes your resources on Alibaba Cloud to potentially unwanted actions. RAM policies that have a statement with "Effect": "Allow", "Action": "*", and "Resource": "*" should be prohibited.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.15

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to check what permissions are allowed inside a policy:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Permissions > Policies.
3. From the Policy Type drop-down list, select Custom Policy.
4. In the Policy Name column, click the name of each policy.
5. In the Policy Document section, make sure that no policy has a statement that includes "Effect": "Allow", "Action": "*", and "Resource": "*", or any policy with such statement is not attached to any RAM identities (including RAM user, group, or role).

**From Alibaba Cloud CLI:**

1. Run the following command to obtain a list of policies

```bash
aliyun ram ListPolicies --PolicyType Custom
```

2. For each policy returned, run the following command to determine if any policies allow full administrative privileges:

```bash
aliyun ram GetPolicy --PolicyName <policy_name> --PolicyType Custom
```

Note: In the preceding command, policy_name is the value of the PolicyName parameter in each policy the ListPolicies command returned. In the output, check the value of PolicyDocument under DefaultPolicyVersion to make sure that no policy has a statement that includes "Effect": "Allow", "Action": "*", and "Resource": "*", or make sure that the value of AttachmentCount under Policy is set to 0 for such policies.

**Verification**

Evidence or CLI output confirms that no custom RAM policies granting full `*:*` administrative privileges are created or attached.

## 2.8 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 2.8.21 Ensure access keys are rotated every 90 days or less
**Platform:** Alibaba Cloud

**Rationale:** Access keys might be compromised by leaving them in codes, configuration files, on premise and cloud storages, and then stolen by attackers. Rotating access keys will reduce the window of opportunity that a compromised access key to be used.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.6

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if access keys are rotated within 90 days:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Identities > Groups.
3. In the User Logon Name/Display Name column, click the username of each RAM user.
4. In the User AccessKeys section, check the date and time that an access key was created.
5. Make sure that no user has an access key created earlier than 90 days ago.

**From Alibaba Cloud CLI:**

Run the following command to obtain a list of access keys of a RAM user, and then determine if the access keys are rotated within 90 days according to the CreateDate parameter:

```bash
aliyun ram ListAccessKeys --UserName <ram_user>
```

Note: In the output, if the AccessKey parameter is empty, no access key exists.

**Verification**

Evidence or CLI output confirms that all active RAM user AccessKeys are 90 days old or newer.

---

### 2.8.22 Ensure RAM password policy requires at least one uppercase letter
**Platform:** Alibaba Cloud

**Rationale:** Enhancing complexity of a password policy increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.7

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Charset contains Upper case.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the RequireUppercaseCharacters parameter is set to true.

**Verification**

Evidence or CLI output confirms that the RAM password policy requires at least one uppercase letter (`RequireUppercaseCharacters: true`).

---

### 2.8.23 Ensure RAM password policy requires at least one lowercase letter
**Platform:** Alibaba Cloud

**Rationale:** Enhancing complexity of a password policy increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.8

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Charset contains Lower case.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the RequireLowercaseCharacters parameter is set to true.

**Verification**

Evidence or CLI output confirms that the RAM password policy requires at least one lowercase letter (`RequireLowercaseCharacters: true`).

---

### 2.8.24 Ensure RAM password policy require at least one symbol
**Platform:** Alibaba Cloud

**Rationale:** Enhancing complexity of a password policy increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.9

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Charset contains Symbol.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the RequireSymbols parameter is set to true.

**Verification**

Evidence or CLI output confirms that the RAM password policy requires at least one symbol (`RequireSymbols: true`).

---

### 2.8.25 Ensure RAM password policy require at least one number
**Platform:** Alibaba Cloud

**Rationale:** Enhancing complexity of a password policy increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.10

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Charset contains Number.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the RequireNumbers parameter is set to true.

**Verification**

Evidence or CLI output confirms that the RAM password policy requires at least one number (`RequireNumbers: true`).

---

### 2.8.26 Ensure RAM password policy requires minimum length of 14 or greater
**Platform:** Alibaba Cloud

**Rationale:** Enhancing complexity of a password policy increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.11

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Length is a value of 14 to 32.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the MinimumPasswordLength parameter is set to 14 or a greater number.

**Verification**

Evidence or CLI output confirms that the RAM password policy requires a minimum password length of 14 characters or greater (`MinimumPasswordLength >= 14`).

---

### 2.8.27 Ensure RAM password policy expires passwords in 365 days or greater
**Platform:** Alibaba Cloud

**Rationale:** To frequent password changes are more harmful than beneficial. They offer no containment benefits and enforce bad habits—since they encourage users to choose variants of older passwords. In an effort to scale back, the CIS now recommends an annual password reset. Users inevitably share credentials between accounts, and this measure causes minimal burden. This compliments other industry best practices that call for password to "be changed only when there's a confirmed or suspected breach."

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.13

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Max Age is either disabled or greater than 365.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the MaxPasswordAge parameter is set to <365> or a greater number.

**Verification**

Evidence or CLI output confirms that the RAM password policy enforces password expiration (`MaxPasswordAge` configured within policy, <= 365 days where applicable).

---

### 2.8.28 Ensure RAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour
**Platform:** Alibaba Cloud

**Rationale:** Temporarily blocking logon for incorrect password input increases account resiliency against brute force logon attempts.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.14

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Max Attempts is 5.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the MaxLoginAttemps parameter is set to <5>.

**Verification**

Evidence or CLI output confirms that the RAM password policy enforces temporary logon lockout after 5 incorrect logon attempts within an hour (`MaxLoginAttemps <= 5`).

## 2.9 Use Unique Passwords

### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.

### Audit

---

### 2.9.4 Ensure RAM password policy prevents password reuse
**Platform:** Alibaba Cloud

**Rationale:** Preventing password reuse increases account resiliency against brute force logon attempt.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.12

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the password policy is configured as expected:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Settings.
3. In the Password section, make sure that the value of Do Not Repeat History is set to 5.

**From Alibaba Cloud CLI:**

```bash
aliyun ram GetPasswordPolicy
```

In the output, make sure that the PasswordReusePrevention parameter is set to 5.

**Verification**

Evidence or CLI output confirms that the RAM password policy prevents password reuse (`PasswordReusePrevention >= 5`).

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.

### Audit

---

### 2.10.9 Ensure users not logged on for 90 days or longer are disabled for console logon
**Platform:** Alibaba Cloud

**Rationale:** Disabling users from having unnecessary logon privileges will reduce the opportunity that an abandoned user or a user with compromised password to be used.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.5

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if a user has not logged on for 90 days or longer:

**From Alibaba Cloud Console:**

1. Logon RAM console.
2. Choose Identities > Users.
3. In the User Logon Name/Display Name column, click the username of each RAM user.
4. In the Console Logon Management section, check the latest logon time of each user in the Last Console Logon field.
5. Make sure that each user does not have a last console logon time dated earlier than 90 days ago.

**Verification**

Evidence or CLI output confirms that RAM users who have not logged on for 90 days or longer have console logon disabled.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.

### Audit

---

### 2.11.17 Avoid the use of the "root" account
**Platform:** Alibaba Cloud

**Rationale:** The "root" account is the owner of the resources under an Alibaba Cloud account. This account pays for and has full control permissions to resources. Minimizing the use of such account and adopting the principle of least privilege for access management can reduce the risk of accidental or unauthorized changes and disclosure of highly privileged credentials.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.1

**Evidence**

**From Alibaba Cloud Console:**

You can enable ActionTrail for your account, and create a trail to deliver all action logs to Alibaba Cloud Log Service. Then, you can enable an alarm to discover the usage of "root" account and receive notifications on those conditions. Implement the Ensure a log metric filter and alarm exist for usage of "root" account recommendation in the Logging and Monitoring section to receive notifications of root account usage. Note: There are a few conditions under which the use of the root account is required, such as requesting account security report or configuring multi-factor authentication (MFA) for the root account.

**Verification**

Evidence confirms that the Alibaba Cloud root account is not used for routine daily or administrative operations.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.14.12 Ensure that multi-factor authentication is enabled for all RAM users that have a console password
**Platform:** Alibaba Cloud

**Rationale:** MFA requires users to verify their identities by entering two authentication factors. When MFA is enabled, an attacker faces at least two different authentication mechanisms. The additional security makes it harder for an attacker to gain access to protected resources or data.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.4

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if an MFA device is enabled for all RAM users having a console password:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Identities > Users.
3. In the User Logon Name/Display Name column, click the username of each RAM user.
4. In the Console Logon Management section, if Console Access is set to Enabled, make sure that Required to Enable MFA is set to Yes.

**From Alibaba Cloud CLI:**

Run the following command to determine if an MFA device is enabled for a RAM user:

```bash
aliyun ram GetUserMFAInfo --UserName <ram_user>
```

Note: If an error is reported, no MFA device is enabled for the RAM user.

**Verification**

Evidence or CLI output confirms that multi-factor authentication (MFA) is enabled for all RAM users with a console password.

## 2.16 Require MFA for Administrative Access

### Description

Require MFA for all administrative access accounts, where supported, on all enterprise assets, whether managed on-site or through a third-party provider.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.16.4 Ensure MFA is enabled for the "root" account
**Platform:** Alibaba Cloud

**Rationale:** It is important to prevent “root” account from being compromised. Enabling MFA requires the “root” account holder to provide additional information on top of username and password. When MFA is enabled, an attacker faces at least two different authentication mechanisms. The additional security makes it harder for an attacker to gain access to protected resources or data.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.3

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if an MFA device is enabled for the “root” account:

**From Alibaba Cloud Console:**

1. Logon to RAM console by using your Alibaba Cloud account (root account).
2. In the left-side navigation pane, click Overview.
3. In the Security Check section, make sure that Enable MFA for Root Account is marked as Finished.

**Verification**

Evidence confirms that multi-factor authentication (MFA) is enabled for the Alibaba Cloud root account.

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.

### Audit

---

### 2.18.8 Ensure RAM policies are attached only to groups or roles
**Platform:** Alibaba Cloud

**Rationale:** Assigning privileges at the group or role level reduces the complexity of access management as the number of users grows. Reducing access management complexity may in-turn reduce opportunity for a principal to inadvertently receive or retain excessive privileges.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 1.16

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if policies are attached directly to users:

**From Alibaba Cloud Console:**

1. Logon to RAM console.
2. Choose Identities > Users.
3. In the User Logon Name/Display Name column, click the username of each RAM user.
4. Click the Permissions tab.
5. On the Individual tab, make sure that no policy exists.

**From Alibaba Cloud CLI:**

1. Run the following command to obtain a list of RAM users:

```bash
aliyun ram ListUsers
```

2. For each user returned, run the following command to determine if any policies are attached to the user:

```bash
aliyun ram ListPoliciesForUser --UserName <ram_user>
```

If any polices are returned, the user has a direct policy attached.

**Verification**

Evidence or CLI output confirms that RAM policies are attached only to RAM groups or RAM roles, not directly to individual RAM users.

# 3 Logging and Monitoring
## 3.4 Log Confidential Data Access

### Description

Log confidential data access, including modification and disposal.


### Rationale

Organizations need reliable forensic information about access, modification, and deletion of confidential data.

### Audit

---

### 3.4.2 Ensure that logging is enabled for OSS buckets
**Platform:** Alibaba Cloud

**Rationale:** By enabling OSS bucket logging on target OSS buckets, it is possible to capture all events which may affect objects within an target buckets. Configuring logs to be placed in a separate bucket allows access to log information which can be useful in security and incident response workflows.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.3

**Evidence**

**From Alibaba Cloud Console:**

Perform the following ensure the OSS bucket has access logging is enabled: Through the management console:
1. Logon to the OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Under Log, ensure Enabled is checked.

**Verification**

Evidence or CLI output confirms that server access logging is enabled for all in-scope OSS buckets.

## 3.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 3.5.3 Ensure the OSS used to store ActionTrail logs is not publicly accessible
**Platform:** Alibaba Cloud

**Rationale:** Allowing public access to ActionTrail log content may aid an adversary in identifying weaknesses in the affected account's use or configuration.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.2

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if any public access is granted to an OSS bucket via an ACL:

**From Alibaba Cloud Console:**

1. Logon to ActionTrail Console.
2. In the API activity history pane on the left, click Trails.
3. In the Trails pane, note the bucket names in the OSS bucket column.
4. Log on to OSS Console.
5. For each bucket noted in step 3, click on the bucket and click Basic Settings.
6. In the Access Control List pane, click the Configure.
7. The Bucket ACL tab shows three kind of grants, Private Public Read, Public Read/Write.
8. Ensure Private be set to the bucket.

**From Alibaba Cloud CLI:**

1. Get the name of the OSS bucket that ActionTrail is logging to: aliyuncli actiontrail DescribeTrails
2. Ensure the Bucket ACL is to be set private:

```bash
ossutil set-acl oss://<bucketName> private -b
```

**Verification**

Evidence or CLI output confirms that the OSS bucket storing ActionTrail logs is configured as `Private` with no anonymous/public access.

## 3.7 Perform Automated Operating System Patch Management

### Description

Perform operating system updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.

### Audit

---

### 3.7.3 Ensure that the latest OS Patches for all Virtual Machines are applied
**Platform:** Alibaba Cloud

**Rationale:** Windows and Linux virtual machines should be kept updated to: • Address a specific bug or flaw • Improve an OS or application’s general stability • Fix a security vulnerability The Alibaba Cloud Security Center checks for the latest updates in Linux and Windows systems. If an ECS instance is missing a system update, the Security Center will recommend system updates be applied.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 4.5

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to Security Center Console
2. Select Vulnerabilities
3. Ensure all vulnerabilities are fixed

**Verification**

Evidence confirms that all in-scope ECS virtual machines have current OS security patches applied (verified via OS patch management records or ECS vulnerability status).

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.

### Audit

---

### 3.9.28 Ensure log monitoring and alerts are set up for RAM Role changes
**Platform:** Alibaba Cloud

**Rationale:** Alibaba Cloud Resource Access Management (RAM) provides predefined roles that give granular access to specific resources and prevent unwanted access to other resources. Log Service provides ability to create custom monitoring query: monitoring role creation, deletion and updating activities will help in identifying any potential malicious actions at early stage.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.10

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the log monitoring and alerts are set up for RAM Role Changes:
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log ("event.serviceName": ResourceManager or "event.serviceName": Ram) and ("event.eventName": CreatePolicy or "event.eventName": DeletePolicy or "event.eventName": CreatePolicyVersion or "event.eventName": UpdatePolicyVersion or "event.eventName": SetDefaultPolicyVersion  or "event.eventName": DeletePolicyVersion) | select count(1) as c

**Verification**

Evidence confirms that log monitoring and alerting are configured in Log Service / CloudMonitor for RAM role creation, modification, and deletion events.

---

### 3.9.29 Ensure log monitoring and alerts are set up for VPC network route changes
**Platform:** Alibaba Cloud

**Rationale:** Routes define the paths network traffic takes from a VM instance to another destinations. The other destination can be inside your VPC network (such as another VM) or outside of it. Every route consists of a destination and a next hop. Traffic whose destination IP is within the destination range is sent to the next hop for delivery. Monitoring changes to route tables will help ensure that all VPC traffic flows through an expected path.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.12

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for VPC network route changes.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log ("event.serviceName": Ecs or "event.serviceName": Vpc) and ("event.eventName": CreateRouteEntry or "event.eventName": DeleteRouteEntry or "event.eventName": ModifyRouteEntry or "event.eventName": AssociateRouteTable or "event.eventName": UnassociateRouteTable) | select count(1) as c

**Verification**

Evidence confirms that log monitoring and alerting are configured for VPC route table and route entry change events.

---

### 3.9.30 Ensure log monitoring and alerts are set up for VPC changes
**Platform:** Alibaba Cloud

**Rationale:** Monitoring changes to VPC will help ensure VPC traffic flow is not getting impacted.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.13

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for VPC changes.
1. Logon to the SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log ("event.serviceName": Ecs or "event.serviceName": Vpc) and ("event.eventName": CreateVpc or "event.eventName": DeleteVpc or "event.eventName": DisableVpcClassicLink or "event.eventName": EnableVpcClassicLink or "event.eventName": DeletionProtection or "event.eventName": AssociateVpcCidrBlock or "event.eventName": UnassociateVpcCidrBlock or "event.eventName": RevokeInstanceFromCen or "event.eventName": CreateVSwitch or "event.eventName": DeleteVSwitch or "event.eventName": CreateVSwitch) | select count(1) as c

**Verification**

Evidence confirms that log monitoring and alerting are configured for VPC creation, modification, and deletion events.

---

### 3.9.31 Ensure log monitoring and alerts are set up for OSS permission changes
**Platform:** Alibaba Cloud

**Rationale:** Monitoring changes to OSS permissions may reduce time to detect and correct permissions on sensitive OSS bucket and objects inside the bucket.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.14

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for OSS permission changes.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the OSS are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target oss_log (operation:  PutBucket and request_uri: acl) or operation: PutObjectAcl| select bucket, count (1) as c group by bucket

**Verification**

Evidence confirms that log monitoring and alerting are configured for OSS bucket ACL and permission change events.

---

### 3.9.32 Ensure log monitoring and alerts are set up for RDS instance configuration changes
**Platform:** Alibaba Cloud

**Rationale:** Monitoring changes to RDS Instance configuration changes may reduce time to detect and correct misconfigurations done on database server. Below are the few of configurable Options which may impact security posture of a RDS Instance: 1. Enable auto backups and high availability: Misconfiguration may adversely impact Business continuity, Disaster Recovery and High Availability. 2. Authorize networks : Misconfiguration may increase exposure to the untrusted networks.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.15

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for SQL instance configuration changes.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log "event.serviceName": rds and ("event.eventName": ModifyHASwitchConfig or "event.eventName": ModifyDBInstanceHAConfig or "event.eventName": SwitchDBInstanceHA or "event.eventName": ModifyDBInstanceSpec or "event.eventName": MigrateSecurityIPMode or "event.eventName": ModifySecurityIps or "event.eventName": ModifyDBInstanceSSL or "event.eventName": MigrateToOtherZone or "event.eventName": UpgradeDBInstanceKernelVersion or "event.eventName": UpgradeDBInstanceEngineVersion or "event.eventName": ModifyDBInstanceMaintainTime or "event.eventName": ModifyDBInstanceAutoUpgradeMinorVersion or "event.eventName": AllocateInstancePublicConnection or "event.eventName": ModifyDBInstanceConnectionString or "event.eventName": ModifyDBInstanceNetworkExpireTime or "event.eventName": ReleaseInstancePublicConnection or "event.eventName": SwitchDBInstanceNetType or "event.eventName": ModifyDBInstanceNetworkType or "event.eventName": ModifyDBInstanceSSL or "event.eventName": ModifyDTCSecurityIpHostsForSQLServer or "event.eventName": ModifySecurityGroupConfiguration or "event.eventName": CreateBackup or "event.eventName": ModifyBackupPolicy or "event.eventName": DeleteBackup or "event.eventName": CreateDdrInstance or "event.eventName": ModifyInstanceCrossBackupPolicy) | select count(1) as cnt

**Verification**

Evidence confirms that log monitoring and alerting are configured for RDS instance configuration change events.

---

### 3.9.33 Ensure a log monitoring and alerts are set up for unauthorized API calls
**Platform:** Alibaba Cloud

**Rationale:** Monitoring unauthorized API calls will help reveal application errors and may reduce time to detect malicious activity.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.16

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for unauthorized API calls.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log "event.eventType": ApiCall and ("event.errorCode": "NoPermission" or "event.errorCode": "NoPermission.*" or "event.errorCode": "Forbidden" or "event.errorCode": "Forbbiden" or "event.errorCode": "Forbidden.*" or "event.errorCode": "InvalidAccessKeyId" or "event.errorCode": "InvalidAccessKeyId.*" or "event.errorCode": "InvalidSecurityToken" or "event.errorCode": "InvalidSecurityToken.*" or "event.errorCode": "SignatureDoesNotMatch" or "event.errorCode": "InvalidAuthorization" or "event.errorCode": "AccessForbidden" or "event.errorCode": “NotAuthorized")  | select count(1) as cnt

**Verification**

Evidence confirms that log monitoring and alerting are configured for unauthorized API call events.

---

### 3.9.34 Ensure a log monitoring and alerts are set up for Management Console sign-in without MFA
**Platform:** Alibaba Cloud

**Rationale:** Monitoring for single-factor console logins will increase visibility into accounts that are not protected by MFA.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.17

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for Management Console sign-in without MFA.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log "event.eventName": ConsoleSignin and "addionalEventData.loginAccount": false

**Verification**

Evidence confirms that log monitoring and alerting are configured for Management Console sign-in events without MFA.

---

### 3.9.35 Ensure a log monitoring and alerts are set up for usage of "root" account
**Platform:** Alibaba Cloud

**Rationale:** Monitoring for root account logins will provide visibility into the use of a fully privileged account and an opportunity to reduce the use of it.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.18

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for usage of “root” account.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log "event.eventName": ConsoleSignin and "event.userIdentity.type" : root-account

**Verification**

Evidence confirms that log monitoring and alerting are configured for root account usage events.

---

### 3.9.36 Ensure a log monitoring and alerts are set up for OSS bucket policy changes
**Platform:** Alibaba Cloud

**Rationale:** Monitoring changes to OSS bucket policies may reduce time to detect and correct permissive policies on sensitive OSS buckets.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.21

**Evidence**

**From Alibaba Cloud Console:**

Perform the following steps to ensure log monitoring and alerts are set for OSS bucket policy changes.
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail are Enabled under the Access to Cloud Products > Global Configuration page, and click Central Project.
4. Select Alerts.
5. Ensure below alert rule has been enabled and saved in the target actiontrail_log "event.eventName": PutBucketLifecycle or "event.eventName": PutBucketPolicy or "event.eventName": PutBucketCors or "event.eventName": PutBucketEncryption or "event.eventName": PutBucketReplication or "event.eventName": DeleteBucketPolicy or "event.eventName": DeleteBucketCors or "event.eventName": DeleteBucketLifecycle or "event.eventName": DeleteBucketEncryption or "event.eventName": DeleteBucketReplication) | select bucket, count(1) as cnt

**Verification**

Evidence confirms that log monitoring and alerting are configured for OSS bucket policy change events.

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.

### Audit

---

### 3.10.11 Ensure audit logs for multiple cloud resources are integrated with Log Service
**Platform:** Alibaba Cloud

**Rationale:** Sending the audit logs to Log Service will facilitate real-time and historic activity logging based on user, API, resource, and IP address, and provides benefits to collect logs under multiple accounts, store logs centrally, establish alarms and notifications for anomalous or sensitivity account activity, and extend the default log retention period to 180 days.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.3

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to ensure the logs are integrated with Log Services:
1. Logon to SLS Console.
2. Click Log Service Audit Service in the navigation pane to go to the Log Service Audit Service page.
3. Ensure the Action Trail, RDS SQL Audit Logs, OSS Access Logs, SLB Access Log, NAS Access Log, API Gateway Access log are Enabled under the Access to Cloud Products > Global Configuration page.
4. Ensure all resource owners account are tracked under the Multi-Account Configurations > Global Configuration page.
5. Ensure the Status is Green under the Access to Cloud Products > Status Dashboard page.

**Verification**

Evidence confirms that audit logs for in-scope Alibaba Cloud resources are centrally integrated with Simple Log Service (SLS).

## 3.11 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.

### Audit

---

### 3.11.20 Ensure that ActionTrail are configured to export copies of all Log entries
**Platform:** Alibaba Cloud

**Rationale:** The API call history produced by ActionTrail enables security analysis, resource change tracking, and compliance auditing. Moreover, ensuring that a multi-regions trail exists will ensure that any unexpected activities occurring in otherwise unused regions are detected. Global Service Logging should be enabled by default to capture recording of events generated on Alibaba Cloud global services for a multi-regions trail, therefore, ensuring the recording of management operations that are performed on all resources in an Alibaba Cloud account.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.1

**Evidence**

**From Alibaba Cloud Console:**

Perform the following to determine if ActionTrail is enabled for all regions:

**From Alibaba Cloud Console:**

1. Logon to ActionTrail Console.
2. Click on Trails on the left navigation pane, you will be presented with a list of trails across all regions.
3. Ensure at least one Trail has All specified in the Region column.
4. Click on a trail via the link in the Name column.
5. Ensure Logging is set to Enable to export log copies to OSS for storage.
6. Ensure Yes is selected for Apply Trail to All Regions.

**From Alibaba Cloud CLI:**

Ensure Trail is set to enable and Trail Region is set to All

```bash
aliyun actiontrail DescribeTrails
```

**Verification**

Evidence or CLI output confirms that ActionTrail is enabled across all regions and configured to deliver copies of all management event logs to OSS or SLS.

---

### 3.11.21 Ensure virtual network flow log service is enabled
**Platform:** Alibaba Cloud

**Rationale:** By integrating virtual network flow log to Log Service, the inbound and outbound traffic over the ENI in your VPC is captured for monitoring and analysis which can be useful in monitoring network traffic and access control rules as well as network trouble shooting.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 2.5

**Evidence**

**From Alibaba Cloud Console:**

Perform the following ensure the virtual network flow log is enabled:
1. Logon to VPC console.
2. In the left-side navigation pane, click FlowLog.
3. Select the region to which the target flow log belongs.
4. On the FlowLog page, ensure the target flow log and logstore is configured.

**Verification**

Evidence confirms that VPC Flow Logs are enabled for in-scope Virtual Private Clouds.

# 4 Networking
## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 4.2.11 Ensure legacy networks does not exist
**Platform:** Alibaba Cloud

**Rationale:** Legacy networks have a single network IPv4 prefix range and a single gateway IP address for the whole network. With legacy networks, you cannot create subnetworks or switch from legacy to auto or custom subnet networks. Legacy networks can thus have an impact for high network traffic ECS instance and subject to the single point of failure.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 3.1

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console
2. In the left-side navigation pane, choose Instance & Image > Instances.
3. Check all ECS instances to ensure the Network Type is not classic

**Verification**

Evidence confirms that no legacy Classic Network instances or networks exist in the Alibaba Cloud account.

---

### 4.2.12 Ensure routing tables for VPC peering are "least access"
**Platform:** Alibaba Cloud

**Rationale:** Although the routing table is empty by default upon creation for any newly created routing table, hence it denies any default access, it is recommended that the table entry is only added based on the least access principle. Being highly selective in peering routing tables is a very effective way of minimizing the impact of breach as resources outside of these routes are inaccessible to the peered VPC.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 3.4

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to VPC console.
2. Open the routing table
3. Review routing tables of peered VPCs for whether they route all subnets of each VPC and whether that is necessary to accomplish the intended purposes for peering the VPCs.

**Verification**

Evidence confirms that VPC peering / CEN routing tables restrict traffic to only required CIDR ranges (least access), and the developer affirms the routing scope.

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.

### Audit

---

### 4.3.31 Ensure the security group are configured with fine grained rules
**Platform:** Alibaba Cloud

**Rationale:** Configure fine grained security group rules is a very effective way of minimizing the impact of breach as resources outside of these rules are inaccessible to the ECS instance.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 3.5

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console.
2. In the left-side navigation pane, choose Network & Security > Security Groups.
3. Ensure the rules in each of your security groups are all necessary for your operation.

**Verification**

Evidence confirms that ECS security groups use fine-grained rules scoped to required ports and source CIDRs rather than broad wildcard rules.

---

### 4.3.32 Ensure no security groups allow ingress from 0.0.0.0/0 to port 22
**Platform:** Alibaba Cloud

**Rationale:** Rationale: Removing unfettered connectivity to remote console services, such as SSH, reduces a server's exposure to risk.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 4.3

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console .
2. In the left pane, click to expand Network and Security, click Security Groups
3. For each security group, perform the following:
4. Select the security group
5. Click Add Rules
6. Click the Inbound tab
7. Ensure no rule exists that has a port range that includes port 22 and has an Authorization Object of 0.0.0.0/0 Note: A Port value of ALL or a port range such as 0-1024 also includes port 22.

**Verification**

Evidence confirms that no ECS security group allows inbound traffic from `0.0.0.0/0` to port 22.

---

### 4.3.33 Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389
**Platform:** Alibaba Cloud

**Rationale:** Removing unfettered connectivity to remote console services, such as RDP, reduces a server's exposure to risk.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 4.4

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to ECS Console .
2. In the left pane, click to expand Network and Security, click Security Groups
3. For each security group, perform the following:
4. Select the security group
5. Click Add Rules
6. Click the Inbound tab
7. Ensure no rule exists that has a port range that includes port 3389 and has an Authorization Object of 0.0.0.0/0 Note: A Port value of ALL or a port range such as 0-1024 also includes port 3389.

**Verification**

Evidence confirms that no ECS security group allows inbound traffic from `0.0.0.0/0` to port 3389.

# 5 Storage
## 5.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 5.3.3 Ensure that 'Secure transfer required' is set to 'Enabled'
**Platform:** Alibaba Cloud

**Rationale:** The secure transfer enhances the security of OSS bucket by only allowing requests to the storage account by a secure connection. For example, when calling REST APIs to access storage accounts, the connection must use HTTPS. Any requests using HTTP will be rejected.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.4

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Click on Files in top middle of the console
4. Click on Authorize
5. Ensure a policy is set to None (Authorized Operation) and http (Conditions:Access Method)

**Verification**

Evidence or CLI output confirms that OSS bucket policies enforce HTTPS-only transport (`acs:SecureTransport: false` denied) for all in-scope buckets.

---

### 5.3.4 Ensure that URL signature is allowed only over https
**Platform:** Alibaba Cloud

**Rationale:** It is recommended to allow such access requests over HTTPS protocol only. URL signature should be allowed only over HTTPS protocol.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.6

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Click on Files in top middle of the console
4. Click on View Details in the right column on a target object
5. Ensure HTTPS is set to Enabled

**Verification**

Evidence confirms that signed/shared OSS URLs are restricted to HTTPS transport only.

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 5.5.11 Ensure that OSS bucket is not anonymously or publicly accessible
**Platform:** Alibaba Cloud

**Rationale:** Allowing anonymous and/or public access grants permissions to anyone to access bucket content. Such access might not be desired if you are storing any sensitive data. Hence, ensure that anonymous and/or public access to a bucket is not allowed.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.1

**Evidence**

**From Alibaba Cloud Console:**

The anonymous or public access to OSS bucket can be restricted through both Bucket Access Control List (ACL) and Bucket Policy.

**Using the Bucket ACL:**

1. Logon to OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Click on Basic Setting in top middle of the console
4. Under ACL section, ensure the Bucket ACL is set to `Private`.

**Using Bucket Policy:**

1. Logon to OSS console.
2. Click Bucket, and then click the name of target bucket.
3. Click the Files tab. On the page that appears, click Authorize.
4. In the Authorize dialog box that appears, click Authorize.
5. In the Authorize dialog box that appears, ensure the Anonymous Accounts (*) is selected under Accounts and None is selected under Authorized Operation.

**Verification**

Evidence or CLI output confirms that all in-scope OSS buckets have Bucket ACL set to `Private` and no bucket policy granting anonymous (`*`) access.

---

### 5.5.12 Ensure that there are no publicly accessible objects in storage buckets
**Platform:** Alibaba Cloud

**Rationale:** Allowing public access to objects allows anyone with an internet connection to access sensitive data that is important to your business. Also note that even if a bucket ACL applied on storage does not allow public access, there could be object specific ACLs that allows public access to the specific access to the specific objects inside the buckets. Hence it is important to check object ACLs at individual object level.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.2

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Click on Files in top middle of the console
4. Click on View details in the right column on a target object
5. Ensure File ACL is set to private

**Verification**

Evidence confirms that no objects inside in-scope OSS buckets have public-read or public-read-write object ACLs.

## 5.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."

### Audit

---

### 5.6.2 Ensure that the shared URL signature expires within an hour
**Platform:** Alibaba Cloud

**Rationale:** URL signature is a URL that grants access rights to OSS. You can add signature information to a URL so that you can forward the URL to the third party for authorized access. A URL signature can be provided to the third party for authorized access. Providing a URL signature to these clients allows them access to a resource for a specified period of time. This time should be set as low as possible, and preferably no longer than an hour.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 5.5

**Evidence**

**From Alibaba Cloud Console:**

Through the management console:
1. Logon to OSS console.
2. In the bucket-list pane, click on a target OSS bucket
3. Click Files in top middle of the console
4. Click View Details in the right column on a target object
5. Ensure Validity Period is set to less than 3600

**Verification**

Evidence confirms that any pre-signed / shared OSS URLs generated by the application enforce an expiration period of 1 hour or less.

# 6 Database Services
## 6.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.

### Audit

---

### 6.3.12 Ensure that RDS instance requires all incoming connections to use SSL
**Platform:** Alibaba Cloud

**Rationale:** SQL database connections if successfully trapped (MITM); can reveal sensitive data like credentials, database queries, query outputs etc. For security, it is recommended to always use SSL encryption when connecting to your instance. This recommendation is applicable for PostgreSQL and MySQL Instances.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.1

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. Select the region where the target instance is located.
3. Click the ID of the target instance to enter the Basic Information page.
4. In the left-side navigation pane, click Data Security to go to the Security page.
5. Click the SSL Encryption tab.
6. Check the button SSL Encryption is Enabled.

**Verification**

Evidence or CLI output confirms that SSL/TLS encryption is enabled and required for all incoming connections to in-scope ApsaraDB RDS instances.

## 6.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 6.4.4 Ensure that 'TDE' is set to 'Enabled' for applicable database instance
**Platform:** Alibaba Cloud

**Rationale:** RDS Database transparent data encryption helps protect against the threat of malicious activity by performing real-time encryption and decryption of the database, associated backups, and log files at rest without requiring changes to the application.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.5

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper-left corner, select the region of the target instance.
3. Locate the target instance, and click the instance ID.
4. In the left-side navigation pane, click Data Security to go to the Security page.
5. Click the TDE tab.
6. Check the button TDE Status is Enabled.

**Verification**

Evidence or CLI output confirms that Transparent Data Encryption (TDE) is enabled on all applicable in-scope ApsaraDB RDS instances.

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 6.5.9 Ensure that RDS Instances are not open to the world
**Platform:** Alibaba Cloud

**Rationale:** To minimize attack surface on a Database server Instance, only trusted/known and required IP(s) should be white-listed to connect to it. Authorized network should not have IPs/networks configured to 0.0.0.0 or /0 which will allow access to the instance from anywhere in the world.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.2

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper left corner, select the region where the target instance is located.
3. Locate the target instance and click its ID.
4. In the left-side navigation pane, click Data Security to visit the Security page.
5. On the Whitelist Settings tab, check if the authorized servers’ IPs have been configured, and it is not configured as 0.0.0.0 or /0. Note: You can also click Add a Whitelist Group to create a new group.

**Verification**

Evidence or CLI output confirms that no in-scope ApsaraDB RDS instance IP whitelist contains `0.0.0.0/0` or `0.0.0.0`.

## 6.14 Ensure Adequate Audit Log Storage

### Description

Ensure that logging destinations maintain adequate storage to comply with the enterprise’s audit log management process.


### Rationale

Once configured, logs may generate large volumes of data. Organizations must ensure that logs are preserved according to the organization's retention policy and that there is sufficient storage for this requirement.

### Audit

---

### 6.14.2 Ensure that 'Auditing' Retention is 'greater than 6 months'
**Platform:** Alibaba Cloud

**Rationale:** Audit Logs can be used to check for anomalies and give insight into suspected breaches or misuse of information and access.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.4

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper-left corner, select the region of the target instance.
3. Locate the target instance, and click the instance ID.
4. In the left-side navigation pane, select SQL Explore.
5. Click Service Setting button on the top right corner.
6. In the service setting page, assure the storage duration is set as ‘6 months’ or longer.

**Verification**

Evidence or CLI output confirms that ApsaraDB RDS SQL Audit / auditing log retention is configured to greater than 6 months (180+ days).

## 6.15 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.

### Audit

---

### 6.15.13 Ensure parameter 'log_connections' is set to 'ON' for PostgreSQL Database
**Platform:** Alibaba Cloud

**Rationale:** Enabling log_connections helps PostgreSQL Database to log attempted connection to the server, as well as successful completion of client authentication. Log data can be used to identify, troubleshoot, and repair configuration errors and suboptimal performance.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.7

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper-left corner, select the region of the target instance.
3. Locate the target instance, and click the instance ID to enter the Basic Information page.
4. In the left-side navigation pane, select Parameters and ensure the log_connection is set as On in the Actual Value column.

**Verification**

Evidence or CLI output confirms that the PostgreSQL server parameter `log_connections` is set to `ON` for all in-scope RDS PostgreSQL instances.

---

### 6.15.14 Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server
**Platform:** Alibaba Cloud

**Rationale:** Enabling log_disconnections helps PostgreSQL Database to log session terminations of the server, as well as duration of the session. Log data can be used to identify, troubleshoot, and repair configuration errors and suboptimal performance.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.8

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper-left corner, select the region of the target instance.
3. Locate the target instance, and click the instance ID to enter the Basic Information page.
4. In the left-side navigation pane, select Parameters and ensure the log_disconnections is set as On in the Actual Value column.

**Verification**

Evidence or CLI output confirms that the PostgreSQL server parameter `log_disconnections` is set to `ON` for all in-scope RDS PostgreSQL instances.

---

### 6.15.15 Ensure server parameter 'log_duration' is set to 'ON' for PostgreSQL Database Server
**Platform:** Alibaba Cloud

**Rationale:** Enabling log_duration helps PostgreSQL Database to Logs the duration of each completed SQL statement which in turn generates query and error logs. Query and error logs can be used to identify, troubleshoot, and repair configuration errors and sub- optimal performance.

**External Reference:** CIS Alibaba Cloud Foundation Benchmark v2.0.1, Section 6.9

**Evidence**

**From Alibaba Cloud Console:**

1. Logon to RDS Console.
2. In the upper-left corner, select the region of the target instance.
3. Locate the target instance, and click the instance ID to enter the Basic Information page.
4. In the left-side navigation pane, select Parameters and ensure the log_durantion is set as On in the Actual Value column.

**Verification**

Evidence or CLI output confirms that the PostgreSQL server parameter `log_duration` is set to `ON` for all in-scope RDS PostgreSQL instances.
