# Cloud App and Config Profile — Google Cloud Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[1 Compute](#1-compute)

[1.2 Ensure Authorized Software is Currently Supported](#12-ensure-authorized-software-is-currently-supported)

[1.2.7 Ensure that all GCP Cloud functions are configured to use a current (not deprecated) runtime](#127-ensure-that-all-gcp-cloud-functions-are-configured-to-use-a-current-not-deprecated-runtime)

[1.3 Encrypt Confidential Data in Transit](#13-encrypt-confidential-data-in-transit)

[1.3.4 Ensure “Block Project-Wide SSH Keys” Is Enabled for VM Instances](#134-ensure-block-project-wide-ssh-keys-is-enabled-for-vm-instances)

[1.4 Encrypt Confidential Data at Rest](#14-encrypt-confidential-data-at-rest)

[1.3.17 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.10)](#1317-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-410)

[1.5 Implement and Manage a Firewall on Servers](#15-implement-and-manage-a-firewall-on-servers)

[1.5.1 Ensure That IP Forwarding Is Not Enabled on Instances](#151-ensure-that-ip-forwarding-is-not-enabled-on-instances)

[1.6 Manage Default Accounts on Enterprise Assets and Software](#16-manage-default-accounts-on-enterprise-assets-and-software)

[1.5.20 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.9)](#1520-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-49)

[1.6.1 Ensure That Instances Are Not Configured To Use the Default Service Account](#161-ensure-that-instances-are-not-configured-to-use-the-default-service-account)

[1.6.2 Ensure That Instances Are Not Configured To Use the Default Service Account With Full Access to All Cloud APIs](#162-ensure-that-instances-are-not-configured-to-use-the-default-service-account-with-full-access-to-all-cloud-apis)

[1.7 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software](#17-uninstall-or-disable-unnecessary-services-on-enterprise-assets-and-software)

[1.7.1 Ensure ‘Enable Connecting to Serial Ports’ Is Not Enabled for VM Instance](#171-ensure-enable-connecting-to-serial-ports-is-not-enabled-for-vm-instance)

[1.8 Centralize Account Management](#18-centralize-account-management)

[1.8.2 Ensure Oslogin Is Enabled for a Project](#182-ensure-oslogin-is-enabled-for-a-project)

[1.8.3 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.8)](#183-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-48)

[2 Identity and Access Management](#2-identity-and-access-management)

[2.3 Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

[2.3.5 Ensure Essential Contacts is Configured for Organization](#235-ensure-essential-contacts-is-configured-for-organization)

[2.6 Encrypt Confidential Data at Rest](#26-encrypt-confidential-data-at-rest)

[2.6.1 Ensure Secrets are Not Stored in Cloud Functions Environment Variables by Using Secret Manager](#261-ensure-secrets-are-not-stored-in-cloud-functions-environment-variables-by-using-secret-manager)

[2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.5 Ensure That IAM Users Are Not Assigned the Service Account User or Service Account Token Creator Roles at Project Level](#275-ensure-that-iam-users-are-not-assigned-the-service-account-user-or-service-account-token-creator-roles-at-project-level)

[2.7.6 Ensure That Cloud KMS Cryptokeys Are Not Anonymously or Publicly Accessible](#276-ensure-that-cloud-kms-cryptokeys-are-not-anonymously-or-publicly-accessible)

[2.7.9 Ensure KMS Encryption Keys Are Rotated Within a Period of 90 Days](#279-ensure-kms-encryption-keys-are-rotated-within-a-period-of-90-days)

[2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.6 Ensure That There Are Only GCP-Managed Service Account Keys for Each Service Account](#286-ensure-that-there-are-only-gcp-managed-service-account-keys-for-each-service-account)

[2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.3 Ensure User-Managed/External Keys for Service Accounts Are Rotated Every 90 Days or Fewer](#2103-ensure-user-managedexternal-keys-for-service-accounts-are-rotated-every-90-days-or-fewer)

[2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.5 Ensure That Service Account Has No Admin Privileges](#2115-ensure-that-service-account-has-no-admin-privileges)

[2.11.26 Ensure Super Admin Email Address Is Not Tied To A Single User](#21126-ensure-super-admin-email-address-is-not-tied-to-a-single-user)

[2.11.27 Ensure Super Admin Account Is Not Used For Google Cloud Administration](#21127-ensure-super-admin-account-is-not-used-for-google-cloud-administration)

[2.12 Centralize Account Management](#212-centralize-account-management)

[2.12.1 Ensure that Corporate Login Credentials are Used](#2121-ensure-that-corporate-login-credentials-are-used)

[2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.7 Ensure that Multi-Factor Authentication is 'Enabled' for All Non-Service Accounts](#2147-ensure-that-multi-factor-authentication-is-enabled-for-all-non-service-accounts)

[3 Logging and Monitoring](#3-logging-and-monitoring)

[3.1 Establish and Maintain Detailed Enterprise Asset Inventory](#31-establish-and-maintain-detailed-enterprise-asset-inventory)

[3.1.1 Ensure Cloud Asset Inventory Is Enabled](#311-ensure-cloud-asset-inventory-is-enabled)

[3.7 Perform Automated Operating System Patch Management](#37-perform-automated-operating-system-patch-management)

[3.7.2 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.12)](#372-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-412)

[3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.10 Ensure That Cloud Audit Logging Is Configured Properly](#3910-ensure-that-cloud-audit-logging-is-configured-properly)

[3.9.11 Ensure That Cloud DNS Logging Is Enabled for All VPC Networks](#3911-ensure-that-cloud-dns-logging-is-enabled-for-all-vpc-networks)

[3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.1 REMOVED — Withdrawn in favor of 3.10.5](#3101-removed--withdrawn-in-favor-of-3105)

[3.10.2 Ensure Log Metric Filter and Alerts Exist for Project Ownership Assignments/Changes](#3102-ensure-log-metric-filter-and-alerts-exist-for-project-ownership-assignmentschanges)

[3.10.3 Ensure That the Log Metric Filter and Alerts Exist for Audit Configuration Changes](#3103-ensure-that-the-log-metric-filter-and-alerts-exist-for-audit-configuration-changes)

[3.10.4 Ensure That the Log Metric Filter and Alerts Exist for Custom Role Changes](#3104-ensure-that-the-log-metric-filter-and-alerts-exist-for-custom-role-changes)

[3.10.5 Ensure That Audit Logs are retained for a Minimum of 90 Days](#3105-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days)

[3.10.8 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 2.4)](#3108-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-24)

[3.10.13 Ensure Google Workspace/Cloud Identity Data Sharing with Google Cloud is Enabled for Admin Audit Logging](#31013-ensure-google-workspacecloud-identity-data-sharing-with-google-cloud-is-enabled-for-admin-audit-logging)

[3.10.14 Ensure That Sinks Are Configured for All Log Entries](#31014-ensure-that-sinks-are-configured-for-all-log-entries)

[4 Networking](#4-networking)

[4.1 Encrypt Confidential Data in Transit](#41-encrypt-confidential-data-in-transit)

[4.1.1 Ensure No HTTPS or SSL Proxy Load Balancers Permit SSL Policies With Weak Cipher Suites](#411-ensure-no-https-or-ssl-proxy-load-balancers-permit-ssl-policies-with-weak-cipher-suites)

[4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.1 Ensure Legacy Networks Do Not Exist for Older Projects](#421-ensure-legacy-networks-do-not-exist-for-older-projects)

[4.2.2 Ensure That DNSSEC Is Enabled for Cloud DNS](#422-ensure-that-dnssec-is-enabled-for-cloud-dns)

[4.2.3 Ensure That RSASHA1 Is Not Used for the Key-Signing Key in Cloud DNS DNSSEC](#423-ensure-that-rsasha1-is-not-used-for-the-key-signing-key-in-cloud-dns-dnssec)

[4.2.4 Ensure That RSASHA1 Is Not Used for the Zone-Signing Key in Cloud DNS DNSSEC](#424-ensure-that-rsasha1-is-not-used-for-the-zone-signing-key-in-cloud-dns-dnssec)

[4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.3 REMOVED — Reclassified to Level 2 in CIS v4.0.0](#433-removed--reclassified-to-level-2-in-cis-v400)

[4.3.4 REMOVED — Reclassified to Level 2 in CIS v4.0.0](#434-removed--reclassified-to-level-2-in-cis-v400)

[5 Storage](#5-storage)

[5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.3 Ensure That Cloud Storage Bucket Is Not Anonymously or Publicly Accessible](#553-ensure-that-cloud-storage-bucket-is-not-anonymously-or-publicly-accessible)

[5.5.4 Ensure That BigQuery Datasets Are Not Anonymously or Publicly Accessible](#554-ensure-that-bigquery-datasets-are-not-anonymously-or-publicly-accessible)

[5.6 Establish and Maintain a Secure Configuration Process](#56-establish-and-maintain-a-secure-configuration-process)

[5.5.6 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 5.2)](#556-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-52)

[6 Database Services](#6-database-services)

[6.1 Use Standard Hardening Configuration Templates for Application Infrastructure](#61-use-standard-hardening-configuration-templates-for-application-infrastructure)

[6.1.1 Ensure That the ‘Local_infile’ Database Flag for a Cloud SQL MySQL Instance Is Set to ‘Off’](#611-ensure-that-the-local_infile-database-flag-for-a-cloud-sql-mysql-instance-is-set-to-off)

[6.2 Allowlist Authorized Scripts](#62-allowlist-authorized-scripts)

[6.2.1 Ensure 'external scripts enabled' database flag for Cloud SQL SQL Server instance is set to 'off'](#621-ensure-external-scripts-enabled-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off)

[6.3 Encrypt Confidential Data in Transit](#63-encrypt-confidential-data-in-transit)

[6.3.4 Ensure That the Cloud SQL Database Instance Requires All Incoming Connections To Use SSL](#634-ensure-that-the-cloud-sql-database-instance-requires-all-incoming-connections-to-use-ssl)

[6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.3 Ensure That Cloud SQL Database Instances Do Not Implicitly Whitelist All Public IP Addresses](#653-ensure-that-cloud-sql-database-instances-do-not-implicitly-whitelist-all-public-ip-addresses)

[6.5.4 Ensure ‘Skip_show_database’ Database Flag for Cloud SQL MySQL Instance Is Set to ‘On’](#654-ensure-skip_show_database-database-flag-for-cloud-sql-mysql-instance-is-set-to-on)

[6.5.5 Ensure that the 'cross db ownership chaining' database flag for Cloud SQL SQL Server instance is set to 'off'](#655-ensure-that-the-cross-db-ownership-chaining-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off)

[6.5.6 Ensure that the 'contained database authentication' database flag for Cloud SQL on the SQL Server instance is set to 'off'](#656-ensure-that-the-contained-database-authentication-database-flag-for-cloud-sql-on-the-sql-server-instance-is-set-to-off)

[6.6 Establish and Maintain a Secure Configuration Process](#66-establish-and-maintain-a-secure-configuration-process)

[6.6.1 Ensure 'user options' database flag for Cloud SQL SQL Server instance is not configured](#661-ensure-user-options-database-flag-for-cloud-sql-sql-server-instance-is-not-configured)

[6.6.2 Ensure '3625 (trace flag)' database flag for all Cloud SQL Server instances is set to 'on'](#662-ensure-3625-trace-flag-database-flag-for-all-cloud-sql-server-instances-is-set-to-on)

[6.6.3 Ensure 'User Connections' Database Flag for Cloud SQL SQL Server Instance Is Set to a Non-limiting Value](#663-ensure-user-connections-database-flag-for-cloud-sql-sql-server-instance-is-set-to-a-non-limiting-value)

[6.6.5 Ensure Cloud SQL Database Instances Have Deletion Protection Enabled](#665-ensure-cloud-sql-database-instances-have-deletion-protection-enabled)

[6.8 Securely Manage Enterprise Assets and Software](#68-securely-manage-enterprise-assets-and-software)

[6.8.1 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.7)](#681-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-67)

[6.9 Manage Default Accounts on Enterprise Assets and Software](#69-manage-default-accounts-on-enterprise-assets-and-software)

[6.9.1 Ensure That a MySQL Database Instance Does Not Allow Anyone To Connect With Administrative Privileges](#691-ensure-that-a-mysql-database-instance-does-not-allow-anyone-to-connect-with-administrative-privileges)

[6.10 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software](#610-uninstall-or-disable-unnecessary-services-on-enterprise-assets-and-software)

[6.10.1 Ensure 'remote access' database flag for Cloud SQL SQL Server instance is set to 'off'](#6101-ensure-remote-access-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off)

[6.11 Centralize Account Management](#611-centralize-account-management)

[6.11.2 Ensure Cloud SQL Database Instances Have IAM Database Authentication Enabled](#6112-ensure-cloud-sql-database-instances-have-iam-database-authentication-enabled)

[6.12 Perform Automated Application Patch Management](#612-perform-automated-application-patch-management)

[6.12.2 Ensure That Cloud SQL Database Instances Are Configured With Automated Backups](#6122-ensure-that-cloud-sql-database-instances-are-configured-with-automated-backups)

[6.15 Collect Detailed Audit Logs](#615-collect-detailed-audit-logs)

[6.15.2 Ensure That the ‘Log_connections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’](#6152-ensure-that-the-log_connections-database-flag-for-cloud-sql-postgresql-instance-is-set-to-on)

[6.15.3 Ensure That the ‘Log_disconnections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’](#6153-ensure-that-the-log_disconnections-database-flag-for-cloud-sql-postgresql-instance-is-set-to-on)

[6.15.4 Ensure that the ‘Log_min_messages’ Flag for a Cloud SQL PostgreSQL Instance is set at minimum to 'Warning'](#6154-ensure-that-the-log_min_messages-flag-for-a-cloud-sql-postgresql-instance-is-set-at-minimum-to-warning)

[6.15.5 Ensure ‘Log_min_error_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘Error’ or Stricter](#6155-ensure-log_min_error_statement-database-flag-for-cloud-sql-postgresql-instance-is-set-to-error-or-stricter)

[6.15.6 Ensure That the ‘Log_min_duration_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘-1′ (Disabled)](#6156-ensure-that-the-log_min_duration_statement-database-flag-for-cloud-sql-postgresql-instance-is-set-to--1-disabled)

[6.15.7 Ensure That 'cloudsql.enable_pgaudit' Database Flag for each Cloud Sql Postgresql Instance Is Set to 'on' For Centralized Logging](#6157-ensure-that-cloudsqlenable_pgaudit-database-flag-for-each-cloud-sql-postgresql-instance-is-set-to-on-for-centralized-logging)

[6.15.11 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.2.1)](#61511-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-621)

[6.15.12 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.2.4)](#61512-removed--reclassified-to-level-2-in-cis-gcp-foundation-v501-section-624)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Google Cloud Platform (GCP). It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Google Cloud Platform Foundation Benchmark v5.0.1](https://workbench.cisecurity.org/benchmarks/9562)

# 1 Compute
## 1.2 Ensure Authorized Software is Currently Supported

### Description

Ensure that only currently supported software is designated as authorized in the software inventory for enterprise assets. If software is unsupported, yet necessary for the fulfillment of the enterprise’s mission, document an exception detailing mitigating controls and residual risk acceptance. For any unsupported software without an exception documentation, designate as unauthorized. Review the software list to verify software support at least monthly, or more frequently.


### Rationale

When software ceases to be supported, the maintainer of that software will no longer issue patches to remediate security vulnerabilities that are discovered in it. This leaves any organization relying on that software at a high risk of a security incident.


### Audit

---

### 1.2.7 Ensure that all GCP Cloud functions are configured to use a current (not deprecated) runtime
**Platform:** Google

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

**External Reference:** CIS Controls v8, Section 2.1

**Evidence**

**From Google Cloud CLI**



1. List the functions in your project and get details on each:

  ```
  gcloud functions list --project <project name> --format="(NAME,REGION)"
  ```

2. For each function, use the `decribe` command to fetch information about its runtime:

```
gcloud functions describe <function name> --format="value(buildConfig.runtime)"
```

3. For each runtime language used, confirm that the in-use runtime version has not passed Google's deprecation date according to [https://cloud.google.com/functions/docs/runtime-support#support_schedule](https://cloud.google.com/functions/docs/runtime-support#support_schedule)


**Verification**

Evidence or test output indicates that all Cloud Functions are configured to run on a runtime that is not beyond its published deprecation date.

## 1.3 Encrypt Confidential Data in Transit

### Description
Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale
Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 1.3.4 Ensure “Block Project-Wide SSH Keys” Is Enabled for VM Instances
**Platform:** Google

**Rationale:** Project-wide SSH keys are stored in Compute/Project-meta-data. Project wide SSH keys can be used to login into all the instances within the project. Using project-wide SSH keys eases the SSH key management but if compromised, poses the security risk which can impact all the instances within the project. It is recommended to use Instance specific SSH keys which can limit the attack surface if the SSH keys are compromised.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.3

**Evidence**

**From Google Cloud Console**



1. Go to the `VM instances` page by visiting [https://console.cloud.google.com/compute/instances](https://console.cloud.google.com/compute/instances). It will list all the instances in your project.
2. For every instance, click on the name of the instance.
3. Under `SSH Keys`, ensure `Block project-wide SSH keys` is selected.

**From Google Cloud CLI**



1. List the instances in your project and get details on each instance:

  ```
  gcloud compute instances list --format=json
  ```

2. Ensure `key: block-project-ssh-keys` is set to `value: 'true'`.

**Verification**

Evidence or test output indicates that every compute instance is configured to block project ssh keys.

## 1.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases containing confidential data. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 1.3.17 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.10)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.10 (was: Ensure App Engine Applications Enforce HTTPS Connections)

## 1.5 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 1.5.1 Ensure That IP Forwarding Is Not Enabled on Instances
**Platform:** Google

**Rationale:** Compute Engine instance cannot forward a packet unless the source IP address of the packet matches the IP address of the instance. Similarly, GCP won't deliver a packet whose destination IP address is different than the IP address of the instance receiving the packet. However, both capabilities are required if you want to use instances to help route packets. To enable this source and destination IP check, disable the `canIpForward` field, which allows an instance to send and receive packets with non-matching destination or source IPs.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.6

**Evidence**

**From Google Cloud Console**



1. Go to the `VM Instances` page by visiting: [https://console.cloud.google.com/compute/instances](https://console.cloud.google.com/compute/instances).
2. For every instance, click on its name to go to the `VM instance details` page.
3. Under the `Network interfaces` section, ensure that `IP forwarding` is set to `Off` for every network interface.

**From Google Cloud CLI**



1. List all instances:

  ```
  gcloud compute instances list --format='table(name,canIpForward)'

  ```

2. Ensure that the CAN_IP_FORWARD column in the output of above command does not contain `True` for any VM instance.

**Exception:** Instances created by GKE should be excluded because they need to have IP forwarding enabled and cannot be changed. Instances created by GKE have names that start with "gke-".

**Verification**

Evidence or test output indicates that no compute instance is configured with CAN_IP_FORWARD set to true, with the exception of instances that were created by GKE having names that start with “gke-”.

## 1.6 Manage Default Accounts on Enterprise Assets and Software

### Description

Manage default accounts on enterprise assets and software, such as root, administrator, and other pre-configured vendor accounts. Example implementations can include: disabling default accounts or making them unusable.


### Rationale

Products typically ship with insecure defaults that, if not configured securely, can be used by malicious users to take over a system.


### Audit

---

### 1.5.20 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.9)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.9 (was: Ensure That Compute Instances Do Not Have Public IP Addresses)

---

### 1.6.1 Ensure That Instances Are Not Configured To Use the Default Service Account
**Platform:** Google

**Rationale:** The default Compute Engine service account has the Editor role on the project, which allows read and write access to most Google Cloud Services. To defend against privilege escalations if your VM is compromised and prevent an attacker from gaining access to all of your project, it is recommended to not use the default Compute Engine service account. Instead, you should create a new service account and assign only the permissions needed by your instance.

The default Compute Engine service account is named `[PROJECT_NUMBER]-compute@developer.gserviceaccount.com`.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.1

**Evidence**

**From Google Cloud Console**



1. Go to the `VM instances` page by visiting: [https://console.cloud.google.com/compute/instances](https://console.cloud.google.com/compute/instances).
2. Click on each instance name to go to its `VM instance details` page.
3. Under the section `API and identity management`, ensure that the default Compute Engine service account is not used. This account is named `[PROJECT_NUMBER]-compute@developer.gserviceaccount.com`.

**From Google Cloud CLI**



1. List the instances in your project and get details on each instance:

  ```
  gcloud compute instances list --format=json | jq -r '. | "SA: \(.[].serviceAccounts[].email) Name: \(.[].name)"'

  ```

2. Ensure that the service account section has an email that does not match the pattern `[PROJECT_NUMBER]-compute@developer.gserviceaccount.com`.

**Exception:** VMs created by GKE should be excluded. These VMs have names that start with `gke-` and are labeled `goog-gke-node`.

**Verification**

Evidence or test output indicates that no VM instance is configured to use the default service account.

---

### 1.6.2 Ensure That Instances Are Not Configured To Use the Default Service Account With Full Access to All Cloud APIs
**Platform:** Google

**Rationale:** Along with the ability to optionally create, manage and use user managed custom service accounts, Google Compute Engine provides default service account `Compute Engine default service account` for an instance to access necessary cloud services. `Project Editor` role is assigned to `Compute Engine default service account` hence, this service account has almost all capabilities over all cloud services except billing. However, when `Compute Engine default service account` is assigned to an instance it can operate in 3 scopes.


```
1. Allow default access: Allows only minimum access required to run an Instance (Least Privileges)

2. Allow full access to all Cloud APIs: Allow full access to all the cloud APIs/Services (Too much access)

3. Set access for each API: Allows Instance administrator to choose only those APIs that are needed to perform specific business functionality expected by instance
```


When an instance is configured with `Compute Engine default service account` with Scope `Allow full access to all Cloud APIs`, based on IAM roles assigned to the user(s) accessing Instance, it may allow user to perform cloud operations/API calls that user is not supposed to perform leading to successful privilege escalation.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.2

**Evidence**

**From Google Cloud Console**



1. Go to the `VM instances` page by visiting: [https://console.cloud.google.com/compute/instances](https://console.cloud.google.com/compute/instances).
2. Click on each instance name to go to its `VM instance details` page.
3. Under the `API and identity management`, ensure that `Cloud API access scopes` are not set to `Allow full access to all Cloud APIs`.

**From Google Cloud CLI**



1. List the instances in your project and get details on each instance:

  ```
  gcloud compute instances list --format=json | jq -r '. | "SA Scopes: \(.[].serviceAccounts[].scopes) Name: \(.[].name) Email: \(.[].serviceAccounts[].email)"'

  ```

2. Ensure that the service account section has an email that does not match the pattern `[PROJECT_NUMBER]-compute@developer.gserviceaccount.com`.

**Exception:** VMs created by GKE should be excluded. These VMs have names that start with `gke-` and are labeled `goog-gke-node

**Verification**

Evidence or test output indicates that no instance is configured to use the default service account with full access to all Cloud APIs scope granted.

## 1.7 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software

### Description

Uninstall or disable unnecessary services on enterprise assets and software, such as an unused file sharing service, web application module, or service function.


### Rationale

Uninstalling and disabling unnecessary services reduces the target area of your systems.


### Audit

---

### 1.7.1 Ensure ‘Enable Connecting to Serial Ports’ Is Not Enabled for VM Instance
**Platform:** Google

**Rationale:** A virtual machine instance has four virtual serial ports. Interacting with a serial port is similar to using a terminal window, in that input and output is entirely in text mode and there is no graphical interface or mouse support. The instance's operating system, BIOS, and other system-level entities often write output to the serial ports, and can accept input such as commands or answers to prompts. Typically, these system-level entities use the first serial port (port 1) and serial port 1 is often referred to as the serial console.

The interactive serial console does not support IP-based access restrictions such as IP whitelists. If you enable the interactive serial console on an instance, clients can attempt to connect to that instance from any IP address. This allows anybody to connect to that instance if they know the correct SSH key, username, project ID, zone, and instance name.

Therefore interactive serial console support should be disabled.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.5

**Evidence**

**From Google Cloud CLI**



1. Login to Google Cloud console
2. Go to Computer Engine
3. Go to VM instances
4. Click on the Specific VM
5. Ensure `Enable connecting to serial ports` below `Remote access` block is unselected.

**From Google Cloud Console**

Ensure the below command's output shows `null`:


```
gcloud compute instances describe <vmName> --zone=<region> --format="json(metadata.items[].key,metadata.items[].value)"
```


or `key` and `value` properties from below command's json response are equal to `serial-port-enable` and `0` or `false` respectively.


```
 {
 "metadata": {
 "items": [
 {
 "key": "serial-port-enable",
 "value": "0"
 }
 ]
 }
 }
```


**Verification**

Evidence or test output indicates that no compute instance is configured to allow connecting via serial port.

## 1.8 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit

---

### 1.8.2 Ensure Oslogin Is Enabled for a Project
**Platform:** Google

**Rationale:** Enabling osLogin ensures that SSH keys used to connect to instances are mapped with IAM users. Revoking access to an IAM user will revoke all the SSH keys associated with that particular user. It facilitates centralized and automated SSH key pair management which is useful in handling cases like response to compromised SSH key pairs and/or revocation of external/third-party/Vendor users.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.4

**Evidence**

**From Google Cloud Console**



1. Go to the VM compute metadata page by visiting [https://console.cloud.google.com/compute/metadata](https://console.cloud.google.com/compute/metadata).
2. Ensure that key `enable-oslogin` is present with value set to `TRUE`.
3. Because instances can override project settings, ensure that no instance has custom metadata with key `enable-oslogin` and value `FALSE`.

**From Google Cloud CLI**



1. List the instances in your project and get details on each instance:

  ```
  gcloud compute instances list --format=json

  ```

2. Verify that the section `commonInstanceMetadata` has a key `enable-oslogin` set to value `TRUE`. **Exception:** VMs created by GKE should be excluded. These VMs have names that start with `gke-` and are labeled `goog-gke-node`

**Verification**

Evidence or test output indicates that all compute instances are configured with enable-oslogin set to true.

---

### 1.8.3 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.8)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.8 (was: Ensure Compute Instances Are Launched With Shielded VM Enabled)

# 2 Identity and Access Management
## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.


### Audit

---

### 2.3.5 Ensure Essential Contacts is Configured for Organization
**Platform:** Google

**Rationale:** Many Google Cloud services, such as Cloud Billing, send out notifications to share important information with Google Cloud users. By default, these notifications are sent to members with certain Identity and Access Management (IAM) roles. With Essential Contacts, you can customize who receives notifications by providing your own list of contacts.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.17

**Evidence**

**From Google Cloud Console**



1. Go to `Essential Contacts` by visiting [https://console.cloud.google.com/iam-admin/essential-contacts](https://console.cloud.google.com/iam-admin/essential-contacts)
2. Make sure the organization appears in the resource selector at the top of the page. The resource selector tells you what project, folder, or organization you are currently managing contacts for.
3. Ensure that appropriate email addresses are configured for each of the following notification categories:
   * `Legal`
   * `Security`
   * `Suspension`
   * `Technical`
   * `Technical Incidents`

Alternatively, appropriate email addresses can be configured for the `All` notification category to receive all possible important notifications.

**From Google Cloud CLI**



1. To list all configured organization Essential Contacts run a command:


```
gcloud essential-contacts list --organization=<ORGANIZATION_ID>

```



2. Ensure at least one appropriate email address is configured for each of the following notification categories:
   * `LEGAL`
   * `SECURITY`
   * `SUSPENSION`
   * `TECHNICAL`
   * `TECHNICAL_INCIDENTS`

Alternatively, appropriate email addresses can be configured for the `ALL` notification category to receive all possible important notifications.

**Verification**

Evidence or test output indicates that essential contacts are configured for the organization.

## 2.6 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 2.6.1 Ensure Secrets are Not Stored in Cloud Functions Environment Variables by Using Secret Manager
**Platform:** Google

**Rationale:** It is recommended to use the Secret Manager, because environment variables are stored unencrypted, and accessible for all users who have access to the code.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.18

**Evidence**

Determine if Confidential Information is Stored in your Functions in Cleartext

**From Google Cloud Console**



1. Within the project you wish to audit, select the Navigation hamburger menu in the top left. Scroll down to under the heading 'Serverless', then select 'Cloud Functions'
2. Click on a function name from the list
3. Open the Variables tab and you will see both buildEnvironmentVariables and environmentVariables
4. Review the variables whether they are secrets
5. Repeat step 3-5 until all functions are reviewed

**From Google Cloud CLI**



1. To view a list of your cloud functions run


```
gcloud functions list

```



2. For each cloud function in the list run the following command.


```
gcloud functions describe <function_name>

```



3. Review the settings of the buildEnvironmentVariables and environmentVariables. Determine if this is data that should not be publicly accessible.

Determine if Secret Manager API is 'Enabled' for your Project

**From Google Cloud Console**



1. Within the project you wish to audit, select the Navigation hamburger menu in the top left. Hover over 'APIs & Services' under the heading 'Serverless', then select 'Enabled APIs & Services' in the menu that opens up.
2. Click the button '+ Enable APIS and Services'
3. In the Search bar, search for 'Secret Manager API' and select it.
4. If it is enabled, the blue box that normally says 'Enable' will instead say 'Manage'.

**From Google Cloud CLI**



1. Within the project you wish to audit, run the following command.


```
gcloud services list

```



2. If 'Secret Manager API' is in the list, it is enabled.

**Verification**

Evidence or test output indicates that no secrets are stored in cloud functions environment variables.

## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 2.7.5 Ensure That IAM Users Are Not Assigned the Service Account User or Service Account Token Creator Roles at Project Level
**Platform:** Google

**Rationale:** A service account is a special Google account that belongs to an application or a virtual machine (VM), instead of to an individual end-user. Application/VM-Instance uses the service account to call the service's Google API so that users aren't directly involved. In addition to being an identity, a service account is a resource that has IAM policies attached to it. These policies determine who can use the service account.

Users with IAM roles to update the App Engine and Compute Engine instances (such as App Engine Deployer or Compute Instance Admin) can effectively run code as the service accounts used to run these instances, and indirectly gain access to all the resources for which the service accounts have access. Similarly, SSH access to a Compute Engine instance may also provide the ability to execute code as that instance/Service account.

Based on business needs, there could be multiple user-managed service accounts configured for a project. Granting the `iam.serviceAccountUser` or `iam.serviceAccountTokenCreator` roles to a user for a project gives the user access to all service accounts in the project, including service accounts that may be created in the future. This can result in elevation of privileges by using service accounts and corresponding `Compute Engine instances`.

In order to implement `least privileges` best practices, IAM users should not be assigned the `Service Account User` or `Service Account Token Creator` roles at the project level. Instead, these roles should be assigned to a user for a specific service account, giving that user access to the service account. The `Service Account User` allows a user to bind a service account to a long-running job service, whereas the `Service Account Token Creator` role allows a user to directly impersonate (or assert) the identity of a service account.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.7

**Evidence**

**From Google Cloud Console**



1. Go to the IAM page in the GCP Console by visiting [https://console.cloud.google.com/iam-admin/iam](https://console.cloud.google.com/iam-admin/iam)
2. Click on the filter table text bar, Type `Role: Service Account User`.
3. Ensure no user is listed as a result of the filter.
4. Click on the filter table text bar, Type `Role: Service Account Token Creator`.
5. Ensure no user is listed as a result of the filter.

**From Google Cloud CLI**

To ensure IAM users are not assigned Service Account User role at the project level:


```
gcloud projects get-iam-policy PROJECT_ID --format json | jq '.bindings[].role' | grep "roles/iam.serviceAccountUser"

gcloud projects get-iam-policy PROJECT_ID --format json | jq '.bindings[].role' | grep "roles/iam.serviceAccountTokenCreator"
```


These commands should not return any output.

**Verification**

Evidence or test output indicates that IAM users are not assigned the service account user or service account token creator roles at project level.

---

### 2.7.6 Ensure That Cloud KMS Cryptokeys Are Not Anonymously or Publicly Accessible
**Platform:** Google

**Rationale:** Granting permissions to `allUsers` or `allAuthenticatedUsers` allows anyone to access the dataset. Such access might not be desirable if confidential data is stored at the location. In this case, ensure that anonymous and/or public access to a Cloud KMS `cryptokey` is not allowed.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.10

**Evidence**

**From Google Cloud CLI**



1. List all Cloud KMS `Cryptokeys`.


```
gcloud kms keys list --keyring=[key_ring_name] --location=global --format=json | jq '.[].name'

```



2. Ensure the below command's output does not contain `allUsers` or `allAuthenticatedUsers`.


```
gcloud kms keys get-iam-policy [key_name] --keyring=[key_ring_name] --location=global --format=json | jq '.bindings[].members[]'
```


**Verification**

Evidence or test output indicates that cloud KML cryptokeys are not anonymously or publicly accessible.

---

### 2.7.9 Ensure KMS Encryption Keys Are Rotated Within a Period of 90 Days
**Platform:** Google

**Rationale:** Google Cloud Key Management Service stores cryptographic keys in a hierarchical structure designed for access control management. Rotation of encryption keys reduces the exposure if a key is compromised, as data encrypted with a new key version cannot be accessed with a previous key version.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.11

**Evidence**

**From Google Cloud Console:**

1. Go to `Cryptographic Keys` in the KMS section
2. Click on the configured key ring
3. For each key, verify the `Rotation period` is set to 90 days or fewer

**From Google Cloud CLI:**

```
gcloud kms keys list --keyring=<key_ring_name> --location=<location> --format=json
```

For each key, verify the `rotationPeriod` is set to `7776000s` (90 days) or less and that `nextRotationTime` is set.

**Verification**

Evidence or test output indicates that all KMS encryption keys have a rotation period of 90 days or fewer.

## 2.8 Establish and Maintain a Secure Configuration Process

### **Description**

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### **Rationale**

"""This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."""


### **Audit**

---

### 2.8.6 Ensure That There Are Only GCP-Managed Service Account Keys for Each Service Account
**Platform:** Google

**Rationale:** User-managed service account keys increase the risk of credential exposure. GCP-managed keys are automatically rotated by Google and cannot be downloaded, reducing the attack surface.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.5

**Evidence**

**From Google Cloud Console:**

1. Go to IAM & Admin > Service Accounts
2. For each service account, click on the account and go to the Keys tab
3. Ensure no keys of type `USER_MANAGED` exist

**From Google Cloud CLI:**

```
gcloud iam service-accounts keys list --iam-account=<sa-email> --managed-by=user
```

If any keys are returned, user-managed keys exist for that service account.

**Verification**

Evidence or test output indicates that no service accounts have user-managed keys.

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.


### Audit

---

### 2.10.3 Ensure User-Managed/External Keys for Service Accounts Are Rotated Every 90 Days or Fewer
**Platform:** Google

**Rationale:** Rotating service account keys reduces the window of opportunity for a compromised key to be used. User-managed keys are not automatically rotated by GCP and must be managed manually.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.8

**Evidence**

**From Google Cloud Console:**

1. Go to `IAM & Admin` > `Service Accounts`
2. For each service account, click on the account and navigate to the `Keys` tab
3. For any keys of type `USER_MANAGED`, check the `Created` date
4. Verify no key has a creation date older than 90 days

**From Google Cloud CLI:**

```
gcloud iam service-accounts keys list --iam-account=<sa-email> --managed-by=user --format=json
```

Check the `validAfterTime` for each key. If any key was created more than 90 days ago, it should be rotated.

**Verification**

Evidence or test output indicates that all user-managed service account keys have been rotated within the last 90 days.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.


### Audit

---

### 2.11.5 Ensure That Service Account Has No Admin Privileges
**Platform:** Google

**Rationale:** Service accounts represent service-level security of the Resources (application or a VM) which can be determined by the roles assigned to it. Enrolling ServiceAccount with Admin rights gives full access to an assigned application or a VM. A ServiceAccount Access holder can perform critical actions like delete, update change settings, etc. without user intervention. For this reason, it's recommended that service accounts not have Admin rights.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.6

**Evidence**

**From Google Cloud Console**



1. Go to `IAM & admin/IAM` using `https://console.cloud.google.com/iam-admin/iam`
2. Go to the `Members`
3. Ensure that there are no `User-Managed user created service account(s)` with roles containing `*Admin` or `*admin` or role matching `Editor` or role matching `Owner`

**From Google Cloud CLI**



1. Get the policy that you want to modify, and write it to a JSON file:


```
gcloud projects get-iam-policy PROJECT_ID --format json > iam.json

```



2. The contents of the JSON file will look similar to the following. Note that `role` of members group associated with each `serviceaccount` does not contain `*Admin` or `*admin` or does not match `roles/editor` or does not match `roles/owner`.

This requirement is only applicable to `User-Managed user-created` service accounts. These accounts have the nomenclature: `SERVICE_ACCOUNT_NAME@PROJECT_ID.iam.gserviceaccount.com`. Note that some Google-managed, Google-created service accounts have the same naming format, and should be excluded (e.g., `appsdev-apps-dev-script-auth@system.gserviceaccount.com` which needs the Owner role).

**Sample Json output:**

{ "bindings": [ { "members": [ "serviceAccount:our-project-123@appspot.gserviceaccount.com", ], "role": "roles/appengine.appAdmin" }, { "members": [ "user:email1@gmail.com" ], "role": "roles/owner" }, { "members": [ "serviceAccount:our-project-123@appspot.gserviceaccount.com", "serviceAccount:123456789012-compute@developer.gserviceaccount.com" ], "role": "roles/editor" } ], "etag": "BwUjMhCsNvY=", "version": 1 }

**Verification**

Evidence or test output indicates that the service account has no admin privileges.

---

### 2.11.26 Ensure Super Admin Email Address Is Not Tied To A Single User
**Platform:** Google

**Rationale:** Using a dedicated email address for super admin accounts rather than individual user emails significantly reduces the risk of phishing attacks, as individual user accounts receive daily business emails and are high-value phishing targets, while a dedicated super admin email address not used for daily communications has minimal exposure to credential compromise. In addition, dedicated super admin accounts can enforce stronger authentication requirements such as hardware security keys and shorter session timeouts without impacting day-to-day productivity of regular user accounts. When employees leave the organization or change roles, super admin access remains continuous through the dedicated account rather than being tied to departing personnel, ensuring operational continuity. Separating super admin access from daily user activities prevents accidental misuse of elevated privileges and provides clear audit separation between routine work and administrative actions, supporting segregation of duties.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.1.1

**Evidence**

**From Google Cloud Console:**

From Google Cloud Admin Console
1. Navigate to the Google Admin console at https://admin.google.com
2. Go to Account --> Admin roles in the left navigation menu
3. Click on Super Admin role
4. Review the list of users assigned the Super Admin role
5. Verify that:
- The super admin role is assigned to a dedicated email address (e.g., gcp- superadmin@company.com, cloud-admin@company.com)
- Individual user email addresses (e.g., john.doe@company.com, jane.smith@company.com) are NOT assigned the Super Admin role directly Non-compliant examples:
- john.doe@company.com assigned Super Admin role
- jane.smith@company.com assigned Super Admin role Compliant examples:
- gcp-superadmin@company.com assigned Super Admin role
- cloud-admin@company.com assigned Super Admin role

**Verification**

Evidence confirms that Google Workspace / Cloud Identity Super Admin accounts use dedicated role-based email addresses rather than an individual's personal corporate email address.

---

### 2.11.27 Ensure Super Admin Account Is Not Used For Google Cloud Administration
**Platform:** Google

**Rationale:** Separating super admin accounts from GCP administration is critical because Super Admin privileges are irrevocable and can override almost any setting in both Workspace and GCP. If a super admin account is granted GCP permissions and compromised through phishing, an attacker gains full control over both the email domain and the entire cloud infrastructure. Identity management (super admin) and cloud resource management (GCP IAM roles) are distinct operational domains requiring different access patterns and security controls. Super admin accounts not granted GCP IAM permissions cannot be used to directly manipulate cloud resources even if compromised, limiting blast radius to identity management functions only. GCP administrators should use regular Workspace user accounts with only the specific GCP IAM roles needed for their cloud responsibilities, not super admin privileges which extend to email, calendar, and identity systems. This separation enforces least privilege and reduces the attack surface by ensuring the most powerful account type (super admin) is isolated from daily cloud operations.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.1.2

**Evidence**

**From Google Cloud Console:**

From Google Cloud Admin Console
1. Navigate to Google Admin console at https://admin.google.com
2. Go to Account → Admin roles
3. Click on Super Admin role
4. Note all user accounts assigned the Super Admin role
5. Navigate to Google Cloud Console at https://console.cloud.google.com
6. Go to IAM & Admin → IAM
7. At the organization level, click the organization dropdown at the top and select your organization
8. In the Permissions tab, review all IAM policy bindings
9. Verify that:
- None of the super admin user accounts identified in step 4 appear in the IAM permissions list
- Super admin accounts have NO IAM roles granted at organization, folder, or project levels
10. To audit at folder and project levels:
- Navigate to IAM & Admin → IAM for each folder
- Navigate to IAM & Admin → IAM for each project
- Verify super admin accounts do not appear in any IAM bindings

**Verification**

Evidence confirms that Google Workspace / Cloud Identity Super Admin accounts are not granted Google Cloud IAM roles or used for routine Google Cloud administration.

## 2.12 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit

---

### 2.12.1 Ensure that Corporate Login Credentials are Used
**Platform:** Google

**Rationale:** It is recommended fully-managed corporate Google accounts be used for increased visibility, auditing, and controlling access to Cloud Platform resources. Email accounts based outside of the user's organization, such as personal accounts, should not be used for business purposes.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.2

**Evidence**

For each Google Cloud Platform project, list the accounts that have been granted access to that project:

**From Google Cloud CLI**


```
gcloud projects get-iam-policy PROJECT_ID
```


Also list the accounts added on each folder:


```
gcloud resource-manager folders get-iam-policy FOLDER_ID
```


And list your organization's IAM policy:


```
gcloud organizations get-iam-policy ORGANIZATION_ID
```


No email accounts outside the organization domain should be granted permissions in the IAM policies. This excludes Google-owned service accounts.

**Verification**

Evidence or test output indicates that corporate login credentials are used and that no email accounts outside the organization have permissions in the IAM policies.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit

---

### 2.14.7 Ensure that Multi-Factor Authentication is 'Enabled' for All Non-Service Accounts
**Platform:** Google

**Rationale:** Multi-factor authentication requires more than one mechanism to authenticate a user. This secures user logins from attackers exploiting stolen or weak credentials.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 1.3

**Evidence**

**From Google Cloud Console**

For each Google Cloud Platform project, folder, or organization:



1. Identify non-service accounts.
2. Manually verify that multi-factor authentication for each account is set.

**Verification**

Evidence or test output indicates that MFA is enabled for all non service accounts.

# 3 Logging and Monitoring
## 3.1 Establish and Maintain Detailed Enterprise Asset Inventory

### Description

Establish and maintain an accurate, detailed, and up-to-date inventory of all enterprise assets with the potential to store or process data, to include: end-user devices (including portable and mobile), network devices, non-computing/IoT devices, and servers. Ensure the inventory records the network address (if static), hardware address, machine name, enterprise asset owner, department for each asset, and whether the asset has been approved to connect to the network. For mobile end-user devices, MDM type tools can support this process, where appropriate. This inventory includes assets connected to the infrastructure physically, virtually, remotely, and those within cloud environments. Additionally, it includes assets that are regularly connected to the enterprise’s network infrastructure, even if they are not under control of the enterprise. Review and update the inventory of all enterprise assets bi-annually, or more frequently.


### Rationale

It is necessary to first identify the systems and devices that need to be secured before taking additional steps towards achieving a suitable security baseline.


### Audit

---

### 3.1.1 Ensure Cloud Asset Inventory Is Enabled
**Platform:** Google

**Rationale:** The GCP resources and IAM policies captured by GCP Cloud Asset Inventory enables security analysis, resource change tracking, and compliance auditing.

It is recommended that GCP Cloud Asset Inventory be enabled for all GCP projects.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.14

**Evidence**

**From Google Cloud Console**

Ensure that the Cloud Asset API is enabled:



1. Go to `API & Services/Library` by visiting [https://console.cloud.google.com/apis/library](https://console.cloud.google.com/apis/library)
2. Search for `Cloud Asset API` and select the result for _Cloud Asset API_
3. Ensure that `API Enabled` is displayed.

**From Google Cloud CLI**

Ensure that the Cloud Asset API is enabled:



1. Query enabled services:


```
gcloud services list --enabled --filter=name:cloudasset.googleapis.com
```


If the API is listed, then it is enabled. If the response is `Listed 0 items` the API is not enabled.

**Verification**

Evidence or test output indicates that GCP Cloud Asset Inventory is enabled.

## 3.7 Perform Automated Operating System Patch Management

### Description

Perform operating system updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit

---

### 3.7.2 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 4.12)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 4.12 (was: Ensure the Latest Operating System Updates Are Installed On Your Virtual Machines in All Projects)

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.


### Audit

---

### 3.9.10 Ensure That Cloud Audit Logging Is Configured Properly
**Platform:** Google

**Rationale:** Cloud Audit Logging maintains two audit logs for each project, folder, and organization: Admin Activity and Data Access.



1. Admin Activity logs contain log entries for API calls or other administrative actions that modify the configuration or metadata of resources. Admin Activity audit logs are enabled for all services and cannot be configured.
2. Data Access audit logs record API calls that create, modify, or read user-provided data. These are disabled by default and should be enabled.

There are three kinds of Data Access audit log information:



* Admin read: Records operations that read metadata or configuration information. Admin Activity audit logs record writes of metadata and configuration information that cannot be disabled.
* Data read: Records operations that read user-provided data.
* Data write: Records operations that write user-provided data.

It is recommended to have an effective default audit config configured in such a way that:



1. logtype is set to DATA_READ (to log user activity tracking) and DATA_WRITES (to log changes/tampering to user data).
2. audit config is enabled for all the services supported by the Data Access audit logs feature.
3. Logs should be captured for all users, i.e., there are no exempted users in any of the audit config sections. This will ensure overriding the audit config will not contradict the requirement.


**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.1

**Evidence**

**From Google Cloud Console**



1. Go to `Audit Logs` by visiting [https://console.cloud.google.com/iam-admin/audit](https://console.cloud.google.com/iam-admin/audit).
2. Ensure that Admin Read, Data Write, and Data Read are enabled for all Google Cloud services and that no exemptions are allowed.

**From Google Cloud CLI**



1. List the Identity and Access Management (IAM) policies for the project, folder, or organization:


```
gcloud organizations get-iam-policy ORGANIZATION_ID
gcloud resource-manager folders get-iam-policy FOLDER_ID
gcloud projects get-iam-policy PROJECT_ID

```



2. Policy should have a default auditConfigs section which has the logtype set to DATA_WRITES and DATA_READ for all services. Note that projects inherit settings from folders, which in turn inherit settings from the organization. When called, projects get-iam-policy, the result shows only the policies set in the project, not the policies inherited from the parent folder or organization. Nevertheless, if the parent folder has Cloud Audit Logging enabled, the project does as well.

Sample output for default audit configs may look like this:


```
 auditConfigs:
 - auditLogConfigs:
 - logType: ADMIN_READ
 - logType: DATA_WRITE
 - logType: DATA_READ
 service: allServices

```



3. Any of the auditConfigs sections should not have parameter "exemptedMembers:" set, which will ensure that Logging is enabled for all users and no user is exempted.

**Verification**

Evidence or test output indicates that cloud audit logging is enabled comprehensively.

---

### 3.9.11 Ensure That Cloud DNS Logging Is Enabled for All VPC Networks
**Platform:** Google

**Rationale:** Security monitoring and forensics cannot depend solely on IP addresses from VPC flow logs, especially when considering the dynamic IP usage of cloud resources, HTTP virtual host routing, and other technology that can obscure the DNS name used by a client from the IP address. Monitoring of Cloud DNS logs provides visibility to DNS names requested by the clients within the VPC. These logs can be monitored for anomalous domain names, evaluated against threat intelligence, and

Note: For full capture of DNS, firewall must block egress UDP/53 (DNS) and TCP/443 (DNS over HTTPS) to prevent client from using external DNS name server for resolution.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.13

**Evidence**

**From Google Cloud CLI**



1. List all VPCs networks in a project:


```
gcloud compute networks list --format="table[box,title='All VPC Networks'](name:label='VPC Network Name')"

```



2. List all DNS policies, logging enablement, and associated VPC networks:


```
gcloud dns policies list --flatten="networks[]" --format="table[box,title='All DNS Policies By VPC Network'](name:label='Policy Name',enableLogging:label='Logging Enabled':align=center,networks.networkUrl.basename():label='VPC Network Name')"
```


Each VPC Network should be associated with a DNS policy with logging enabled.

**Verification**
 Evidence or test output indicates that cloud DNS logging is enabled for all critical VPC networks, meaning any VPC network that is used to process confidential data.

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit

---

### 3.10.1 REMOVED — Withdrawn in favor of 3.10.5

**Status:** Removed — This requirement has been withdrawn in favor of 3.10.5 (was: Ensure That Sinks Are Configured for All Log Entries, Google, CIS GCP v4.0.0 Section 2.2)

---

### 3.10.2 Ensure Log Metric Filter and Alerts Exist for Project Ownership Assignments/Changes
**Platform:** Google

**Rationale:** Project ownership has the highest level of privileges on a project. To avoid misuse of project resources, the project ownership assignment/change actions mentioned above should be monitored and alerted to concerned recipients.



* Sending project ownership invites
* Acceptance/Rejection of project ownership invite by user
* Adding `role\Owner` to a user/service-account
* Removing a user/Service account from `role\Owner`

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.5

**Evidence**

**From Google Cloud Console**

**Ensure that the prescribed log metric is present:**



1. Go to `Logging/Log-based Metrics` by visiting [https://console.cloud.google.com/logs/metrics](https://console.cloud.google.com/logs/metrics).
2. In the `User-defined Metrics` section, ensure that at least one metric `<Log_Metric_Name>` is present with filter text:


```
(protoPayload.serviceName="cloudresourcemanager.googleapis.com")
AND (ProjectOwnership OR projectOwnerInvitee)
OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE"
AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"
AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
```


**Ensure that the prescribed Alerting Policy is present:**



1. Go to `Alerting` by visiting [https://console.cloud.google.com/monitoring/alerting](https://console.cloud.google.com/monitoring/alerting).
2. Under the `Policies` section, ensure that at least one alert policy exists for the log metric above. Clicking on the policy should show that it is configured with a condition. For example, `Violates when: Any logging.googleapis.com/user/<Log Metric Name> stream` `is above a threshold of zero(0) for greater than zero(0) seconds` means that the alert will trigger for any new owner change. Verify that the chosen alerting thresholds make sense for your organization.
3. Ensure that the appropriate notifications channels have been set up.

**From Google Cloud CLI**

**Ensure that the prescribed log metric is present:**



1. List the log metrics:


```
gcloud logging metrics list --format json

```



2. Ensure that the output contains at least one metric with filter set to:


```
(protoPayload.serviceName="cloudresourcemanager.googleapis.com")
AND (ProjectOwnership OR projectOwnerInvitee)
OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE"
AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"
AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")

```



3. Note the value of the property `metricDescriptor.type` for the identified metric, in the format `logging.googleapis.com/user/<Log Metric Name>`.

**Ensure that the prescribed alerting policy is present:**



1. List the alerting policies:


```
gcloud alpha monitoring policies list --format json

```



2. Ensure that the output contains an least one alert policy where:
   * `conditions.conditionThreshold.filter` is set to `metric.type=\"logging.googleapis.com/user/<Log Metric Name>\"`
   * AND `enabled` is set to `true`

**Verification**

Evidence or test output indicates that log metric filter(s) and alert(s) exist for project ownership assignments and changes.

---

### 3.10.3 Ensure That the Log Metric Filter and Alerts Exist for Audit Configuration Changes
**Platform:** Google

**Rationale:** Admin activity and data access logs produced by cloud audit logging enable security analysis, resource change tracking, and compliance auditing.

Configuring the metric filter and alerts for audit configuration changes ensures the recommended state of audit configuration is maintained so that all activities in the project are audit-able at any point in time.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.6

**Evidence**

**From Google Cloud Console**

**Ensure the prescribed log metric is present:**



1. Go to `Logging/Logs-based Metrics` by visiting [https://console.cloud.google.com/logs/metrics](https://console.cloud.google.com/logs/metrics).
2. In the `User-defined Metrics` section, ensure that at least one metric `<Log_Metric_Name>` is present with the filter text:


```
protoPayload.methodName="SetIamPolicy" AND
protoPayload.serviceData.policyDelta.auditConfigDeltas:*
```


**Ensure that the prescribed alerting policy is present:**



1. Go to `Alerting` by visiting [https://console.cloud.google.com/monitoring/alerting](https://console.cloud.google.com/monitoring/alerting).
2. Under the `Policies` section, ensure that at least one alert policy exists for the log metric above. Clicking on the policy should show that it is configured with a condition. For example, `Violates when: Any logging.googleapis.com/user/<Log Metric Name> stream` `is above a threshold of 0 for greater than zero(0) seconds`, means that the alert will trigger for any new owner change. Verify that the chosen alerting thresholds make sense for the user's organization.
3. Ensure that appropriate notification channels have been set up.

**From Google Cloud CLI**

**Ensure that the prescribed log metric is present:**



1. List the log metrics:


```
gcloud beta logging metrics list --format json

```



2. Ensure that the output contains at least one metric with the filter set to:


```
protoPayload.methodName="SetIamPolicy" AND
protoPayload.serviceData.policyDelta.auditConfigDeltas:*

```



1. Note the value of the property `metricDescriptor.type` for the identified metric, in the format `logging.googleapis.com/user/<Log Metric Name>`.

**Ensure that the prescribed alerting policy is present:**



1. List the alerting policies:


```
gcloud alpha monitoring policies list --format json

```



2. Ensure that the output contains at least one alert policy where:
   * `conditions.conditionThreshold.filter` is set to `metric.type=\"logging.googleapis.com/user/<Log Metric Name>\"`
   * AND `enabled` is set to `true`

**Verification**

Evidence or test output indicates that log metric filter(s) and alert(s) exist for audit configuration changes.

---

### 3.10.4 Ensure That the Log Metric Filter and Alerts Exist for Custom Role Changes
**Platform:** Google

**Rationale:** Google Cloud IAM provides predefined roles that give granular access to specific Google Cloud Platform resources and prevent unwanted access to other resources. However, to cater to organization-specific needs, Cloud IAM also provides the ability to create custom roles. Project owners and administrators with the Organization Role Administrator role or the IAM Role Administrator role can create custom roles. Monitoring role creation, deletion and updating activities will help in identifying any over-privileged role at early stages.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.7

**Evidence**

**From Console:**

**Ensure that the prescribed log metric is present:**



1. Go to `Logging/Logs-based Metrics` by visiting [https://console.cloud.google.com/logs/metrics](https://console.cloud.google.com/logs/metrics).
2. In the `User-defined Metrics` section, ensure that at least one metric `<Log_Metric_Name>` is present with filter text:


```
resource.type="iam_role"
AND (protoPayload.methodName="google.iam.admin.v1.CreateRole"
OR protoPayload.methodName="google.iam.admin.v1.DeleteRole"
OR protoPayload.methodName="google.iam.admin.v1.UpdateRole")
```


**Ensure that the prescribed alerting policy is present:**



1. Go to `Alerting` by visiting [https://console.cloud.google.com/monitoring/alerting](https://console.cloud.google.com/monitoring/alerting).
2. Under the `Policies` section, ensure that at least one alert policy exists for the log metric above. Clicking on the policy should show that it is configured with a condition. For example, `Violates when: Any logging.googleapis.com/user/<Log Metric Name> stream` `is above a threshold of zero(0) for greater than zero(0) seconds` means that the alert will trigger for any new owner change. Verify that the chosen alerting thresholds make sense for the user's organization.
3. Ensure that the appropriate notifications channels have been set up.

**From Google Cloud CLI**

Ensure that the prescribed log metric is present:



1. List the log metrics:


```
gcloud logging metrics list --format json

```



2. Ensure that the output contains at least one metric with the filter set to:


```
resource.type="iam_role"
AND (protoPayload.methodName = "google.iam.admin.v1.CreateRole" OR
protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR
protoPayload.methodName="google.iam.admin.v1.UpdateRole")

```



3. Note the value of the property `metricDescriptor.type` for the identified metric, in the format `logging.googleapis.com/user/<Log Metric Name>`.

**Ensure that the prescribed alerting policy is present:**



1. List the alerting policies:


```
gcloud alpha monitoring policies list --format json

```



2. Ensure that the output contains an least one alert policy where:
   * `conditions.conditionThreshold.filter` is set to `metric.type=\"logging.googleapis.com/user/<Log Metric Name>\"`
   * AND `enabled` is set to `true`.

**Verification**

Evidence or test output indicates that log metric filter(s) and alert(s) exist for custom role changes.

---

### 3.10.5 Ensure That Audit Logs are retained for a Minimum of 90 Days
**Platform:** Google

**Rationale:** It is necesary to retain logs for a minimum time frame for security purposes (e.g., looking for evidence of exploitation given a potential vulnerability)

**External Reference:** CIS Controls v8, Section 8.10

**Evidence**

**From Console:**

1. Open the `Cloud Logging Console` at [https://console.cloud.google.com/logs](https://console.cloud.google.com/logs)
2. Select `Configure` > `Logs Storage`
3. For each log bucket that is used to store Audit Logs, open the bucket options menu and select `View bucket details`
4. Check the `Retention period` value to ensure that it is set to a value >= 90 days

**From Google Cloud CLI**

1. List logging buckets
```
gcloud logging buckets list --project=<project-id> --format="json(name)"
```
2. For each bucket used for audit logs, call the `describe` command to fetch its retention period
```
gcloud logging buckets describe <bucket-id> --project=<project-id> --location=global --format=yaml(retentionDays)
```
3. Check the `Retention period` value to ensure that it is set to a value >= 90 days
4. Repeat steps #1 and #2 for each GCP project

**Verification**

Evidence or test output indicates that buckets that store audit logs are configured with a retention period of 90 days or greater.

---

### 3.10.8 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 2.4)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.4 (was: Ensure That Retention Policies on Cloud Storage Buckets Used for Exporting Logs Are Configured Using Bucket Lock)

---

### 3.10.13 Ensure Google Workspace/Cloud Identity Data Sharing with Google Cloud is Enabled for Admin Audit Logging
**Platform:** Google

**Rationale:** Without centralized logging of identity provider events, security teams cannot easily correlate Workspace/Identity administrative changes with GCP resource changes. If a Super Admin account is compromised, the audit trail must be preserved in a secure, centralized location to prevent an attacker from deleting evidence within the Workspace console.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.2

**Evidence**

**From Google Cloud Console:**

1. Log in to the Google Admin Console as a Super Admin.
2. From the Home page, go to Account > Account settings.
3. Click on the Legal and compliance section.
4. Locate the setting titled Sharing options - Google Cloud Platform Sharing Options.
- Verify that the status is set to Enabled.

**Verification**

Evidence confirms that Google Workspace / Cloud Identity data sharing with Google Cloud is enabled so Workspace admin audit logs flow into Cloud Logging.

---

### 3.10.14 Ensure That Sinks Are Configured for All Log Entries
**Platform:** Google

**Rationale:** Log entries are held in Cloud Logging. To aggregate logs, export them to a SIEM. To keep them longer, it is recommended to set up a log sink. Exporting involves writing a filter that selects the log entries to export, and choosing a destination in Cloud Storage, BigQuery, or Cloud Pub/Sub. The filter and destination are held in an object called a sink. To ensure all log entries are exported to sinks, ensure that there is no filter configured for a sink. Sinks can be created in projects, organizations, folders, and billing accounts.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 2.3

**Evidence**

**From Google Cloud Console:**

1. Go to Logs Router by visiting https://console.cloud.google.com/logs/router.
2. For every sink, click the 3-dot button for Menu options and select View sink details.
3. Ensure there is at least one sink with an empty Inclusion filter.
4. Additionally, ensure that the resource configured as Destination exists.

**From Command Line:**

1. Ensure that a sink with an empty filter exists. List the sinks for the project, folder or organization. If sinks are configured at a folder or organization level, they do not need to be configured for each project:

```bash
gcloud logging sinks list --folder=FOLDER_ID | --organization=ORGANIZATION_ID | --
```

project=PROJECT_ID The output should list at least one sink with an empty filter.
2. Additionally, ensure that the resource configured as Destination exists. See https://cloud.google.com/sdk/gcloud/reference/beta/logging/sinks/list for more information.

**Verification**

Evidence or `gcloud logging sinks list` output confirms that at least one active Cloud Logging sink with an empty (catch-all) inclusion filter exports all log entries to a durable destination.

# 4 Networking
## 4.1 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 4.1.1 Ensure No HTTPS or SSL Proxy Load Balancers Permit SSL Policies With Weak Cipher Suites
**Platform:** Google

**Rationale:** Load balancers are used to efficiently distribute traffic across multiple servers. Both SSL proxy and HTTPS load balancers are external load balancers, meaning they distribute traffic from the Internet to a GCP network. GCP customers can configure load balancer SSL policies with a minimum TLS version (1.0, 1.1, or 1.2) that clients can use to establish a connection, along with a profile (Compatible, Modern, Restricted, or Custom) that specifies permissible cipher suites. To comply with users using outdated protocols, GCP load balancers can be configured to permit insecure cipher suites. In fact, the GCP default SSL policy uses a minimum TLS version of 1.0 and a Compatible profile, which allows the widest range of insecure cipher suites. As a result, it is easy for customers to configure a load balancer without even knowing that they are permitting outdated cipher suites.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 3.11

**Evidence**

**From Google Cloud Console**



1. See all load balancers by visiting [https://console.cloud.google.com/net-services/loadbalancing/loadBalancers/list](https://console.cloud.google.com/net-services/loadbalancing/loadBalancers/list).
2. For each load balancer for `SSL (Proxy)` or `HTTPS`, click on its name to go to the `Load balancer details` page.
3. Ensure that each target proxy entry in the `Frontend` table has an `SSL Policy` configured.
4. Click on each SSL policy to go to its `SSL policy details` page.
5. Ensure that the SSL policy satisfies one of the following conditions:
   * has a `Min TLS` set to `TLS 1.2` and `Profile` set to `Modern` profile, or
   * has `Profile` set to `Restricted`. Note that a Restricted profile effectively requires clients to use TLS 1.2 regardless of the chosen minimum TLS version, or
   * has `Profile` set to `Custom` and the following features are all disabled:


```
TLS_RSA_WITH_AES_128_GCM_SHA256
TLS_RSA_WITH_AES_256_GCM_SHA384
TLS_RSA_WITH_AES_128_CBC_SHA
TLS_RSA_WITH_AES_256_CBC_SHA
TLS_RSA_WITH_3DES_EDE_CBC_SHA
```


**From Google Cloud CLI**



1. List all TargetHttpsProxies and TargetSslProxies.


```
gcloud compute target-https-proxies list
gcloud compute target-ssl-proxies list

```



2. For each target proxy, list its properties:


```
gcloud compute target-https-proxies describe TARGET_HTTPS_PROXY_NAME
gcloud compute target-ssl-proxies describe TARGET_SSL_PROXY_NAME

```



3. Ensure that the `sslPolicy` field is present and identifies the name of the SSL policy:


```
sslPolicy: https://www.googleapis.com/compute/v1/projects/PROJECT_ID/global/sslPolicies/SSL_POLICY_NAME
```


If the `sslPolicy` field is missing from the configuration, it means that the GCP default policy is used, which is insecure.



4. Describe the SSL policy:


```
gcloud compute ssl-policies describe SSL_POLICY_NAME

```



5. Ensure that the policy satisfies one of the following conditions:
   * has `Profile` set to `Modern` and `minTlsVersion` set to `TLS_1_2`, or
   * has `Profile` set to `Restricted`, or
   * has `Profile` set to `Custom` and  `enabledFeatures` does not contain any of the following values:


```
TLS_RSA_WITH_AES_128_GCM_SHA256
TLS_RSA_WITH_AES_256_GCM_SHA384
TLS_RSA_WITH_AES_128_CBC_SHA
TLS_RSA_WITH_AES_256_CBC_SHA
TLS_RSA_WITH_3DES_EDE_CBC_SHA
```


**Verification**

Evidence or test output indicates that no HTTPS or SSL Proxy load balancers permit any of the following weak cipher suites:


```
TLS_RSA_WITH_AES_128_GCM_SHA256
TLS_RSA_WITH_AES_256_GCM_SHA384
TLS_RSA_WITH_AES_128_CBC_SHA
TLS_RSA_WITH_AES_256_CBC_SHA
TLS_RSA_WITH_3DES_EDE_CBC_SHA


---
```

## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 4.2.1 Ensure Legacy Networks Do Not Exist for Older Projects
**Platform:** Google

**Rationale:** Legacy networks have a single network IPv4 prefix range and a single gateway IP address for the whole network. The network is global in scope and spans all cloud regions. Subnetworks cannot be created in a legacy network and are unable to switch from legacy to auto or custom subnet networks. Legacy networks can have an impact for high network traffic projects and are subject to a single point of contention or failure.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 3.2

**Evidence**

**From Google Cloud CLI**

For each Google Cloud Platform project,



1. Set the project name in the Google Cloud Shell:


```
gcloud config set project <Project-ID>

```



2. List the networks configured in that project:


```
gcloud compute networks list
```


None of the listed networks should be in the `legacy` mode.

**Verification**

Evidence or test output indicates that no project contains a network having the legacy mode configuration.

---

### 4.2.2 Ensure That DNSSEC Is Enabled for Cloud DNS
**Platform:** Google
**Rationale:** Domain Name System Security Extensions (DNSSEC) adds security to the DNS protocol by enabling DNS responses to be validated. Having a trustworthy DNS that translates a domain name like www.example.com into its associated IP address is an increasingly important building block of today’s web-based applications. Attackers can hijack this process of domain/IP lookup and redirect users to a malicious site through DNS hijacking and man-in-the-middle attacks. DNSSEC helps mitigate the risk of such attacks by cryptographically signing DNS records. As a result, it prevents attackers from issuing fake DNS responses that may misdirect browsers to nefarious websites.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 3.3

**Evidence**

**From Google Cloud Console**



1. Go to `Cloud DNS` by visiting [https://console.cloud.google.com/net-services/dns/zones](https://console.cloud.google.com/net-services/dns/zones).
2. For each zone of `Type` `Public`, ensure that `DNSSEC` is set to `On`.

**From Google Cloud CLI**



1. List all the Managed Zones in a project:


```
gcloud dns managed-zones list

```



2. For each zone of `VISIBILITY` `public`, get its metadata:


```
gcloud dns managed-zones describe ZONE_NAME

```



3. Ensure that `dnssecConfig.state` property is `on`.

**Verification**

Evidence or test output indicates that DNSSEC is enabled for all managed zones having public visibility.

---

### 4.2.3 Ensure That RSASHA1 Is Not Used for the Key-Signing Key in Cloud DNS DNSSEC
**Platform:** Google

**Rationale:** Domain Name System Security Extensions (DNSSEC) algorithm numbers in this registry may be used in CERT RRs. Zonesigning (DNSSEC) and transaction security mechanisms (SIG(0) and TSIG) make use of particular subsets of these algorithms.

The algorithm used for key signing should be a recommended one and it should be strong. When enabling DNSSEC for a managed zone, or creating a managed zone with DNSSEC, the user can select the DNSSEC signing algorithms and the denial-of-existence type. Changing the DNSSEC settings is only effective for a managed zone if DNSSEC is not already enabled. If there is a need to change the settings for a managed zone where it has been enabled, turn DNSSEC off and then re-enable it with different settings.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 3.4

**Evidence**

**From Google Cloud CLI**

Ensure the property algorithm for keyType keySigning is not using `RSASHA1`.

gcloud dns managed-zones describe ZONENAME --format="json(dnsName,dnssecConfig.state,dnssecConfig.defaultKeySpecs)"

**Verification**

Evidence or test output indicates that RSASHA1 is not used for the key-signing key in Cloud DNS DNSSEC

---

### 4.2.4 Ensure That RSASHA1 Is Not Used for the Zone-Signing Key in Cloud DNS DNSSEC
**Platform:** Google

**Rationale:** DNSSEC algorithm numbers in this registry may be used in CERT RRs. Zone signing (DNSSEC) and transaction security mechanisms (SIG(0) and TSIG) make use of particular subsets of these algorithms.

The algorithm used for key signing should be a recommended one and it should be strong. When enabling DNSSEC for a managed zone, or creating a managed zone with DNSSEC, the DNSSEC signing algorithms and the denial-of-existence type can be selected. Changing the DNSSEC settings is only effective for a managed zone if DNSSEC is not already enabled. If the need exists to change the settings for a managed zone where it has been enabled, turn DNSSEC off and then re-enable it with different settings.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 3.5

**Evidence**

**From Google Cloud CLI**

Ensure the property algorithm for keyType zone signing is not using RSASHA1.


```
gcloud dns managed-zones describe --format="json(dnsName,dnssecConfig.state,dnssecConfig.defaultKeySpecs)"
```


**Verification**

Evidence or test output indicates that RSASHA1 is not used for the zone-signing key in Cloud DNS DNSSEC

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 4.3.3 REMOVED — Reclassified to Level 2 in CIS v4.0.0

**Status:** Removed — This requirement (Ensure That SSH Access Is Restricted From the Internet) was reclassified from Level 1 to Level 2 in CIS Google Cloud Platform Foundation Benchmark v4.0.0 (Section 3.6).

---

### 4.3.4 REMOVED — Reclassified to Level 2 in CIS v4.0.0

**Status:** Removed — This requirement (Ensure That RDP Access Is Restricted From the Internet) was reclassified from Level 1 to Level 2 in CIS Google Cloud Platform Foundation Benchmark v4.0.0 (Section 3.7).

# 5 Storage
## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 5.5.3 Ensure That Cloud Storage Bucket Is Not Anonymously or Publicly Accessible
**Platform:** Google

**Rationale:** Allowing anonymous or public access grants permissions to anyone to access bucket content. Such access might not be desired if you are storing any confidential data. Hence, ensure that anonymous or public access to a bucket is not allowed.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 5.1

**Evidence**

**From Google Cloud Console**



1. Go to `Storage browser` by visiting [https://console.cloud.google.com/storage/browser](https://console.cloud.google.com/storage/browser).
2. Click on each bucket name to go to its `Bucket details` page.
3. Click on the `Permissions` tab.
4. Ensure that `allUsers` and `allAuthenticatedUsers` are not in the `Members` list.

**From Google Cloud CLI**



1. List all buckets in a project


```
gsutil ls

```



2. Check the IAM Policy for each bucket:


```
gsutil iam get gs://BUCKET_NAME
```


No role should contain `allUsers` and/or `allAuthenticatedUsers` as a member.

**Using Rest API**



3. List all buckets in a project


```
Get https://www.googleapis.com/storage/v1/b?project=<ProjectName>

```



4. Check the IAM Policy for each bucket


```
GET https://www.googleapis.com/storage/v1/b/<bucketName>/iam
```


No role should contain `allUsers` and/or `allAuthenticatedUsers` as a member.

**Verification**

Evidence or test output indicates that all cloud storage buckets are configured to block anonymous or public access.

---

### 5.5.4 Ensure That BigQuery Datasets Are Not Anonymously or Publicly Accessible
**Platform:** Google

**Rationale:** Granting permissions to `allUsers` or `allAuthenticatedUsers` on BigQuery datasets provides access to anyone on the internet or any authenticated GCP user. Access to datasets should be granted on a per-user or per-group basis to ensure proper access control.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 7.1

**Evidence**

**From Google Cloud Console:**

1. Go to `BigQuery` in the Cloud Console
2. Select a dataset and click `Sharing` > `Permissions`
3. Ensure no principal is set to `allUsers` or `allAuthenticatedUsers`

**From Google Cloud CLI:**

```
bq show --format=prettyjson <project_id>:<dataset_name>
```

Review the `access` section. Ensure no entry contains `"specialGroup": "projectWriters"`, `"specialGroup": "allAuthenticatedUsers"`, or `"iamMember": "allUsers"`.

**Verification**

Evidence or test output indicates that no BigQuery datasets are anonymously or publicly accessible.

## 5.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."


### Audit

---

### 5.5.6 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 5.2)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 5.2 (was: Ensure That Cloud Storage Buckets Have Uniform Bucket-Level Access Enabled)

# 6 Database Services
## 6.1 Use Standard Hardening Configuration Templates for Application Infrastructure

### Description

Use standard, industry-recommended hardening configuration templates for application infrastructure components. This includes underlying servers, databases, and web servers, and applies to cloud containers, Platform as a Service (PaaS) components, and SaaS components. Do not allow in-house developed software to weaken configuration hardening.


### Rationale

Industry-recommended hardening configuration templates reduce the attack surface area of your system and reduce the risk of configuration errors that could lead to a security incident.


### Audit

---

### 6.1.1 Ensure That the ‘Local_infile’ Database Flag for a Cloud SQL MySQL Instance Is Set to ‘Off’
**Platform:** Google

**Rationale:** The `local_infile` flag controls the server-side LOCAL capability for LOAD DATA statements. Depending on the `local_infile` setting, the server refuses or permits local data loading by clients that have LOCAL enabled on the client side.

To explicitly cause the server to refuse LOAD DATA LOCAL statements (regardless of how client programs and libraries are configured at build time or runtime), start mysqld with local_infile disabled. local_infile can also be set at runtime.

Due to security issues associated with the `local_infile` flag, it is recommended to disable it. This requirement is applicable to MySQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.1.3

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `local_infile` that has been set is listed under the `Database flags` section.

**From Google Cloud CLI**



1. List all Cloud SQL database instances:


```
gcloud sql instances list

```



2. Ensure the below command returns `off` for every Cloud SQL MySQL database instance.


```
gcloud sql instances describe INSTANCE_NAME --format=json | jq '.settings.databaseFlags[] | select(.name=="local_infile")|.value'
```


**Verification**

Evidence or test output indicates that Cloud SQL MySQL instance(s) have the Local_infile database flag set to off.

## 6.2 Allowlist Authorized Scripts

### Description

Use technical controls, such as digital signatures and version control, to ensure that only authorized scripts, such as specific .ps1, .py, etc., files, are allowed to execute. Block unauthorized scripts from executing. Reassess bi-annually, or more frequently.


### Rationale

Unauthorized scripts can be used by malicious users to take over a system or take other destructive actions.


### Audit

---

### 6.2.1 Ensure 'external scripts enabled' database flag for Cloud SQL SQL Server instance is set to 'off'
**Platform:** Google

**Rationale:** `external scripts enabled` allows the execution of scripts with certain remote language extensions. This property is OFF by default. When Advanced Analytics Services is installed, setup can optionally set this property to true. As the External Scripts Enabled feature allows scripts external to SQL such as files located in an R library to be executed, which could adversely affect the security of the system, hence this should be disabled. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.1

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `external scripts enabled` is disabled under the `Database flags` section.

**From Google Cloud CLI**



1. Ensure the below command returns `off` for every Cloud SQL SQL Server database instance


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="external scripts enabled")|.value'
```


**Verification**

Evidence or test output indicates that Cloud SQL MySQL instance(s) have the external scripts enabled database flag set to off.

## 6.3 Encrypt Confidential Data in Transit

### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit

---

### 6.3.4 Ensure That the Cloud SQL Database Instance Requires All Incoming Connections To Use SSL
**Platform:** Google

**Rationale:** SQL database connections if successfully trapped (MITM); can reveal confidential data like credentials, database queries, query outputs etc. For security, it is recommended to always use SSL encryption when connecting to your instance. This requirement is applicable for Postgresql, MySql generation 1, MySql generation 2 and SQL Server 2017 instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.4

**Evidence**

**From Google Cloud Console**



1. Go to [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Click on an instance name to see its configuration overview.
3. In the left-side panel, select `Connections`.
4. In the `SSL connections` section, ensure that `Only secured connections are allowed to connect to this instance.`.

**From Google Cloud CLI**



1. Get the detailed configuration for every SQL database instance using the following command:


```
gcloud sql instances list --format=json
```


Ensure that section `settings: ipConfiguration` has the parameter `requireSsl` set to `true`.

**Verification**

Evidence or test output indicates that Cloud SQL database instance(s) are configured to require all incoming connections to use SSL.

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 6.5.3 Ensure That Cloud SQL Database Instances Do Not Implicitly Whitelist All Public IP Addresses
**Platform:** Google

**Rationale:** To minimize attack surface on a Database server instance, only trusted/known and required IP(s) should be white-listed to connect to it.

An authorized network should not have IPs/networks configured to `0.0.0.0/0` which will allow access to the instance from anywhere in the world. Note that authorized networks apply only to instances with public IPs.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.5

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Click the instance name to open its `Instance details` page.
3. Under the `Configuration` section click `Edit configurations`
4. Under `Configuration options` expand the `Connectivity` section.
5. Ensure that no authorized network is configured to allow `0.0.0.0/0`.

**From Google Cloud CLI**



1. Get detailed configuration for every Cloud SQL database instance.


```
gcloud sql instances list --format=json
```


Ensure that the section `settings: ipConfiguration : authorizedNetworks` does not have any parameter `value` containing `0.0.0.0/0`.

**Verification**

Evidence or test output indicates that no Cloud SQL Database instances allow ingress from the unrestricted internet.

---

### 6.5.4 Ensure ‘Skip_show_database’ Database Flag for Cloud SQL MySQL Instance Is Set to ‘On’
**Platform:** Google

**Rationale:** 'skip_show_database' database flag prevents people from using the SHOW DATABASES statement if they do not have the SHOW DATABASES privilege. This can improve security if you have concerns about users being able to see databases belonging to other users. Its effect depends on the SHOW DATABASES privilege: If the variable value is ON, the SHOW DATABASES statement is permitted only to users who have the SHOW DATABASES privilege, and the statement displays all database names. If the value is OFF, SHOW DATABASES is permitted to all users, but displays the names of only those databases for which the user has the SHOW DATABASES or other privilege. This requirement is applicable to Mysql database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.1.2

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `skip_show_database` that has been set is listed under the `Database flags` section.

**From Google Cloud CLI**



1. List all Cloud SQL database Instances


```
gcloud sql instances list

```



2. Ensure the below command returns `on` for every Cloud SQL Mysql database instance


```
gcloud sql instances describe INSTANCE_NAME --format=json | jq '.settings.databaseFlags[] | select(.name=="skip_show_database")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL MySQL instance(s) have the Skip_show_database database flag set to on.

---

### 6.5.5 Ensure that the 'cross db ownership chaining' database flag for Cloud SQL SQL Server instance is set to 'off'
**Platform:** Google

**Rationale:** Use the `cross db ownership` for chaining option to configure cross-database ownership chaining for an instance of Microsoft SQL Server. This server option allows you to control cross-database ownership chaining at the database level or to allow cross-database ownership chaining for all databases. Enabling `cross db ownership` is not recommended unless all of the databases hosted by the instance of SQL Server must participate in cross-database ownership chaining and you are aware of the security implications of this setting. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.2

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console.
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `cross db ownership chaining` that has been set is listed under the `Database flags` section.

**From Google Cloud CLI**



1. Ensure the below command returns `off` for every Cloud SQL SQL Server database instance:


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="cross db ownership chaining")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL SQL Server instance(s) have the cross db ownership chaining database flag set to off.

---

### 6.5.6 Ensure that the 'contained database authentication' database flag for Cloud SQL on the SQL Server instance is set to 'off'
**Platform:** Google

**Rationale:** A contained database includes all database settings and metadata required to define the database and has no configuration dependencies on the instance of the Database Engine where the database is installed. Users can connect to the database without authenticating a login at the Database Engine level. Isolating the database from the Database Engine makes it possible to easily move the database to another instance of SQL Server. Contained databases have some unique threats that should be understood and mitigated by SQL Server Database Engine administrators. Most of the threats are related to the USER WITH PASSWORD authentication process, which moves the authentication boundary from the Database Engine level to the database level, hence this is recommended to disable this flag. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.7

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Under the `Database flags` section, if the database flag `contained database authentication` is present, then ensure that it is not set to `on`.

**From Google Cloud CLI**



1. Ensure the below command doesn't return `on` for any Cloud SQL SQL Server database instance.


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="contained database authentication")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL SQL Server instance(s) have the contained database authentication database flag set to off.

## 6.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 6.6.1 Ensure 'user options' database flag for Cloud SQL SQL Server instance is not configured
**Platform:** Google

**Rationale:** The `user options` option specifies global defaults for all users. A list of default query processing options is established for the duration of a user's work session. The user options option allows you to change the default values of the SET options (if the server's default settings are not appropriate).

A user can override these defaults by using the SET statement. You can configure user options dynamically for new logins. After you change the setting of user options, new login sessions use the new setting; current login sessions are not affected. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.4

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `user options` containing any configuration values is not listed under the `Database flags` section.

**From Google Cloud CLI**



1. Ensure the below command returns empty result for every Cloud SQL SQL Server database instance


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="user options")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL SQL Server instance(s) do not have the user options database flag configured.

---

### 6.6.2 Ensure '3625 (trace flag)' database flag for all Cloud SQL Server instances is set to 'on'
**Platform:** Google

**Rationale:** Microsoft SQL Trace Flags are frequently used to diagnose performance issues or to debug stored procedures or complex computer systems, but they may also be recommended by Microsoft Support to address behavior that is negatively impacting a specific workload. All documented trace flags and those recommended by Microsoft Support are fully supported in a production environment when used as directed. `3625(trace log)` Limits the amount of information returned to users who are not members of the sysadmin fixed server role, by masking the parameters of some error messages using '******'. Setting this in a Google Cloud flag for the instance allows for security through obscurity and prevents the disclosure of sensitive information, hence it is recommended to set this flag globally to on to prevent the flag having been left off, or changed by bad actors. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.6

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `3625` that has been set is listed under the `Database flags` section.

**From Google Cloud CLI**



1. Ensure the below command returns `on` for every Cloud SQL SQL Server database instance


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="3625")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL SQL Server instance(s) have the 3625 (trace flag) database flag configured on.

---

### 6.6.3 Ensure 'User Connections' Database Flag for Cloud SQL SQL Server Instance Is Set to a Non-limiting Value
**Platform:** Google

**Rationale:** The `user connections` option specifies the maximum number of simultaneous user connections allowed on a SQL Server instance. Setting this to 0 (the default) means the maximum number of user connections is determined automatically. Explicitly setting a non-zero value could inadvertently limit legitimate connections to the database.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.3

**Evidence**

**From Google Cloud Console:**

1. Go to `SQL` in the Cloud Console
2. Select the SQL Server instance
3. Navigate to `Flags` section
4. Ensure the `user connections` flag is set to `0` or is not configured (default)

**From Google Cloud CLI:**

```
gcloud sql instances describe <instance_name> --format=json
```

Review `settings.databaseFlags`. If a flag with name `user connections` exists, verify its value is `0`.

**Verification**

Evidence or test output indicates that the `user connections` flag is set to a non-limiting value (0 or default) for all Cloud SQL SQL Server instances.

---

### 6.6.5 Ensure Cloud SQL Database Instances Have Deletion Protection Enabled
**Platform:** Google

**Rationale:** Cloud SQL instances without deletion protection can be permanently deleted with a single API call or console action, allowing compromised credentials, operational errors, or malicious insiders to cause catastrophic data loss. Deletion protection provides a critical safeguard against inadvertent or malicious deletion of production databases. By requiring deliberate action to disable deletion protection before an instance can be deleted, organizations mitigate risks associated with accidental data deletion and enhance the overall resilience of their data storage platform. This control is particularly important for production workloads where data loss could result in significant business disruption, regulatory compliance violations, and reputational damage.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.9

**Evidence**

**From Command Line:**

1. List all Cloud SQL database instances to identify those without deletion protection:

```bash
gcloud sql instances list --format="table(name,settings.deletionProtectionEnabled)"
```

2. For each instance, verify deletion protection is enabled:

```bash
gcloud sql instances describe <INSTANCE_NAME> \
--format="value(settings.deletionProtectionEnabled)"
```

The command should return True. If it returns False or empty, deletion protection is not enabled.

**Verification**

Evidence or `gcloud sql instances describe` output confirms that `deletionProtectionEnabled` is set to `true` on all in-scope Cloud SQL instances.

## 6.8 Securely Manage Enterprise Assets and Software

### Description

Securely manage enterprise assets and software. Example implementations include managing configuration through version-controlled-infrastructure-as-code and accessing administrative interfaces over secure network protocols, such as Secure Shell (SSH) and Hypertext Transfer Protocol Secure (HTTPS). Do not use insecure management protocols, such as Telnet (Teletype Network) and HTTP, unless operationally essential.


### Rationale

Secure management of assets and software guards against malicious users from being able to observe administrative communications with remote servers, possibly leading to compromise of that server, or from making configuration changes to introduce a security vulnerability into the server.


### Audit

---

### 6.8.1 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.7)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.7 (was: Ensure Instance IP assignment is set to private)

## 6.9 Manage Default Accounts on Enterprise Assets and Software

### Description

Manage default accounts on enterprise assets and software, such as root, administrator, and other pre-configured vendor accounts. Example implementations can include: disabling default accounts or making them unusable.


### Rationale

Products typically ship with insecure defaults that, if not configured securely, can be used by malicious users to take over a system.


### Audit

---

### 6.9.1 Ensure That a MySQL Database Instance Does Not Allow Anyone To Connect With Administrative Privileges
**Platform:** Google

**Rationale:** At the time of MySQL Instance creation, not providing an administrative password allows anyone to connect to the SQL database instance with administrative privileges. The root password should be set to ensure only authorized users have these privileges.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.1.1

**Evidence**

**From Google Cloud CLI**



1. List All SQL database instances of type MySQL:


```
gcloud sql instances list --filter='DATABASE_VERSION:MYSQL* --project <project_id> --format="(NAME,PRIMARY_ADDRESS)"'

```



2. For every MySQL instance try to connect using the `PRIMARY_ADDRESS`, if available:


```
mysql -u root -h <mysql_instance_ip_address>
```


The command should return either an error message or a password prompt.

Sample Error message:


```
ERROR 1045 (28000): Access denied for user 'root'@'<Instance_IP>' (using password: NO)
```


If a command produces the `mysql>` prompt, the MySQL instance allows anyone to connect with administrative privileges without needing a password.

**Note:** The `No Password` setting is exposed only at the time of MySQL instance creation. Once the instance is created, the Google Cloud Platform Console does not expose the set to confirm whether a password for an administrative user is set to a MySQL instance.

**Verification**

Evidence or test output indicates that all MySQL instances are configured to prevent anyone from connecting with administrative privileges without needing a password.

## 6.10 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software

### Description

Uninstall or disable unnecessary services on enterprise assets and software, such as an unused file sharing service, web application module, or service function.


### Rationale

Uninstalling and disabling unnecessary services reduces the target area of your systems.


### Audit

---

### 6.10.1 Ensure 'remote access' database flag for Cloud SQL SQL Server instance is set to 'off'
**Platform:** Google

**Rationale:** The `remote access` option controls the execution of stored procedures from local or remote servers on which instances of SQL Server are running. The default value for this option is 1. This grants permission to run local stored procedures from remote servers or remote stored procedures from the local server. To prevent local stored procedures from being run from a remote server or remote stored procedures from being run on the local server, this must be disabled. The Remote Access option controls the execution of local stored procedures on remote servers or remote stored procedures on local servers. 'Remote access' functionality can be abused to launch a Denial-of-Service (DoS) attack on remote servers by off-loading query processing to a target, hence this should be disabled. This requirement is applicable to SQL Server database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.3.5

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Ensure the database flag `remote access` that has been set is listed under the `Database flags` section.

**From Google Cloud CLI**



1. Ensure the below command returns `off` for every Cloud SQL SQL Server database instance


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="remote access")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL SQL Server instance(s) have the `remote access` database flag configured to off.

## 6.11 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.

### Audit

---

### 6.11.2 Ensure Cloud SQL Database Instances Have IAM Database Authentication Enabled
**Platform:** Google

**Rationale:** IAM database authentication eliminates static database passwords by using short-lived IAM tokens for database access. This provides automatic credential rotation, centralized access control through Cloud IAM, and immediate revocation capabilities without password distribution across applications. Database access is correlated with GCP IAM principals in Cloud Logging, enabling better audit trails and attribution of database queries to specific service accounts or users. This recommendation is applicable to Cloud SQL for PostgreSQL and MySQL instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.6

**Evidence**

**From Command Line:**

1. List all Cloud SQL instances:

```bash
gcloud sql instances list
```

2. For every PostgreSQL instance, verify the IAM authentication flag is enabled:

```bash
gcloud sql instances describe stormsql --format="json" | jq
'.settings.databaseFlags[] | select(.name=="cloudsql.iam_authentication")'
```

The command should return: { "name": "cloudsql.iam_authentication", "value": "on" } If the command returns no output, the flag is not set.
3. For every MySQL instance, verify the IAM authentication flag is enabled:

```bash
gcloud sql instances describe <INSTANCE_NAME> --format="json" | jq
'.settings.databaseFlags[] | select(.name=="cloudsql_iam_authentication")'
```

The command should return: { "name": "cloudsql_iam_authentication", "value": "on" } If the command returns no output, the flag is not set.

**Verification**

Evidence or `gcloud sql instances describe` output confirms that IAM database authentication (`cloudsql_iam_authentication`) is enabled on all supported in-scope Cloud SQL instances.

## 6.12 Perform Automated Application Patch Management

### Description

Perform application updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit

---

### 6.12.2 Ensure That Cloud SQL Database Instances Are Configured With Automated Backups
**Platform:** Google

**Rationale:** Automated backups help ensure that database instances can be restored in the event of data loss, corruption, or other incidents. Regular automated backups are a fundamental part of a disaster recovery strategy.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.8

**Evidence**

**From Google Cloud Console:**

1. Go to `SQL` in the Cloud Console
2. Select each Cloud SQL instance
3. Navigate to `Backups` section
4. Ensure `Automated backups` is set to `Enabled`

**From Google Cloud CLI:**

```
gcloud sql instances list --format=json
```

For each instance, check `settings.backupConfiguration.enabled` is `true`.

**Verification**

Evidence or test output indicates that all Cloud SQL database instances have automated backups enabled.

## 6.15 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit

---

### 6.15.2 Ensure That the ‘Log_connections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’
**Platform:** Google

**Rationale:** PostgreSQL does not log attempted connections by default. Enabling the `log_connections` setting will create log entries for each attempted connection as well as successful completion of client authentication which can be useful in troubleshooting issues and to determine any unusual connection attempts to the server. This requirement is applicable to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.2

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page.
3. Go to the `Configuration` card.
4. Under `Database flags`, check the value of `log_connections` flag to determine if it is configured as expected.

**From Google Cloud CLI**



1. Ensure the below command returns `on` for every Cloud SQL PostgreSQL database instance:


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="log_connections")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `log_connections` database flag configured to on.

---

### 6.15.3 Ensure That the ‘Log_disconnections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’
**Platform:** Google

**Rationale:** PostgreSQL does not log session details such as duration and session end by default. Enabling the `log_disconnections` setting will create log entries at the end of each session which can be useful in troubleshooting issues and determine any unusual activity across a time period. The `log_disconnections` and `log_connections` work hand in hand and generally, the pair would be enabled/disabled together. This requirement is applicable to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.3

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Go to the `Configuration` card.
4. Under `Database flags`, check the value of `log_disconnections` flag is configured as expected.

**From Google Cloud CLI**



1. Ensure the below command returns `on` for every Cloud SQL PostgreSQL database instance:


```
gcloud sql instances list --format=json | jq '.[].settings.databaseFlags[] | select(.name=="log_disconnections")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `log_disconnections` database flag configured to on.

---

### 6.15.4 Ensure that the ‘Log_min_messages’ Flag for a Cloud SQL PostgreSQL Instance is set at minimum to 'Warning'
**Platform:** Google

**Rationale:** Auditing helps in troubleshooting operational problems and also permits forensic analysis. If `log_min_messages` is not set to the correct value, messages may not be classified as error messages appropriately. An organization will need to decide their own threshold for logging `log_min_messages` flag.

This requirement is applicable to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.5

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page.
3. Go to the `Configuration` card.
4. Under `Database flags`, check the value of `log_min_messages` flag is in accordance with the organization's logging policy.

**From Google Cloud CLI**



1. Use the below command for every Cloud SQL PostgreSQL database instance to verify that the value of `log_min_messages` is in accordance with the organization's logging policy.


```
gcloud sql instances list --format=json | jq '.settings.databaseFlags[] | select(.name=="log_min_messages")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `log_min_messages` database flag set at the level of Warning (or more verbose).

---

### 6.15.5 Ensure ‘Log_min_error_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘Error’ or Stricter
**Platform:** Google

**Rationale:** Auditing helps in troubleshooting operational problems and also permits forensic analysis. If `log_min_error_statement` is not set to the correct value, messages may not be classified as error messages appropriately. Considering general log messages as error messages would make it difficult to find actual errors and considering only stricter severity levels as error messages may skip actual errors to log their SQL statements. The `log_min_error_statement` flag should be set to `ERROR` or stricter. This requirement is applicable to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.6

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page
3. Go to `Configuration` card
4. Under `Database flags`, check the value of `log_min_error_statement` flag is configured as to `ERROR` or stricter.

**From Google Cloud CLI**



1. Use the below command for every Cloud SQL PostgreSQL database instance to verify the value of `log_min_error_statement` is set to `ERROR` or stricter.


```
gcloud sql instances list --format=json | jq '.[].settings.databaseFlags[] | select(.name=="log_min_error_statement")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `log_min_error_statement` database flag set to Error or stricter.

---

### 6.15.6 Ensure That the ‘Log_min_duration_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘-1′ (Disabled)
**Platform:** Google

**Rationale:** Logging SQL statements may include sensitive information that should not be recorded in logs. This requirement is applicable to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.7

**Evidence**

**From Google Cloud Console**



1. Go to the Cloud SQL Instances page in the Google Cloud Console by visiting [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Instance Overview` page.
3. Go to the `Configuration` card.
4. Under `Database flags`, check that the value of `log_min_duration_statement` flag is set to `-1`.

**From Google Cloud CLI**



1. Use the below command for every Cloud SQL PostgreSQL database instance to verify the value of `log_min_duration_statement` is set to `-1`.


```
gcloud sql instances list --format=json| jq '.settings.databaseFlags[] | select(.name=="log_min_duration_statement")|.value'
```


**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `log_min_duration_statement` database flag set to -1 (Disabled).

---

### 6.15.7 Ensure That 'cloudsql.enable_pgaudit' Database Flag for each Cloud Sql Postgresql Instance Is Set to 'on' For Centralized Logging
**Platform:** Google

**Rationale:** As numerous other requirements in this section consist of turning on flags for logging purposes, your organization will need a way to manage these logs. You may have a solution already in place. If you do not, consider installing and enabling the open source pgaudit extension within PostgreSQL and enabling its corresponding flag of `cloudsql.enable_pgaudit`. This flag and installing the extension enables database auditing in PostgreSQL through the open-source pgAudit extension. This extension provides detailed session and object logging to comply with government, financial, & ISO standards and provides auditing capabilities to mitigate threats by monitoring security events on the instance. Enabling the flag and settings later in this requirement will send these logs to Google Logs Explorer so that you can access them in a central location. This requirement is applicable only to PostgreSQL database instances.

**External Reference:** CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.8

**Evidence**

**Determining if the pgAudit Flag is set to 'on'**

**From Google Cloud Console**



1. Go to [https://console.cloud.google.com/sql/instances](https://console.cloud.google.com/sql/instances).
2. Select the instance to open its `Overview` page.
3. Click `Edit`.
4. Scroll down and expand `Flags`.
5. Ensure that `cloudsql.enable_pgaudit` flag is set to `on`.

**From Google Cloud CLI**

Run the command by providing `<INSTANCE_NAME>`. Ensure the value of the flag is `on`.


```
gcloud sql instances describe <INSTANCE_NAME> --format="json" | jq '.settings|.|.databaseFlags[]|select(.name=="cloudsql.enable_pgaudit")|.value'
```


**Determine if the pgAudit extension is installed**



1. Connect to the server running PostgreSQL or through a SQL client of your choice.
2. Via command line open the PostgreSQL shell by typing `psql`
3. Run the following command


```
SELECT *
FROM pg_extension;

```



1. If pgAudit is in this list. If so, it is installed.

**Determine if Data Access Audit logs are enabled for your project and have sufficient privileges**



1. From the homepage open the hamburger menu in the top left.
2. Scroll down to `IAM & Admin`and hover over it.
3. In the menu that opens up, select `Audit Logs`
4. In the middle of the page, in the search box next to `filter` search for `Cloud Composer API`
5. Select it, and ensure that both 'Admin Read' and 'Data Read' are checked.

**Determine if logs are being sent to Logs Explorer**



1. From the Google Console home page, open the hamburger menu in the top left.
2. In the menu that pops open, scroll down to Logs Explorer under Operations.
3. In the query box, paste the following and search


```
resource.type="cloudsql_database"
logName="projects/<your-project-name>/logs/cloudaudit.googleapis.com%2Fdata_access"
protoPayload.request.@type="type.googleapis.com/google.cloud.sql.audit.v1.PgAuditEntry"

```



4. If it returns any log sources, they are correctly set up.

**Verification**

Evidence or test output indicates that all Cloud SQL PostgreSQL instance(s) have the `cloudsql.enable_pgaudit` database flag set to `on` for centralized logging.

---

### 6.15.11 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.2.1)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.1 (was: Ensure 'Log_error_verbosity' Database Flag for Cloud SQL PostgreSQL Instance Is Set to 'DEFAULT' or Stricter)

---

### 6.15.12 REMOVED — Reclassified to Level 2 in CIS GCP Foundation v5.0.1 (Section 6.2.4)

**Status:** Removed — Reclassified to Level 2 in CIS Google Cloud Platform Foundation Benchmark v5.0.1, Section 6.2.4 (was: Ensure 'Log_statement' Database Flag for Cloud SQL PostgreSQL Instance Is Set Appropriately)

