# App Defense Alliance Cloud Profile
## Specification
Version 2.1.1 - 2026-06-03

> **Version history** is maintained via [GitHub Releases](https://github.com/appdefensealliance/ASA-WG/releases) and [`CHANGELOG.md`](../CHANGELOG.md).


# Contributors
The App Defense Alliance Application Security Assessment Working Group (ASA WG) would like to thank the following individuals for their contributions to this specification.

### Application Security Assessment Working Group Leads
* Alex Duff (Meta) - ASA WG Chair
* Brooke Davis (Google) - ASA WG Vice Chair

### Cloud Profile Leads
* Alex Duff (Meta)
* Brad Ree (Google)

### Abbreviated Terms
| Abbreviation | Full Term |
| --- | ----- |
| MFA | Multi-Factor Authentication|
| TLS | Transport Layer Security|
| OpenSSH | Open Secure Shell|
| IAM | Identity and Access Management|
| MDM | Mobile Device Management|
| SSO | Single Sign-On|
| SCAP | Security Content Automation Protocol|
| CIS | Center for Internet Security|

### Contributors
* Alex Duff  (Meta)
* Andrew Kiggins
* Anushree Shetty  (KPMG)
* Artur Gartvikh
* Bhairavi Mehta (TAC Security)
* Brad Ree (Google)
* Chris Schneider (Zimperium)
* Christopher Estrada (NCC Group)
* Cody Martin (Leviathan Security)
* Gianluca Braga (Zimperium)
* Joel Scambray (NCC Group)
* Jorge Wallace (Dekra)
* José María Santos López
* Juan Manuel Martinez Hernandez
* Julia McLaughlin (Google)
* Mamachan Anish (KPMG)
* Mark Stribling (Leviathan Security)
* Mateo Morales Amador
* Michael Whiteman (Meta)
* Nazariy Haliley (Bishop Fox)
* noelle murata (Leviathan Security)
* Pamela Dingle  (Microsoft)
* Rene Guerra (Schellman)
* Rennie deGraaf (NCC Group)
* Richard Harris  (NCC Group)
* Rupesh Nair (Net Sentries)
* Ryan Nakamoto (Meta)
* Sebastian Porst
* Shad Malloy
* Tim Bolton (Meta)
* Tony Balkan (Microsoft)
* Viktor Sytnik (Leviathan Security)

# Table of Contents


1 [Compute](#1-compute)

1.1 [Establish and Maintain a Software Inventory](#11-establish-and-maintain-a-software-inventory)

1.2 [Ensure Authorized Software is Currently Supported](#12-ensure-authorized-software-is-currently-supported)

1.3 [Encrypt Confidential Data in Transit](#13-encrypt-confidential-data-in-transit)

1.4 [Encrypt Confidential Data at Rest](#14-encrypt-confidential-data-at-rest)

1.5 [Implement and Manage a Firewall on Servers](#15-implement-and-manage-a-firewall-on-servers)

1.6 [Manage Default Accounts on Enterprise Assets and Software](#16-manage-default-accounts-on-enterprise-assets-and-software)

1.7 [Uninstall or Disable Unnecessary Services on Enterprise Assets and Software](#17-uninstall-or-disable-unnecessary-services-on-enterprise-assets-and-software)

1.8 [Centralize Account Management](#18-centralize-account-management)

2 [Identity and Access Management](#2-identity-and-access-management)

2.1 [Establish and Maintain a Data Recovery Process](#21-establish-and-maintain-a-data-recovery-process)

2.2 [Designate Personnel to Manage Incident Handling](#22-designate-personnel-to-manage-incident-handling)

2.3 [Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

2.4 [Address Unauthorized Software](#24-address-unauthorized-software)

2.5 [Establish and Maintain a Data Management Process](#25-establish-and-maintain-a-data-management-process)

2.6 [Encrypt Confidential Data at Rest](#26-encrypt-confidential-data-at-rest)

2.7 [Configure Data Access Control Lists](#27-configure-data-access-control-lists)

2.8 [Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

2.9 [Use Unique Passwords](#29-use-unique-passwords)

2.10 [Disable Dormant Accounts](#210-disable-dormant-accounts)

2.11 [Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

2.12 [Centralize Account Management](#212-centralize-account-management)

2.13 [Establish an Access Revoking Process](#213-establish-an-access-revoking-process)

2.14 [Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

2.15 [Require MFA for Remote Network Access](#215-require-mfa-for-remote-network-access)

2.16 [Require MFA for Administrative Access](#216-require-mfa-for-administrative-access)

2.17 [Centralize Access Control](#217-centralize-access-control)

2.18 [Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

3 [Logging and Monitoring](#3-logging-and-monitoring)

3.1 [Establish and Maintain Detailed Enterprise Asset Inventory](#31-establish-and-maintain-detailed-enterprise-asset-inventory)

3.2 [Tune Security Event Alerting Thresholds](#32-tune-security-event-alerting-thresholds)

3.3 [Establish and Maintain Contact Information for Reporting Security Incidents](#33-establish-and-maintain-contact-information-for-reporting-security-incidents)

3.4 [Log Confidential Data Access](#34-log-confidential-data-access)

3.5 [Configure Data Access Control Lists](#35-configure-data-access-control-lists)

3.6 [Establish and Maintain a Secure Configuration Process](#36-establish-and-maintain-a-secure-configuration-process)

3.7 [Perform Automated Operating System Patch Management](#37-perform-automated-operating-system-patch-management)

3.8 [Perform Automated Vulnerability Scans of Internal Enterprise Assets](#38-perform-automated-vulnerability-scans-of-internal-enterprise-assets)

3.9 [Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

3.10 [Collect Audit Logs](#310-collect-audit-logs)

3.11 [Collect Detailed Audit Logs](#311-collect-detailed-audit-logs)

4 [Networking](#4-networking)

4.1 [Encrypt Confidential Data in Transit](#41-encrypt-confidential-data-in-transit)

4.2 [Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

4.3 [Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

5 [Storage](#5-storage)

5.1 [Establish and Maintain a Data Recovery Process](#51-establish-and-maintain-a-data-recovery-process)

5.2 [Establish and Maintain a Secure Network Architecture](#52-establish-and-maintain-a-secure-network-architecture)

5.3 [Encrypt Confidential Data in Transit](#53-encrypt-confidential-data-in-transit)

5.4 [Encrypt Confidential Data at Rest](#54-encrypt-confidential-data-at-rest)

5.5 [Configure Data Access Control Lists](#55-configure-data-access-control-lists)

5.6 [Establish and Maintain a Secure Configuration Process](#56-establish-and-maintain-a-secure-configuration-process)

5.7 [Securely Manage Enterprise Assets and Software](#57-securely-manage-enterprise-assets-and-software)

5.8 [Establish an Access Revoking Process](#58-establish-an-access-revoking-process)

6 [Database Services](#6-database-services)

6.1 [Use Standard Hardening Configuration Templates for Application Infrastructure](#61-use-standard-hardening-configuration-templates-for-application-infrastructure)

6.2 [Allowlist Authorized Scripts](#62-allowlist-authorized-scripts)

6.3 [Encrypt Confidential Data in Transit](#63-encrypt-confidential-data-in-transit)

6.4 [Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

6.5 [Configure Data Access Control Lists](#65-configure-data-access-control-lists)

6.6 [Establish and Maintain a Secure Configuration Process](#66-establish-and-maintain-a-secure-configuration-process)

6.7 [Implement and Manage a Firewall on Servers](#67-implement-and-manage-a-firewall-on-servers)

6.8 [Securely Manage Enterprise Assets and Software](#68-securely-manage-enterprise-assets-and-software)

6.9 [Manage Default Accounts on Enterprise Assets and Software](#69-manage-default-accounts-on-enterprise-assets-and-software)

6.10 [Uninstall or Disable Unnecessary Services on Enterprise Assets and Software](#610-uninstall-or-disable-unnecessary-services-on-enterprise-assets-and-software)

6.11 [Centralize Account Management](#611-centralize-account-management)

6.12 [Perform Automated Application Patch Management](#612-perform-automated-application-patch-management)

6.13 [Collect Audit Logs](#613-collect-audit-logs)

6.14 [Ensure Adequate Audit Log Storage](#614-ensure-adequate-audit-log-storage)

6.15 [Collect Detailed Audit Logs](#615-collect-detailed-audit-logs)

6.16 [Centralize Account Management for Database Services](#616-centralize-account-management-for-database-services)




# Overview

This document provides prescriptive guidance for configuring security options for a subset of cloud services offered by Amazon Web Services, Google Cloud Platform, Microsoft Azure, Oracle Cloud Infrastructure (OCI), IBM Cloud, Alibaba Cloud, Tencent Cloud, and Snowflake. This profile emphasizes foundational, testable, and architecture agnostic settings that are suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information. Note that apps in certain verticals such as healthcare or finance may have to meet higher security, privacy, and regulatory requirements.


# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud. An application is assessed against every listed cloud platform it uses to host, store, or process in-scope confidential data; platforms not used by the application are not applicable.

## Per-Provider Test Guides

Detailed evidence requirements, audit procedures, and verification criteria are maintained in per-provider Test Guides (see the [Test Guides index](Cloud%20App%20and%20Config%20Test%20Guide.md)):

- **Alibaba Cloud:** [`Test Guides/Alibaba Cloud Test Guide.md`](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md)
- **AWS:** [`Test Guides/AWS Test Guide.md`](Test%20Guides/AWS%20Test%20Guide.md)
- **Azure:** [`Test Guides/Azure Test Guide.md`](Test%20Guides/Azure%20Test%20Guide.md)
- **Google:** [`Test Guides/Google Cloud Test Guide.md`](Test%20Guides/Google%20Cloud%20Test%20Guide.md)
- **IBM Cloud:** [`Test Guides/IBM Cloud Test Guide.md`](Test%20Guides/IBM%20Cloud%20Test%20Guide.md)
- **OCI:** [`Test Guides/OCI Test Guide.md`](Test%20Guides/OCI%20Test%20Guide.md)
- **Snowflake:** [`Test Guides/Snowflake Test Guide.md`](Test%20Guides/Snowflake%20Test%20Guide.md)
- **Tencent Cloud:** [`Test Guides/Tencent Cloud Test Guide.md`](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md)


# Acknowledgements

This profile builds upon the work of the Center for Internet Security (CIS), specifically their cloud foundations benchmarks.

1. [CIS Amazon Web Services Foundations Benchmark v7.1.0](https://workbench.cisecurity.org/benchmarks/14207)
2. [CIS Google Cloud Platform Foundation Benchmark v5.0.1](https://workbench.cisecurity.org/benchmarks/9562)
3. [CIS Microsoft Azure Foundations Benchmark v7.0.0](https://workbench.cisecurity.org/benchmarks/10624)
4. [CIS Microsoft Azure Compute Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
5. [CIS Microsoft Azure Database Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
7. [CIS Microsoft Azure Storage Services Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
6. [CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2](https://workbench.cisecurity.org/benchmarks)
8. [CIS IBM Cloud Foundations Benchmark v2.0.0](https://workbench.cisecurity.org/benchmarks)
9. [CIS Alibaba Cloud Foundation Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)
10. [CIS Tencent Cloud Foundation Benchmark v1.0.1](https://workbench.cisecurity.org/benchmarks)
11. [CIS Snowflake Foundations Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)

# Licensing
This work is licensed under a [Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License.](https://creativecommons.org/licenses/by-nc-sa/4.0/)


# Coverage Notes

This release provides full CIS Level 1 coverage for AWS, GCP, OCI, IBM Cloud, Alibaba Cloud, Tencent Cloud, and Snowflake (excluding deferred managed Kubernetes and vendor CSPM/CWPP checks). Azure coverage provides full non-Defender Level 1 coverage of CIS Azure Foundations Benchmark v7.0.0 alongside CIS Azure Compute Services v2.0.1, Database Services v2.0.1, and Storage Services v2.0.1. Additional Azure CIS Level 1 requirements — including Microsoft Defender for Cloud, additional networking controls, and expanded private endpoint and CMK encryption checks — as well as vendor CSPM/CWPP suites, managed Kubernetes benchmarks, and cloud AI/ML service controls (such as AWS Section 7 Bedrock and Azure AI & ML / Databricks) across cloud providers, are deferred for future releases.


# 1 Compute
## 1.1 Establish and Maintain a Software Inventory

### Description

Establish and maintain a detailed inventory of all licensed software installed on enterprise assets. The software inventory must document the title, publisher, initial install/use date, and business purpose for each entry; where appropriate, include the Uniform Resource Locator (URL), app store(s), version(s), deployment mechanism, and decommission date. Review and update the software inventory bi-annually, or more frequently.


### Rationale

It is necessary to first identify the software that needs to be secured before taking additional steps towards achieving a suitable security baseline.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.1.1 | Azure | REMOVED — Not in CIS Azure Foundations v5.0.0 L1 |
| 1.1.2 | Azure | Ensure Virtual Machines Are Utilizing Managed Disks |
| 1.1.3 | Azure | Ensure Only Approved Extensions Are Installed on Virtual Machines |

---
## 1.2 Ensure Authorized Software is Currently Supported


### Description

Ensure that only currently supported software is designated as authorized in the software inventory for enterprise assets. If software is unsupported, yet necessary for the fulfillment of the enterprise’s mission, document an exception detailing mitigating controls and residual risk acceptance. For any unsupported software without an exception documentation, designate as unauthorized. Review the software list to verify software support at least monthly, or more frequently.


### Rationale

When software ceases to be supported, the maintainer of that software will no longer issue patches to remediate security vulnerabilities that are discovered in it. This leaves any organization relying on that software at a high risk of a security incident.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.2.1 | AWS | Ensure that all AWS Lambda functions are configured to use a current (not deprecated) runtime |
| 1.2.2 | Azure | Ensure that all Azure Functions are configured to use a current (not deprecated) runtime |
| 1.2.3 | Azure | Ensure That 'PHP version' is the Latest, If Used to Run the Web App |
| 1.2.4 | Azure | Ensure that 'Python version' is the Latest Stable Version, if Used to Run the Web App |
| 1.2.5 | Azure | Ensure that 'Java version' is the latest, if used to run the Web App |
| 1.2.6 | Azure | Ensure that 'HTTP Version' is the Latest, if Used to Run the Web App |
| 1.2.7 | Google | Ensure that all GCP Cloud functions are configured to use a current (not deprecated) runtime |
---
## 1.3 Encrypt Confidential Data in Transit
### Description
Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale
Encryption protects confidential data when transmitted over untrusted network connections.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.3.1 | Azure | Ensure Web App Redirects All HTTP traffic to HTTPS in Azure App Service |
| 1.3.2 | Azure | Ensure Web App is using the latest version of TLS encryption |
| 1.3.3 | Azure | Ensure FTP deployments are Disabled |
| 1.3.4 | Google | Ensure “Block Project-Wide SSH Keys” Is Enabled for VM Instances |
| 1.3.5 | Azure | Ensure End-to-End TLS Is Enabled for App Service Apps |
| 1.3.6 | Azure | Ensure End-to-End TLS Is Enabled for App Service Slots |
| 1.3.7 | Azure | Ensure End-to-End TLS Is Enabled for Function Apps |
| 1.3.8 | Azure | Ensure End-to-End TLS Is Enabled for Function App Slots |
| 1.3.9 | Azure | Ensure Remote Debugging Is Disabled for App Service Apps |
| 1.3.10 | Azure | Ensure Remote Debugging Is Disabled for App Service Slots |
| 1.3.11 | Azure | Ensure Remote Debugging Is Disabled for Function Apps |
| 1.3.12 | Azure | Ensure Remote Debugging Is Disabled for Function App Slots |
| 1.3.13 | Azure | Ensure App Service Environment Is Provisioned with v3 or Higher |
| 1.3.14 | Azure | Ensure App Service Environment Has TLS 1.0 and 1.1 Disabled |
| 1.3.15 | Azure | Ensure App Service Environment Has Cipher Suite Ordering Configured |
| 1.3.16 | Azure | Ensure SSL Is Configured for CycleCloud |
| 1.3.17 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (4.10) |
| 1.3.18 | OCI | Ensure In-transit Encryption is enabled on Compute Instance |

---


## 1.4 Encrypt Confidential Data at Rest


### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

| Spec | Platform | Description |
|---|-----|----------|
| 1.4.1 | Azure | REMOVED — Not in CIS Azure Foundations v5.0.0 L1 |
| 1.4.2 | Azure | Ensure Batch Pool Disk Encryption Is Enabled |
| 1.4.3 | Azure | Ensure Local Authentication Methods for Batch Accounts Are Disabled |
| 1.4.4 | Azure | Ensure Trusted Launch Is Enabled on Virtual Machines |
| 1.4.5 | Azure | Ensure Encryption at Host Is Enabled for Virtual Machines |
| 1.4.6 | Alibaba Cloud | Ensure that 'Unattached disks' are encrypted |
| 1.4.7 | Alibaba Cloud | Ensure that 'Virtual Machine's disk' are encrypted |
| 1.4.8 | Tencent Cloud | Ensure that 'Unattached disks' are encrypted |
| 1.4.9 | Tencent Cloud | Ensure that 'Virtual Machine's disk' are encrypted |

---


## 1.5 Implement and Manage a Firewall on Servers


### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

| Spec | Platform | Description |
|---|-----|----------|
| 1.5.1 | Google | Ensure That IP Forwarding Is Not Enabled on Instances |
| 1.5.2 | Azure | Ensure Public Network Access Is Disabled for App Service Apps |
| 1.5.3 | Azure | Ensure Public Network Access Is Disabled for App Service Slots |
| 1.5.4 | Azure | Ensure Public Network Access Is Disabled for Function Apps |
| 1.5.5 | Azure | Ensure Public Network Access Is Disabled for Function App Slots |
| 1.5.6 | Azure | Ensure App Service Apps Are Integrated with a Virtual Network |
| 1.5.7 | Azure | Ensure App Service Slots Are Integrated with a Virtual Network |
| 1.5.8 | Azure | Ensure Function Apps Are Integrated with a Virtual Network |
| 1.5.9 | Azure | Ensure Function App Slots Are Integrated with a Virtual Network |
| 1.5.10 | Azure | Ensure All Traffic Is Routed Through VNet for App Service Apps |
| 1.5.11 | Azure | Ensure All Traffic Is Routed Through VNet for App Service Slots |
| 1.5.12 | Azure | Ensure All Traffic Is Routed Through VNet for Function Apps |
| 1.5.13 | Azure | Ensure All Traffic Is Routed Through VNet for Function App Slots |
| 1.5.14 | Azure | Ensure Private VNets Are Used for Container Instances |
| 1.5.15 | Azure | Ensure a Managed Identity Is Used for Container Instances |
| 1.5.16 | Azure | Ensure Least Privilege for Container Instance Managed Identity |
| 1.5.17 | Azure | Ensure Public Network Access Is Disabled for Batch Accounts |
| 1.5.18 | Azure | Ensure VM Disk Network Access Is Not Set to Enable Public Access |
| 1.5.19 | Azure | Ensure VM Data Access Authentication Mode Is Enabled |
| 1.5.20 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (4.9) |

---


## 1.6 Manage Default Accounts on Enterprise Assets and Software
### Description

Manage default accounts on enterprise assets and software, such as root, administrator, and other pre-configured vendor accounts. Example implementations can include: disabling default accounts or making them unusable.


### Rationale

Products typically ship with insecure defaults that, if not configured securely, can be used by malicious users to take over a system.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.6.1 | Google | Ensure That Instances Are Not Configured To Use the Default Service Account |
| 1.6.2 | Google | Ensure That Instances Are Not Configured To Use the Default Service Account With Full Access to All Cloud APIs |
| 1.6.3 | Azure | Ensure Managed Identities Are Configured for App Service Apps |
| 1.6.4 | Azure | Ensure Managed Identities Are Configured for App Service Slots |
| 1.6.5 | Azure | Ensure Managed Identities Are Configured for Function Apps |
| 1.6.6 | Azure | Ensure Managed Identities Are Configured for Function App Slots |

---


## 1.7 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software

### Description

Uninstall or disable unnecessary services on enterprise assets and software, such as an unused file sharing service, web application module, or service function.


### Rationale

Uninstalling and disabling unnecessary services reduces the target area of your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.7.1 | Google | Ensure ‘Enable Connecting to Serial Ports’ Is Not Enabled for VM Instance |
| 1.7.2 | OCI | Ensure Compute Instance Legacy Metadata service endpoint is disabled |

---


## 1.8 Centralize Account Management


### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 1.8.1 | Azure | REMOVED — Reclassified to Level 2 in CIS Azure Compute v2.0.1 (2.1.12) |
| 1.8.2  | Google | Ensure Oslogin Is Enabled for a Project |
| 1.8.3 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (4.8) |


---


# 2 Identity and Access Management


## 2.1 Establish and Maintain a Data Recovery Process

### Description

Establish and maintain a data recovery process. In the process, address the scope of data recovery activities, recovery prioritization, and the security of backup data. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"Organizations need to establish and maintain data recovery practices sufficient to restore in-scope enterprise assets to a pre-incident and trusted state."


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.1.1 | Azure | Ensure the Key Vault is Recoverable |
| 2.1.2 | Azure | Ensure Key Vault Public Network Access is Disabled |
| 2.1.3 | Azure | Ensure 'Purge protection' is Set to 'Enabled' for Azure Key Vault Managed HSM |

---


## 2.2 Designate Personnel to Manage Incident Handling

### Description

Designate one key person, and at least one backup, who will manage the enterprise’s incident handling process. Management personnel are responsible for the coordination and documentation of incident response and recovery efforts and can consist of employees internal to the enterprise, third-party vendors, or a hybrid approach. If using a third-party vendor, designate at least one person internal to the enterprise to oversee any third-party work. Review annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Without an incident response plan, an enterprise may not discover an attack in the first place, or, if the attack is detected, the enterprise may not follow good procedures to contain damage, eradicate the attacker’s presence, and recover in a secure fashion.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.2.1 | AWS | Ensure a support role has been created to manage incidents with AWS Support |
| 2.2.2 | IBM Cloud | Ensure a support access group has been created to manage incidents with IBM Support |


---


## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.3.1 | AWS | Maintain current contact details |
| 2.3.2 | AWS | Ensure security contact information is registered |
| 2.3.5 | Google | Ensure Essential Contacts is Configured for Organization |
| 2.3.6 | OCI | Ensure all OCI IAM local user accounts have a valid and current email address |
| 2.3.7 | IBM Cloud | Ensure contact email is valid |
| 2.3.8 | IBM Cloud | Ensure contact phone number is valid |
| 2.3.9 | Snowflake | Ensure that all users granted the ACCOUNTADMIN role have a verified email address assigned |

---


## 2.4 Address Unauthorized Software


### Description

Ensure that unauthorized software is either removed from use on enterprise assets or receives a documented exception. Review monthly, or more frequently.


### Rationale

Actively manage (inventory, track, and correct) all software (operating systems and applications) on the network so that only authorized software is installed and can execute, and that unauthorized and unmanaged software is found and prevented from installation or execution.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.4.1 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.4.2 | Azure | REMOVED — Not in CIS Azure Foundations v5.0.0 |
| 2.4.3 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.4.4 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 |

---


## 2.5 Establish and Maintain a Data Management Process

### Description

Establish and maintain a data management process. In the process, address data sensitivity, data owner, handling of data, data retention limits, and disposal requirements, based on sensitivity and retention standards for the enterprise. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Develop processes and technical controls to identify, classify, securely handle, retain, and dispose of data.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.5.1 | Azure | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in RBAC Key Vaults |
| 2.5.2 | Azure | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in Non-RBAC Key Vaults. |
| 2.5.3 | Azure | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in RBAC Key Vaults |
| 2.5.4 | Azure | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in Non-RBAC Key Vaults |
| 2.5.5 | Azure | Ensure certificate Validity Period is less than or equal to 12 months |


---


## 2.6 Encrypt Confidential Data at Rest


### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.6.1 | Google | Ensure Secrets are Not Stored in Cloud Functions Environment Variables by Using Secret Manager |

---


## 2.7 Configure Data Access Control Lists


### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.7.1 | AWS | Ensure no 'root' user account access key exists |
| 2.7.2 | AWS | REMOVED — Retired in CIS v7.0.0 |
| 2.7.3 | AWS | Ensure IAM policies that allow full "_:_" administrative privileges are not attached |
| 2.7.4 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.7.5 | Google | Ensure That IAM Users Are Not Assigned the Service Account User or Service Account Token Creator Roles at Project Level |
| 2.7.6 | Google | Ensure That Cloud KMS Cryptokeys Are Not Anonymously or Publicly Accessible |
| 2.7.7 | AWS | Ensure access to AWSCloudShellFullAccess is restricted |
| 2.7.8 | AWS | Ensure AWS resource policies do not allow unrestricted access using "Principal": "*" |
| 2.7.9 | Google | Ensure KMS Encryption Keys Are Rotated Within a Period of 90 Days |
| 2.7.10 | OCI | Ensure Instance Principal authentication is used for OCI instances, OCI Cloud Databases and OCI Functions to access OCI resources |
| 2.7.11 | OCI | Create at least one compartment in your tenancy to store cloud resources |
| 2.7.12 | OCI | Ensure no resources are created in the root compartment |
| 2.7.13 | OCI | Ensure customer created Customer Managed Key (CMK) is rotated at least annually |
| 2.7.14 | IBM Cloud | Ensure no owner account API key exists |
| 2.7.15 | IBM Cloud | Ensure Trusted Profiles are used in place of ServiceIDs wherever feasible |
| 2.7.16 | IBM Cloud | Ensure Context-Based Restrictions are implemented to enforce secure, conditional access to critical resources based on network location, IP range, or identity attributes |
| 2.7.17 | IBM Cloud | Ensure limitations on External Identity Interactions are Enabled |
| 2.7.18 | IBM Cloud | Ensure access settings to secrets follow least privilege rule and allow access for a limited time to applications and non-administrative users as needed |
| 2.7.19 | Alibaba Cloud | Ensure no root account access key exists |
| 2.7.20 | Alibaba Cloud | Ensure RAM policies that allow full "*:*" administrative privileges are not created |
| 2.7.21 | Tencent Cloud | Ensure no root account access key exists |
| 2.7.22 | Tencent Cloud | Ensure CAM policies that allow full "*:*" administrative privileges are not created |
| 2.7.23 | Azure | Ensure the default management group for new subscriptions is not the root management group |
| 2.7.24 | Azure | Ensure the Default Network Access Rule for Key Vaults is Set to Deny |


---


## 2.8 Establish and Maintain a Secure Configuration Process
### **Description**

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### **Rationale**

"""This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."""


### **Audit**
| Spec | Platform | Description |
|---|-----|----------|
| 2.8.1 | Azure | Ensure Security Defaults is enabled on Azure Active Directory |
| 2.8.2 | AWS | Ensure IAM password policy requires minimum length of 14 or greater |
| 2.8.3 | AWS | REMOVED — Retired in CIS v7.0.0 |
| 2.8.4 | AWS | Ensure access keys are rotated every 90 days or less |
| 2.8.5 | AWS | Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed |
| 2.8.6 | Google | Ensure That There Are Only GCP-Managed Service Account Keys for Each Service Account |
| 2.8.7 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 |
| 2.8.8 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 |
| 2.8.9 | Azure | Ensure Basic Auth Publishing Credentials Are Disabled for App Service Apps |
| 2.8.10 | Azure | Ensure Basic Auth Publishing Credentials Are Disabled for App Service Slots |
| 2.8.11 | Azure | Ensure Basic Auth Publishing Credentials Are Disabled for Function Apps |
| 2.8.12 | Azure | Ensure Basic Auth Publishing Credentials Are Disabled for Function App Slots |
| 2.8.13 | OCI | Ensure IAM password policy requires minimum length of 14 or greater |
| 2.8.14 | OCI | Ensure IAM password policy expires passwords within 365 days |
| 2.8.15 | OCI | Ensure user API keys rotate within 90 days |
| 2.8.16 | OCI | Ensure user customer secret keys rotate every 90 days |
| 2.8.17 | OCI | Ensure user auth tokens rotate within 90 days or less |
| 2.8.18 | OCI | Ensure user IAM Database Passwords rotate within 90 days |
| 2.8.19 | OCI | Ensure there is only one active API Key for any single OCI IAM user |
| 2.8.20 | IBM Cloud | Ensure API keys are rotated every 90 days |
| 2.8.21 | Alibaba Cloud | Ensure access keys are rotated every 90 days or less |
| 2.8.22 | Alibaba Cloud | Ensure RAM password policy requires at least one uppercase letter |
| 2.8.23 | Alibaba Cloud | Ensure RAM password policy requires at least one lowercase letter |
| 2.8.24 | Alibaba Cloud | Ensure RAM password policy require at least one symbol |
| 2.8.25 | Alibaba Cloud | Ensure RAM password policy require at least one number |
| 2.8.26 | Alibaba Cloud | Ensure RAM password policy requires minimum length of 14 or greater |
| 2.8.27 | Alibaba Cloud | Ensure RAM password policy expires passwords in 365 days or greater |
| 2.8.28 | Alibaba Cloud | Ensure RAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour |
| 2.8.29 | Tencent Cloud | Ensure access keys are rotated every 90 days or less |
| 2.8.30 | Tencent Cloud | Ensure CAM password policy requires at least one uppercase letter |
| 2.8.31 | Tencent Cloud | Ensure CAM password policy requires at least one lowercase letter |
| 2.8.32 | Tencent Cloud | Ensure CAM password policy require at least one special character |
| 2.8.33 | Tencent Cloud | Ensure CAM password policy require at least one digit |
| 2.8.34 | Tencent Cloud | Ensure CAM password policy requires minimum length of 14 or greater |
| 2.8.35 | Tencent Cloud | Ensure CAM password policy expires passwords in 365 days |
| 2.8.36 | Tencent Cloud | Ensure CAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour |
| 2.8.37 | Snowflake | Ensure minimum password length is set to 14 characters or more |
| 2.8.38 | Snowflake | Ensure that legacy service users are migrated to service users |
| 2.8.39 | Snowflake | Ensure authentication key pairs are rotated at least every 90 days |
| 2.8.40 | Snowflake | Ensure that the idle session timeout is set to 15 minutes or less for users with the ACCOUNTADMIN and SECURITYADMIN roles |
| 2.8.41 | Snowflake | Ensure that an account-level authentication policy has been configured to require network policies when using Programmatic Access Tokens (PATs) |
| 2.8.42 | Snowflake | Ensure that an account-level authentication policy has been configured to require Programmatic Access Tokens be rotated at least every 90 days |

---


## 2.9 Use Unique Passwords
### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.9.1 | AWS | Ensure IAM password policy prevents password reuse |
| 2.9.2 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.9.3 | OCI | Ensure IAM password policy prevents password reuse |
| 2.9.4 | Alibaba Cloud | Ensure RAM password policy prevents password reuse |
| 2.9.5 | Tencent Cloud | Ensure CAM password policy prevents password reuse |

---


## 2.10 Disable Dormant Accounts
### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.10.1 | AWS | Ensure credentials unused for 45 days or greater are disabled |
| 2.10.2 | Azure | Ensure Guest Users Are Reviewed on a Regular Basis |
| 2.10.3 | Google | Ensure User-Managed/External Keys for Service Accounts Are Rotated Every 90 Days or Fewer |
| 2.10.4 | Azure | Ensure Disabled Accounts Do Not Have Permissions |
| 2.10.5 | Azure | Ensure 'Tenant Creator' Role Assignments Are Reviewed Periodically |
| 2.10.6 | OCI | Ensure OCI IAM credentials unused for 45 days or more are disabled |
| 2.10.7 | IBM Cloud | Ensure API keys unused for 180 days are detected and optionally disabled |
| 2.10.8 | IBM Cloud | Ensure Inactive User Accounts are Suspended |
| 2.10.9 | Alibaba Cloud | Ensure users not logged on for 90 days or longer are disabled for console logon |
| 2.10.10 | Tencent Cloud | Ensure users not logged on for 90 days or longer are disabled for console logon |
| 2.10.11 | Snowflake | Ensure that users who did not log in for 90 days are disabled |

---


## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts
### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.11.1 | AWS | Eliminate use of the 'root' user for administrative and daily tasks |
| 2.11.2 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.11.3 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.11.4 | Azure | Ensure That No Custom Subscription Administrator Roles Exist |
| 2.11.6 | Azure | Ensure that Azure admin accounts are not used for daily operations |
| 2.11.7 | Azure | Ensure that use of the 'User Access Administrator' role is restricted |
| 2.11.8 | Azure | Ensure that all 'privileged' role assignments are periodically reviewed |
| 2.11.9 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 |
| 2.11.10 | Azure | REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (5.6) |
| 2.11.5 | Google | Ensure That Service Account Has No Admin Privileges |
| 2.11.11 | OCI | Ensure API keys are not created for tenancy administrator users |
| 2.11.12 | IBM Cloud | Monitor account owner for frequent, unexpected, or unauthorized logins |
| 2.11.13 | IBM Cloud | Restrict user API key creation and service ID creation in the account via IAM roles |
| 2.11.14 | IBM Cloud | Ensure Minimal Number of Users are Granted Administrative Privileges |
| 2.11.15 | IBM Cloud | Ensure Minimal Number of Service IDs are Granted Administrative Privileges |
| 2.11.16 | IBM Cloud | Ensure the account owner can login only from a list of authorized countries/IP ranges |
| 2.11.17 | Alibaba Cloud | Avoid the use of the "root" account |
| 2.11.18 | Tencent Cloud | Avoid the use of the "root" account |
| 2.11.19 | Snowflake | Limit the number of users with ACCOUNTADMIN and SECURITYADMIN |
| 2.11.20 | Snowflake | Ensure that no users have ACCOUNTADMIN or SECURITYADMIN as the default role |
| 2.11.21 | Snowflake | Ensure that the ACCOUNTADMIN or SECURITYADMIN role is not granted to any custom role |
| 2.11.22 | Snowflake | Ensure that Snowflake tasks are not owned by the ACCOUNTADMIN or SECURITYADMIN roles |
| 2.11.23 | Snowflake | Ensure that Snowflake tasks do not run with the ACCOUNTADMIN or SECURITYADMIN role privileges |
| 2.11.24 | Snowflake | Ensure that Snowflake stored procedures are not owned by the ACCOUNTADMIN or SECURITYADMIN roles |
| 2.11.25 | Snowflake | Ensure Snowflake stored procedures do not run with ACCOUNTADMIN or SECURITYADMIN role privileges |
| 2.11.26 | Google | Ensure Super Admin Email Address Is Not Tied To A Single User |
| 2.11.27 | Google | Ensure Super Admin Account Is Not Used For Google Cloud Administration |
| 2.11.28 | Azure | Ensure there are between 2 and 3 Subscription Owners |
| 2.11.29 | Azure | Ensure creating management groups requires write permission on the root management group |
| 2.11.30 | Azure | Ensure Emergency Access Accounts Can Regain Azure Resource Access |


---


## 2.12 Centralize Account Management

### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.12.1 | Google | Ensure that Corporate Login Credentials are Used |

---


## 2.13 Establish an Access Revoking Process
### Description

Establish and follow a process, preferably automated, for revoking access to enterprise assets, through disabling accounts immediately upon termination, rights revocation, or role change of a user. Disabling accounts, instead of deleting accounts, may be necessary to preserve audit trails.


### Rationale

Ensuring that access grants are revoked when they're no longer needed reduces the target area for malicious users.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.13.1 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |


---


## 2.14 Require MFA for Externally-Exposed Applications
### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.14.1 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.14.2 | Azure | Ensure that 'Require Multi-Factor Authentication to register or join devices with Azure AD' is set to 'Yes' |
| 2.14.3 | Azure | REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3) |
| 2.14.4 | Azure | Ensure that 'Allow users to remember multi-factor authentication on devices they trust' is Disabled |
| 2.14.5 | Azure | REMOVED — Reclassified to Level 2 in CIS v5.0.0 (5.2.4) |
| 2.14.6 | Azure | REMOVED — Reclassified to Level 2 in CIS v5.0.0 (5.2.5) |
| 2.14.7 | Google | Ensure that Multi-Factor Authentication is 'Enabled' for All Non-Service Accounts |
| 2.14.8 | Azure | REMOVED — Consolidated into 2.14.10 in CIS Azure Foundations v7.0.0 (5.1.3) |
| 2.14.9 | AWS | Ensure MFA is enabled for all IAM users that have a console password |
| 2.14.10 | Azure | Ensure that 'multifactor authentication' is 'enabled' for all users |
| 2.14.11 | OCI | Ensure MFA is enabled for all users with a console password |
| 2.14.12 | Alibaba Cloud | Ensure that multi-factor authentication is enabled for all RAM users that have a console password |
| 2.14.13 | Tencent Cloud | Ensure that multi-factor authentication is enabled for all CAM users that have a console password |
| 2.14.14 | Snowflake | Ensure that person users do not use password-only authentication |

---


## 2.15 Require MFA for Remote Network Access
### Description

Require MFA for remote network access.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.15.1 | Azure | REMOVED — Reclassified to Level 2 in CIS v5.0.0 (5.2.7) |
| 2.15.2 | Azure | REMOVED — Reclassified to Level 2 in CIS v5.0.0 (5.2.6) |
| 2.15.3 | IBM Cloud | Ensure multi-factor authentication (MFA) is enabled for all users in account |


---


## 2.16 Require MFA for Administrative Access
### Description

Require MFA for all administrative access accounts, where supported, on all enterprise assets, whether managed on-site or through a third-party provider.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.16.1 | AWS | Ensure MFA is enabled for the 'root' user account |
| 2.16.2 | IBM Cloud | Ensure multi-factor authentication (MFA) is enabled for the account owner and all administrative users |
| 2.16.3 | IBM Cloud | Ensure multi-factor authentication (MFA) is enabled at the account level |
| 2.16.4 | Alibaba Cloud | Ensure MFA is enabled for the "root" account |
| 2.16.5 | Tencent Cloud | Ensure Multi-factor Authentication is enabled for the "root" account |

---


## 2.17 Centralize Access Control
### Description

Centralize access control for all enterprise assets through a directory service or SSO provider, where supported.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.17.1 | Azure | REMOVED — Removed from CIS Azure Foundations v7.0.0 (moved to CIS M365) |
| 2.17.2 | Snowflake | Ensure single sign-on (SSO) is configured for your account / organization |
| 2.17.3 | Snowflake | Ensure that Snowflake password is unset for SCIM-managed users |


---


## 2.18 Define and Maintain Role-Based Access Control
### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 2.18.1 | AWS | Ensure IAM Users Receive Permissions Only Through Groups |
| 2.18.2 | Azure | Ensure All Non-Privileged Role Assignments Are Reviewed Periodically |
| 2.18.3 | OCI | Ensure service level admins are created to manage resources of particular service |
| 2.18.4 | OCI | Ensure permissions on all resources are given only to the tenancy administrator group |
| 2.18.5 | OCI | Ensure IAM administrators cannot update tenancy Administrators group |
| 2.18.6 | IBM Cloud | Ensure IAM users with the same level of access are members of access groups and IAM policies are assigned only to access groups or Trusted Profiles |
| 2.18.7 | IBM Cloud | Ensure IAM Does Not Allow Public Access to Cloud Services |
| 2.18.8 | Alibaba Cloud | Ensure RAM policies are attached only to groups or roles |
| 2.18.9 | Tencent Cloud | Ensure CAM policies are attached only to groups or roles |
| 2.18.10 | Azure | Ensure Role Assignment Management is Delegated with the 'Role Based Access Control Administrator' Role and Conditions |

---


# 3 Logging and Monitoring
## 3.1 Establish and Maintain Detailed Enterprise Asset Inventory
### Description

Establish and maintain an accurate, detailed, and up-to-date inventory of all enterprise assets with the potential to store or process data, to include: end-user devices (including portable and mobile), network devices, non-computing/IoT devices, and servers. Ensure the inventory records the network address (if static), hardware address, machine name, enterprise asset owner, department for each asset, and whether the asset has been approved to connect to the network. For mobile end-user devices, MDM type tools can support this process, where appropriate. This inventory includes assets connected to the infrastructure physically, virtually, remotely, and those within cloud environments. Additionally, it includes assets that are regularly connected to the enterprise’s network infrastructure, even if they are not under control of the enterprise. Review and update the inventory of all enterprise assets bi-annually, or more frequently.


### Rationale

It is necessary to first identify the systems and devices that need to be secured before taking additional steps towards achieving a suitable security baseline.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.1.1 | Google | Ensure Cloud Asset Inventory Is Enabled |
| 3.1.2 | OCI | Ensure default tags are used on resources |

---


## 3.2 Tune Security Event Alerting Thresholds
### Description

Tune security event alerting thresholds monthly, or more frequently.


### Rationale

Tools must be tuned to reduce the prevalence of both false negatives and false positives.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.2.1 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |
| 3.2.2 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |
| 3.2.3 | OCI | Ensure Cloud Guard is enabled in the root compartment of the tenancy |

---


## 3.3 Establish and Maintain Contact Information for Reporting Security Incidents
### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.


### Audit

| Spec | Platform | Description |
|---|-----|----------|
| 3.3.1 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |
| 3.3.2 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |

---


## 3.4 Log Confidential Data Access


### Description

Log confidential data access, including modification and disposal.


### Rationale

Organizations need reliable forensic information about access, modification, and deletion of confidential data.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.4.1 | AWS | Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket |
| 3.4.2 | Alibaba Cloud | Ensure that logging is enabled for OSS buckets |
| 3.4.3 | Tencent Cloud | Ensure that logging is enabled for COS buckets |

---


## 3.5 Configure Data Access Control Lists
### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.5.1 | AWS | REMOVED — Retired in CIS v7.0.0; covered by 5.5.1 (S3 Block Public Access) |
| 3.5.2 | Azure | REMOVED — Not in CIS Azure Foundations v5.0.0 L1 |
| 3.5.3 | Alibaba Cloud | Ensure the OSS used to store ActionTrail logs is not publicly accessible |
| 3.5.4 | Tencent Cloud | Ensure the COS used to store CloudAudit logs is not publicly accessible |

---


## 3.6 Establish and Maintain a Secure Configuration Process
### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.6.1 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |
| 3.6.2 | IBM Cloud | Ensure Activity Tracker data is encrypted at rest |


---


## 3.7 Perform Automated Operating System Patch Management


### Description

Perform operating system updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.7.1 | Azure | REMOVED — Deferred — Microsoft Defender for Cloud (CSPM/CWPP) |
| 3.7.2 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (4.12) |
| 3.7.3 | Alibaba Cloud | Ensure that the latest OS Patches for all Virtual Machines are applied |

---


## 3.8 Perform Automated Vulnerability Scans of Internal Enterprise Assets


### Description

Perform automated vulnerability scans of internal enterprise assets on a quarterly, or more frequent, basis. Conduct both authenticated and unauthenticated scans, using a SCAP-compliant vulnerability scanning tool.


### Rationale

Tools can help to identify vulnerabilities that require remediation.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.8.1 | Azure | REMOVED — Removed from CIS Azure Foundations v5.0.0 |
| 3.8.2 | AWS | Ensure that IAM External Access Analyzer is enabled for all regions |
| 3.8.3 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.4 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.5 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.6 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.7 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.8 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.9 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |
| 3.8.10 | Azure | REMOVED — Moved to CIS Azure AI & ML Services Benchmark (AI/ML deferred) |

---


## 3.9 Conduct Audit Log Reviews


### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.9.1 | AWS | Ensure management console sign-in without MFA is monitored |
| 3.9.2 | AWS | Ensure usage of 'root' account is monitored |
| 3.9.3 | AWS | Ensure IAM policy changes are monitored |
| 3.9.4 | AWS | Ensure CloudTrail configuration changes are monitored |
| 3.9.5 | AWS | Ensure S3 bucket policy changes are monitored |
| 3.9.6 | AWS | Ensure changes to network gateways are monitored |
| 3.9.7 | AWS | Ensure route table changes are monitored |
| 3.9.8 | AWS | Ensure VPC changes are monitored |
| 3.9.9 | AWS | Ensure AWS Organizations changes are monitored |
| 3.9.12 | AWS | REMOVED — Reclassified to Level 2 in CIS AWS v7.1.0 (5.10) |
| 3.9.13 | AWS | REMOVED — Reclassified to Level 2 in CIS AWS v7.1.0 (5.11) |
| 3.9.10 | Google | Ensure That Cloud Audit Logging Is Configured Properly |
| 3.9.11 | Google | Ensure That Cloud DNS Logging Is Enabled for All VPC Networks |
| 3.9.14 | OCI | Create at least one notification topic and subscription to receive monitoring alerts |
| 3.9.15 | OCI | Ensure a notification is configured for Identity Provider changes |
| 3.9.16 | OCI | Ensure a notification is configured for IdP group mapping changes |
| 3.9.17 | OCI | Ensure a notification is configured for IAM group changes |
| 3.9.18 | OCI | Ensure a notification is configured for IAM policy changes |
| 3.9.19 | OCI | Ensure a notification is configured for user changes |
| 3.9.20 | OCI | Ensure a notification is configured for VCN changes |
| 3.9.21 | OCI | Ensure a notification is configured for changes to route tables |
| 3.9.22 | OCI | Ensure a notification is configured for security list changes |
| 3.9.23 | OCI | Ensure a notification is configured for network security group changes |
| 3.9.24 | OCI | Ensure a notification is configured for changes to network gateways |
| 3.9.25 | OCI | Ensure a notification is configured for Oracle Cloud Guard problems detected |
| 3.9.26 | OCI | Ensure a notification is configured for Local OCI User Authentication |
| 3.9.27 | IBM Cloud | Ensure that events are collected and processed to identify anomalies or abnormal events |
| 3.9.28 | Alibaba Cloud | Ensure log monitoring and alerts are set up for RAM Role changes |
| 3.9.29 | Alibaba Cloud | Ensure log monitoring and alerts are set up for VPC network route changes |
| 3.9.30 | Alibaba Cloud | Ensure log monitoring and alerts are set up for VPC changes |
| 3.9.31 | Alibaba Cloud | Ensure log monitoring and alerts are set up for OSS permission changes |
| 3.9.32 | Alibaba Cloud | Ensure log monitoring and alerts are set up for RDS instance configuration changes |
| 3.9.33 | Alibaba Cloud | Ensure a log monitoring and alerts are set up for unauthorized API calls |
| 3.9.34 | Alibaba Cloud | Ensure a log monitoring and alerts are set up for Management Console sign-in without MFA |
| 3.9.35 | Alibaba Cloud | Ensure a log monitoring and alerts are set up for usage of "root" account |
| 3.9.36 | Alibaba Cloud | Ensure a log monitoring and alerts are set up for OSS bucket policy changes |
| 3.9.37 | Tencent Cloud | Ensure log monitoring and alerts are set up for CAM Role changes |
| 3.9.38 | Tencent Cloud | Ensure log monitoring and alerts are set up for VPC network route changes |
| 3.9.39 | Tencent Cloud | Ensure log monitoring and alerts are set up for VPC changes |
| 3.9.40 | Tencent Cloud | Ensure log monitoring and alerts are set up for COS permission changes |
| 3.9.41 | Tencent Cloud | Ensure log monitoring and alerts are set up for CDB instance configuration changes |
| 3.9.42 | Tencent Cloud | Ensure a log monitoring and alerts are set up to monitor Management Console sign-in without MFA |
| 3.9.43 | Tencent Cloud | Ensure a log monitoring and alerts are set up to monitor the usage of "root" account |
| 3.9.44 | Tencent Cloud | Ensure a log monitoring and alerts are set up to monitor COS bucket policy changes |
| 3.9.45 | Snowflake | Ensure monitoring and alerting exist for ACCOUNTADMIN and SECURITYADMIN role grants |
| 3.9.46 | Snowflake | Ensure monitoring and alerting exist for MANAGE GRANTS privilege grants |
| 3.9.47 | Snowflake | Ensure monitoring and alerting exist for password sign-in without MFA |
| 3.9.48 | Snowflake | Ensure monitoring and alerting exist for creation, update and deletion of security integrations |
| 3.9.49 | Snowflake | Ensure monitoring and alerting exist for changes to network policies and associated objects |
| 3.9.50 | Snowflake | Ensure monitoring and alerting exist for SCIM token creation |
| 3.9.51 | Snowflake | Ensure monitoring and alerting exists for new share exposures |
| 3.9.52 | Snowflake | Ensure monitoring and alerting exists for changes to authentication policies and associated objects |


---


## 3.10 Collect Audit Logs
### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.10.1 | Google | REMOVED — Withdrawn in favor of 3.10.5 |
| 3.10.2 | Google | Ensure Log Metric Filter and Alerts Exist for Project Ownership Assignments/Changes |
| 3.10.3 | Google | Ensure That the Log Metric Filter and Alerts Exist for Audit Configuration Changes |
| 3.10.4 | Google | Ensure That the Log Metric Filter and Alerts Exist for Custom Role Changes |
| 3.10.5 | Google | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| 3.10.6 | AWS | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| 3.10.7 | Azure | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| 3.10.8 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (2.4) |
| 3.10.9 | IBM Cloud | Enable audit logging for IBM Cloud Identity and Access Management |
| 3.10.10 | IBM Cloud | Ensure auditing is configured in the IBM Cloud account |
| 3.10.11 | Alibaba Cloud | Ensure audit logs for multiple cloud resources are integrated with Log Service |
| 3.10.12 | Tencent Cloud | Ensure audit logs for multiple cloud resources are integrated with Cloud Log Service |
| 3.10.13 | Google | Ensure Google Workspace/Cloud Identity Data Sharing with Google Cloud is Enabled for Admin Audit Logging |
| 3.10.14 | Google | Ensure That Sinks Are Configured for All Log Entries |

---


## 3.11 Collect Detailed Audit Logs
### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 3.11.1 | AWS | Ensure CloudTrail is enabled in all regions |
| 3.11.2 | AWS | REMOVED — Retired in CIS v7.0.0 |
| 3.11.3 | Azure | Ensure that Azure Monitor Resource Logging is Enabled for All Services that Manage, Store, or Secure Confidential Data |
| 3.11.4 | Azure | Ensure that logging for Azure Key Vault is 'Enabled' |
| 3.11.5 | Azure | Ensure that Activity Log Alert exists for Create Policy Assignment |
| 3.11.6 | Azure | Ensure that Activity Log Alert exists for Delete Policy Assignment |
| 3.11.7 | Azure | Ensure that Activity Log Alert exists for Create or Update Network Security Group |
| 3.11.8 | Azure | Ensure that Activity Log Alert exists for Delete Network Security Group |
| 3.11.9 | Azure | Ensure that Activity Log Alert exists for Create or Update Security Solution |
| 3.11.10 | Azure | Ensure that Activity Log Alert exists for Delete Security Solution |
| 3.11.11 | Azure | Ensure that Activity Log Alert exists for Create or Update SQL Server Firewall Rule |
| 3.11.12 | Azure | Ensure that Activity Log Alert exists for Delete SQL Server Firewall Rule |
| 3.11.13 | Azure | Ensure that Activity Log Alert exists for Create or Update Public IP Address rule |
| 3.11.14 | Azure | Ensure that Activity Log Alert exists for Delete Public IP Address rule |
| 3.11.15 | Azure | Ensure that a 'Diagnostic Setting' exists for Subscription Activity Logs |
| 3.11.16 | Azure | Ensure Diagnostic Setting captures appropriate categories |
| 3.11.17 | Azure | Ensure that an Activity Log Alert exists for Service Health |
| 3.11.18 | AWS | Ensure all AWS-managed web front-end services have access logging enabled |
| 3.11.19 | Azure | Ensure Diagnostics Logs Are Enabled for Batch Accounts |
| 3.11.20 | Alibaba Cloud | Ensure that ActionTrail are configured to export copies of all Log entries |
| 3.11.21 | Alibaba Cloud | Ensure virtual network flow log service is enabled |
| 3.11.22 | Tencent Cloud | Ensure that CloudAudit is configured to export all operational log records |
| 3.11.23 | Tencent Cloud | Ensure virtual network flow log service is enabled |
| 3.11.24 | Azure | Ensure that Activity Log Alert Exists for Create Role Assignment |
| 3.11.25 | Azure | Ensure that Activity Log Alert Exists for Delete Role Assignment |
| 3.11.26 | Azure | Ensure that Activity Log Alert Exists for Create or Update Policy Exemption |
| 3.11.27 | Azure | Ensure that Activity Log Alert Exists for Delete Diagnostic Setting |
| 3.11.28 | Azure | Ensure that Activity Log Alert Exists for Delete Resource Lock |
| 3.11.29 | Azure | Ensure that Activity Log Alert Exists for Update Key Vault Access Policy |
| 3.11.30 | Azure | Ensure that Logging for Azure Key Vault Managed HSM is 'Enabled' |


---


# 4 Networking


## 4.1 Encrypt Confidential Data in Transit


### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 4.1.1 | Google | Ensure No HTTPS or SSL Proxy Load Balancers Permit SSL Policies With Weak Cipher Suites |
| 4.1.2 | IBM Cloud | Enable TLS 1.2 at minimum for all inbound traffic on IBM Cloud Internet Services Proxy |
| 4.1.3 | IBM Cloud | Ensure certificates imported into or generated through IBM Cloud Secrets Manager are automatically renewed before expiration |
| 4.1.4 | Azure | Ensure the SSL Policy's 'Min protocol version' is Set to 'TLSv1_2' or Higher on Azure Application Gateway |

---


## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure
### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 4.2.1 | Google | Ensure Legacy Networks Do Not Exist for Older Projects |
| 4.2.2 | Google | Ensure That DNSSEC Is Enabled for Cloud DNS |
| 4.2.3 | Google | Ensure That RSASHA1 Is Not Used for the Key-Signing Key in Cloud DNS DNSSEC |
| 4.2.4 | Google | Ensure That RSASHA1 Is Not Used for the Zone-Signing Key in Cloud DNS DNSSEC |
| 4.2.5 | AWS | Ensure that EC2 Metadata Service only allows IMDSv2 |
| 4.2.6 | Azure | Ensure Public IP Addresses Are Evaluated Periodically |
| 4.2.7 | OCI | Ensure Oracle Integration Cloud (OIC) access is restricted to allowed sources |
| 4.2.8 | OCI | Ensure Oracle Analytics Cloud (OAC) access is restricted to allowed sources or deployed within a Virtual Cloud Network |
| 4.2.9 | IBM Cloud | Ensure Web application firewall is ENABLED in IBM Cloud Internet Services (CIS) |
| 4.2.10 | IBM Cloud | Ensure DDoS protection is Active on IBM Cloud Internet Services |
| 4.2.11 | Alibaba Cloud | Ensure legacy networks does not exist |
| 4.2.12 | Alibaba Cloud | Ensure routing tables for VPC peering are "least access" |
| 4.2.13 | Tencent Cloud | Ensure routing tables for VPC peering are "least access" |
| 4.2.14 | Azure | Ensure 'Shareable Link' is Disabled on Azure Bastion Hosts |
| 4.2.15 | Azure | Ensure Azure DDoS Protection is Enabled on Public IP Addresses |

---


## 4.3 Implement and Manage a Firewall on Servers
### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 4.3.1 | Azure | Ensure that RDP access from the Internet is evaluated and restricted |
| 4.3.2 | Azure | Ensure that SSH access from the Internet is evaluated and restricted |
| 4.3.3 | Google | REMOVED — Reclassified to Level 2 in CIS v4.0.0 |
| 4.3.4 | Google | REMOVED — Reclassified to Level 2 in CIS v4.0.0 |
| 4.3.5 | AWS | REMOVED — Withdrawn in favor of 4.3.6 and 4.3.7 |
| 4.3.6 | AWS | Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports |
| 4.3.7 | AWS | Ensure no security groups allow ingress from ::/0 to remote server administration ports |
| 4.3.8 | AWS | Ensure CIFS access is restricted to trusted networks to prevent unauthorized access |
| 4.3.9 | Azure | Ensure that UDP access from the Internet is evaluated and restricted |
| 4.3.10 | Azure | Ensure that HTTP(S) access from the Internet is evaluated and restricted |
| 4.3.11 | Azure | Ensure subnets are associated with network security groups |
| 4.3.12 | Azure | REMOVED — Reclassified to Level 2 in CIS Azure Foundations v7.0.0 (7.2.6) |
| 4.3.13 | Azure | Ensure HTTP2 is set to Enabled on Azure Application Gateway |
| 4.3.14 | OCI | Ensure no security lists allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.15 | OCI | Ensure no security lists allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.16 | OCI | Ensure no network security groups allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.17 | OCI | Ensure no network security groups allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.18 | OCI | Ensure the default security list of every VCN restricts all traffic except ICMP within VCN |
| 4.3.19 | IBM Cloud | Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.20 | IBM Cloud | Ensure the default security group of every VPC restricts all traffic |
| 4.3.21 | IBM Cloud | Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.22 | IBM Cloud | Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.23 | IBM Cloud | Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.24 | IBM Cloud | Ensure the Default Network Security Group of Every Workspace Restricts All Traffic |
| 4.3.25 | IBM Cloud | Ensure no workspace security groups allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.26 | IBM Cloud | Ensure no workspace network security groups allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.27 | IBM Cloud | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any infrastructure ports |
| 4.3.28 | IBM Cloud | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any administrative ports |
| 4.3.29 | IBM Cloud | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any fileshare port |
| 4.3.30 | IBM Cloud | Ensure no workspace network security groups allow inbound traffic from the Internet allowing access from 0.0.0.0/0 to telnet port (23) or RSH port (514) |
| 4.3.31 | Alibaba Cloud | Ensure the security group are configured with fine grained rules |
| 4.3.32 | Alibaba Cloud | Ensure no security groups allow ingress from 0.0.0.0/0 to port 22 |
| 4.3.33 | Alibaba Cloud | Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389 |
| 4.3.34 | Tencent Cloud | Ensure the security groups are configured with fine grained rules |
| 4.3.35 | Azure | Ensure that WinRM Access from the Internet is Evaluated and Restricted |
| 4.3.36 | Azure | Ensure that Database Port Access from the Internet is Evaluated and Restricted |


---


# 5 Storage


## 5.1 Establish and Maintain a Data Recovery Process


### Description

Establish and maintain a data recovery process. In the process, address the scope of data recovery activities, recovery prioritization, and the security of backup data. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Organizations need to establish and maintain data recovery practices sufficient to restore in-scope enterprise assets to a pre-incident and trusted state.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.1.1 | Azure | Ensure Soft Delete is Enabled for Azure Containers and Blob Storage |
| 5.1.2 | Azure | Ensure soft delete for Azure File Shares is Enabled |
| 5.1.3 | Azure | Ensure SMB protocol version is set to SMB 3.1.1 or higher for SMB file shares |
| 5.1.4 | Azure | Ensure SMB channel encryption is set to AES-256-GCM or higher |
| 5.1.5 | Azure | Ensure that soft delete for containers on Azure Blob Storage is Enabled |
| 5.1.6 | IBM Cloud | Ensure Keys in the IBM Cloud Key Protect Service are configured for high availability |

---


## 5.2 Establish and Maintain a Secure Network Architecture
### Description

Establish and maintain a secure network architecture. A secure network architecture must address segmentation, least privilege, and availability, at a minimum.


### Rationale

Malicious actors can exploit insecure services, poor firewall and network configurations, and default or legacy credentials.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.2.1 | Azure | Ensure Default Network Access Rule for Storage Accounts is Set to Deny |
| 5.2.2 | Azure | Ensure that Public Network Access is Disabled for storage accounts |
| 5.2.3 | Azure | Ensure Cross-Tenant Replication is Disabled for Storage Accounts |

---


## 5.3 Encrypt Confidential Data in Transit
### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.3.1 | Azure | Ensure that 'Secure transfer required' is set to 'Enabled' |
| 5.3.2 | Azure | Ensure the "Minimum TLS version" for storage accounts is set to "Version 1.2" |
| 5.3.3 | Alibaba Cloud | Ensure that 'Secure transfer required' is set to 'Enabled' |
| 5.3.4 | Alibaba Cloud | Ensure that URL signature is allowed only over https |
| 5.3.5 | Tencent Cloud | Ensure that 'Secure transfer required' is set to 'Enabled' |

---


## 5.4 Encrypt Confidential Data at Rest


### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.4.1 | AWS | Ensure EBS Volume Encryption is Enabled in all Regions |
| 5.4.2 | AWS | Ensure that encryption is enabled for EFS file systems |
| 5.4.3 | IBM Cloud | Ensure IBM Cloud File Storage for Virtual Private Cloud is encrypted with provider managed keys |
| 5.4.4 | IBM Cloud | Ensure all data stores are encrypted in the IBM Cloud |
| 5.4.5 | Snowflake | Ensure AES encryption key size used to encrypt files stored in internal stages is set to 256 bits |

---


## 5.5 Configure Data Access Control Lists
### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.5.1 | AWS | Ensure that S3 Buckets are configured with 'Block public access (bucket settings)' |
| 5.5.2 | Azure | Ensure that 'Public access level' is disabled for storage accounts with blob containers |
| 5.5.3 | Google | Ensure That Cloud Storage Bucket Is Not Anonymously or Publicly Accessible |
| 5.5.4 | Google | Ensure That BigQuery Datasets Are Not Anonymously or Publicly Accessible |
| 5.5.5 | Azure | Ensure Default to Entra Authorization in the Azure Portal is Enabled for Storage |
| 5.5.6 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (5.2) |
| 5.5.7 | OCI | Ensure no Object Storage buckets are publicly visible |
| 5.5.8 | IBM Cloud | Ensure network access for Cloud Object Storage is set to be exposed only on Private end-points |
| 5.5.9 | IBM Cloud | Ensure Cloud Object Storage bucket access is restricted by using IAM and S3 access control |
| 5.5.10 | IBM Cloud | Ensure Public (anonymous) Access to IBM Cloud Object Storage buckets is Disabled |
| 5.5.11 | Alibaba Cloud | Ensure that OSS bucket is not anonymously or publicly accessible |
| 5.5.12 | Alibaba Cloud | Ensure that there are no publicly accessible objects in storage buckets |
| 5.5.13 | Tencent Cloud | Ensure that COS bucket is not anonymously or publicly accessible |
| 5.5.14 | Tencent Cloud | Ensure that there are no publicly accessible objects in storage buckets |
| 5.5.15 | Snowflake | Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION account parameter is set to true |
| 5.5.16 | Snowflake | Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION account parameter is set to true |
| 5.5.17 | Snowflake | Ensure that all external stages have storage integrations |

---


## 5.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.6.1 | Azure | Ensure that 'Enable key rotation reminders' is enabled for each Storage Account |
| 5.6.2 | Alibaba Cloud | Ensure that the shared URL signature expires within an hour |
| 5.6.3 | Snowflake | Ensure that the PREVENT_UNLOAD_TO_INLINE_URL account parameter is set to true |

---


## 5.7 Securely Manage Enterprise Assets and Software
### Description

Securely manage enterprise assets and software. Example implementations include managing configuration through version-controlled-infrastructure-as-code and accessing administrative interfaces over secure network protocols, such as Secure Shell (SSH) and Hypertext Transfer Protocol Secure (HTTPS). Do not use insecure management protocols, such as Telnet (Teletype Network) and HTTP, unless operationally essential.


### Rationale

Secure management of assets and software guards against malicious users from being able to observe administrative communications with remote servers, possibly leading to compromise of that server, or from making configuration changes to introduce a security vulnerability into the server.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.7.1 | Azure | Ensure that Storage Account Access Keys are Periodically Regenerated |
| 5.7.2 | Azure | Ensure Allow storage account key access for Azure Storage Accounts is Disabled |
| 5.7.3 | Azure | Ensure ARM Delete Locks Are Applied to Storage Accounts |

---


## 5.8 Establish an Access Revoking Process


### Description

Establish and follow a process, preferably automated, for revoking access to enterprise assets, through disabling accounts immediately upon termination, rights revocation, or role change of a user. Disabling accounts, instead of deleting accounts, may be necessary to preserve audit trails.


### Rationale

Ensuring that access grants are revoked when they're no longer needed reduces the target area for malicious users.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 5.8.1 | Azure | REMOVED — Reclassified to Level 2 in CIS Azure Storage v2.0.1 (10.2) |


---


# 6 Database Services


## 6.1 Use Standard Hardening Configuration Templates for Application Infrastructure
### Description

Use standard, industry-recommended hardening configuration templates for application infrastructure components. This includes underlying servers, databases, and web servers, and applies to cloud containers, Platform as a Service (PaaS) components, and SaaS components. Do not allow in-house developed software to weaken configuration hardening.


### Rationale

Industry-recommended hardening configuration templates reduce the attack surface area of your system and reduce the risk of configuration errors that could lead to a security incident.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.1.1 | Google | Ensure That the ‘Local_infile’ Database Flag for a Cloud SQL MySQL Instance Is Set to ‘Off’ |
| 6.1.2 | AWS | Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS |

---


## 6.2 Allowlist Authorized Scripts


### Description

Use technical controls, such as digital signatures and version control, to ensure that only authorized scripts, such as specific .ps1, .py, etc., files, are allowed to execute. Block unauthorized scripts from executing. Reassess bi-annually, or more frequently.


### Rationale

Unauthorized scripts can be used by malicious users to take over a system or take other destructive actions.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.2.1 | Google | Ensure 'external scripts enabled' database flag for Cloud SQL SQL Server instance is set to 'off' |

---


## 6.3 Encrypt Confidential Data in Transit


### Description

Encrypt confidential data in transit. Example implementations can include: Transport Layer Security (TLS) and Open Secure Shell (OpenSSH).


### Rationale

Encryption protects confidential data when transmitted over untrusted network connections.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.3.1 | Azure | Ensure 'Enforce SSL connection' is set to 'ENABLED' for PostgreSQL Database Server |
| 6.3.2 | Azure | Ensure 'Enforce SSL connection' is set to 'Enabled' for Standard MySQL Database Server |
| 6.3.3 | Azure | Ensure 'TLS Version' is set to 'TLSV1.2' for MySQL flexible Database Server |
| 6.3.4 | Google | Ensure That the Cloud SQL Database Instance Requires All Incoming Connections To Use SSL |
| 6.3.5 | Azure | Ensure Entra ID Authentication Is Configured for Azure Cache for Redis |
| 6.3.6 | Azure | Ensure 'SSL Only' Is Enabled for Azure Cache for Redis |
| 6.3.7 | Azure | Ensure TLS 1.2 or Higher Is Required for Azure Cache for Redis |
| 6.3.8 | Azure | Ensure Entra ID-Only Authentication Is Enabled for MySQL Flexible Server |
| 6.3.9 | Azure | Ensure Entra ID-Only Authentication Is Enabled for PostgreSQL Flexible Server |
| 6.3.10 | Azure | Ensure 'ssl_min_protocol_version' Is Set to TLSv1.2 for PostgreSQL Flexible Server |
| 6.3.11 | Azure | Ensure Minimum TLS Version Is Set to 1.2 for Azure SQL Database |
| 6.3.12 | Alibaba Cloud | Ensure that RDS instance requires all incoming connections to use SSL |
| 6.3.13 | Tencent Cloud | Ensure TencentDB for MySQL instance requires all incoming connections to use SSL |


---


## 6.4 Encrypt Confidential Data at Rest


### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.4.1 | AWS | Ensure that encryption-at-rest is enabled for RDS Instances |
| 6.4.2 | Azure | Ensure that 'Data encryption' is set to 'On' on a SQL Database |
| 6.4.3 | IBM Cloud | Ensure IBM Cloud Databases disk encryption is enabled with customer managed keys |
| 6.4.4 | Alibaba Cloud | Ensure that 'TDE' is set to 'Enabled' for applicable database instance |
| 6.4.5 | Tencent Cloud | Ensure TencentDB for MySQL instance has TDE (Transparent Data Encryption) set to 'Enabled' |

---


## 6.5 Configure Data Access Control Lists


### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.5.1 | AWS | Ensure that public access is not given to RDS Instance |
| 6.5.2 | Azure | Ensure no Azure SQL Databases allow ingress from 0.0.0.0/0 (ANY IP) |
| 6.5.3 | Google | Ensure That Cloud SQL Database Instances Do Not Implicitly Whitelist All Public IP Addresses |
| 6.5.4 | Google | Ensure ‘Skip_show_database’ Database Flag for Cloud SQL MySQL Instance Is Set to ‘On’ |
| 6.5.5 | Google | Ensure that the 'cross db ownership chaining' database flag for Cloud SQL SQL Server instance is set to 'off' |
| 6.5.6 | Google | Ensure that the 'contained database authentication' database flag for Cloud SQL on the SQL Server instance is set to 'off' |
| 6.5.7 | Azure | Ensure Local Authentication Is Disabled for Cosmos DB |
| 6.5.8 | IBM Cloud | Ensure network access to IBM Cloud Databases service is set to be exposed on "Private end points only" |
| 6.5.9 | Alibaba Cloud | Ensure that RDS Instances are not open to the world |
| 6.5.10 | Tencent Cloud | Ensure TencentDB for MySQL instance does not allow public access |

---


## 6.6 Establish and Maintain a Secure Configuration Process


### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.6.1 | Google | Ensure 'user options' database flag for Cloud SQL SQL Server instance is not configured |
| 6.6.2 | Google | Ensure '3625 (trace flag)' database flag for all Cloud SQL Server instances is set to 'on' |
| 6.6.3 | Google | Ensure 'user Connections' Database Flag for Cloud SQL SQL Server Instance Is Set to a Non-limiting Value |
| 6.6.4 | Azure | Ensure 'connection_throttle.enable' Is Set to 'ON' for PostgreSQL Flexible Server |
| 6.6.5 | Google | Ensure Cloud SQL Database Instances Have Deletion Protection Enabled |


---


## 6.7 Implement and Manage a Firewall on Servers


### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.7.1 | Azure | REMOVED — Not in CIS Azure Database Services v2.0.0 L1 |
| 6.7.2 | Azure | Ensure Cosmos DB Firewall Rules Are Configured |
| 6.7.3 | OCI | Ensure Oracle Autonomous Shared Databases (ADB) access is restricted to allowed sources or deployed within a Virtual Cloud Network |
| 6.7.4 | IBM Cloud | Ensure incoming connections are limited to allowed sources |

---


## 6.8 Securely Manage Enterprise Assets and Software


### Description

Securely manage enterprise assets and software. Example implementations include managing configuration through version-controlled-infrastructure-as-code and accessing administrative interfaces over secure network protocols, such as Secure Shell (SSH) and Hypertext Transfer Protocol Secure (HTTPS). Do not use insecure management protocols, such as Telnet (Teletype Network) and HTTP, unless operationally essential.


### Rationale

Secure management of assets and software guards against malicious users from being able to observe administrative communications with remote servers, possibly leading to compromise of that server, or from making configuration changes to introduce a security vulnerability into the server.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.8.1 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (6.7) |

---


## 6.9 Manage Default Accounts on Enterprise Assets and Software
### Description

Manage default accounts on enterprise assets and software, such as root, administrator, and other pre-configured vendor accounts. Example implementations can include: disabling default accounts or making them unusable.


### Rationale

Products typically ship with insecure defaults that, if not configured securely, can be used by malicious users to take over a system.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.9.1 | Google | Ensure That a MySQL Database Instance Does Not Allow Anyone To Connect With Administrative Privileges |

---


## 6.10 Uninstall or Disable Unnecessary Services on Enterprise Assets and Software
### Description

Uninstall or disable unnecessary services on enterprise assets and software, such as an unused file sharing service, web application module, or service function.


### Rationale

Uninstalling and disabling unnecessary services reduces the target area of your systems.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.10.1 | Google | Ensure 'remote access' database flag for Cloud SQL SQL Server instance is set to 'off' |


---


## 6.11 Centralize Account Management


### Description

Centralize account management through a directory or identity service.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.11.1 | Azure | Ensure that Azure Active Directory Admin is Configured for SQL Servers |
| 6.11.2 | Google | Ensure Cloud SQL Database Instances Have IAM Database Authentication Enabled |

---


## 6.12 Perform Automated Application Patch Management
### Description

Perform application updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.12.1 | AWS | Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances |
| 6.12.2 | Google | Ensure That Cloud SQL Database Instances Are Configured With Automated Backups |

---


## 6.13 Collect Audit Logs
### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.13.1 | Azure | Ensure Server Parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server |
| 6.13.2 | Azure | Ensure server parameter 'log_connections' is set to 'ON' for PostgreSQL Database Server |
| 6.13.3 | Azure | Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server |


---


## 6.14 Ensure Adequate Audit Log Storage
### Description

Ensure that logging destinations maintain adequate storage to comply with the enterprise’s audit log management process.


### Rationale

Once configured, logs may generate large volumes of data. Organizations must ensure that logs are preserved according to the organization's retention policy and that there is sufficient storage for this requirement.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.14.1 | Azure | Ensure Server Parameter 'log_retention_days' is greater than 3 days for PostgreSQL Database Server |
| 6.14.2 | Alibaba Cloud | Ensure that 'Auditing' Retention is 'greater than 6 months' |
| 6.14.3 | Tencent Cloud | Ensure 'Auditing Retention' for TencentDB for MySQL instance is greater than 6 months |

---


## 6.15 Collect Detailed Audit Logs


### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.15.1 | Azure | Ensure that 'Auditing' is set to 'On' |
| 6.15.2 | Google | Ensure That the ‘Log_connections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’ |
| 6.15.3 | Google | Ensure That the ‘Log_disconnections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’ |
| 6.15.4 | Google | Ensure that the ‘Log_min_messages’ Flag for a Cloud SQL PostgreSQL Instance is set at minimum to 'Warning' |
| 6.15.5 | Google | Ensure ‘Log_min_error_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘Error’ or Stricter |
| 6.15.6 | Google | Ensure That the ‘Log_min_duration_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘-1′ (Disabled) |
| 6.15.7 | Google | Ensure That 'cloudsql.enable_pgaudit' Database Flag for each Cloud Sql Postgresql Instance Is Set to 'on' For Centralized Logging |
| 6.15.8 | AWS | Database logging should be enabled |
| 6.15.9 | Azure | Ensure Diagnostic Logging Is Enabled for Cosmos DB |
| 6.15.10 | Azure | Ensure SQL Database Audit Retention Is Greater Than 90 Days |
| 6.15.11 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (6.2.1) |
| 6.15.12 | Google | REMOVED — Reclassified to Level 2 in CIS GCP v5.0.1 (6.2.4) |
| 6.15.13 | Alibaba Cloud | Ensure parameter 'log_connections' is set to 'ON' for PostgreSQL Database |
| 6.15.14 | Alibaba Cloud | Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server |
| 6.15.15 | Alibaba Cloud | Ensure server parameter 'log_duration' is set to 'ON' for PostgreSQL Database Server |

---


## 6.16 Centralize Account Management for Database Services


### Description

Centralize account management through a directory or identity service for database services. Ensure managed identities are used where supported.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage. Managed identities eliminate the need for hard-coded credentials.


### Audit
| Spec | Platform | Description |
|---|-----|----------|
| 6.16.1 | Azure | Ensure Managed Identity Is Used for Azure Cache for Redis |
| 6.16.2 | Azure | Ensure Access Keys Authentication Is Disabled for Azure Cache for Redis |
| 6.16.3 | Azure | Ensure Stable Update Channel Is Used for Azure Cache for Redis |
| 6.16.4 | Azure | Ensure Managed Identities Are Configured for Data Factory |

---
